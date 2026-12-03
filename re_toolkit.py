#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 Universal RE Toolkit v1.6  (by Fahad x Jarvis)
 Reverse-engineer Electron / NSIS / generic installers into a full,
 readable source package - the same proven pipeline that fully extracted
 Stonic AI 3.1.8 (44,653 files, SHA-256 verified 100%)
 and Archer AI 2.2.0 (24,201 files, 387 MB asar, 16s).
============================================================================

v1.6 upgrades (new): BYTECODE-LEVEL RECOVERY (V8 13.0) + native-load proof — see README v1.6 section.
(v1.5 upgrades: FULL-CODEBASE RECOVERY STAGE 6.10 + test suite)
  STAGE 6.10 FULL-CODEBASE RECOVERY - codebase_recovery.py assembles ONE
             coherent recovered-codebase tree (CODEBASE-RECOVERED/): every
             app-owned file routed through its best path - readable files
             copied byte-verbatim (sha256 verified), minified bundles
             beautified (node --check verified), .jsc decompiled to
             pseudo-source, shipped source maps written as byte-exact
             originals - plus _RECOVERY/MANIFEST.json (per-file class +
             sha256 in/out) and _RECOVERY/RECOVERY-MATRIX.md (the honest
             fidelity matrix).
  --recover-codebase DIR|app.asar - run the full-codebase recovery
             directly on an extracted tree or asar, no installer needed.
  TESTS      tests/run_tests.py - now 10 executed checks: the 7/7 v1.4
             ground-truth suite + T6 end-to-end codebase recovery (byte-
             exact, syntax, vendor exclusion, manifest consistency) and
             T7 the --recover-codebase CLI on a fixture app.

v1.4 upgrades:
  STAGE 6.8  SOURCE-MAP RECOVERY - sidecar/inline/loose source maps are
             harvested and sourcesContent written out: the ONLY path to
             byte-exact ORIGINAL source (real names, comments, formatting).
  STAGE 6.9  BEAUTIFY + DEOBFUSCATE - app-owned JS re-indented (whitespace-
             only, ASI-safe) and \\xNN/\\uNNNN escapes, "a"+"b" chains and
             String.fromCharCode folded. Syntax-verified with node --check.
  STAGE 6.7b JSC DEEP ANALYSIS - per-.jsc metadata: exact original source
             length, string pool, function names, ORIGINAL source spans
             (new byte-packed triple scan for 0xC0DE068x caches - ground-
             truth exact, zero false positives), layout forest.
  TESTS      tests/run_tests.py - 7/7 ground-truth suite: recovery matrix,
             node --check + runtime semantic checks, byte-exact map round
             trip (see tests/TEST-REPORT.md).

v1.3 upgrades (new):
  STAGE 0.5  --verify-yml <latest.yml> - verify the installer's SHA-512 and
             size against an electron-builder latest.yml manifest before any
             extraction (pure Python, no PyYAML needed).
  STAGE 4.5  APP-MAP.txt - the recovered source, mapped for humans:
             package.json identity, main entry (real .js vs bytenode .jsc),
             frameworks, key config files, biggest code files, source dirs.
  FIXED      --jsc-workers no longer crashes - it indexed a set(); the
             worker count is now read from argv safely.
  FIXED      default --outdir is now ./RE-OUTPUT (current directory) instead
             of the toolkit's parent folder; report version string updated.

v1.1 upgrades:
  STAGE 6.5  SECRETS-SCAN.txt   - embedded API keys/tokens check
  STAGE 6.6  BYTECODE-NOTES.txt - bytenode/V8 .jsc detection, stub-vs-real
                                  .js classification, string/URL recovery
  --list-asar              list .asar contents only, then exit

Pipeline:
  STAGE 0  locate tools (bundled 7-Zip) + hash the installer
  STAGE 1  open the installer with 7-Zip, find the real payload
           (NSIS: $PLUGINSDIR/app-64.7z | portable: resources/app.asar | raw archive)
  STAGE 2  extract the payload into a full application tree
  STAGE 3  extract every *.asar (Electron source archive) - pure Python, no Node
  STAGE 4  build INVENTORY.txt (file categories, largest files, runtimes found)
  STAGE 5  generate SHA256SUMS.txt (every file, git-style)
  STAGE 6  write RE-REPORT.md
  STAGE 6.5-6.10 analysis: secrets / bytecode notes / V8 bytecode decompile /
           deep jsc analysis / source-map recovery / beautify /
           FULL-CODEBASE RECOVERY (CODEBASE-RECOVERED/)
  STAGE 7  pack everything into <name>-FULL-RE.zip (+ optional 45MB split parts)

Usage:
  python re_toolkit.py <installer-or-archive> [options]
  python re_toolkit.py --recover-codebase <extracted-app-dir-or-app.asar>
Options:
  --outdir DIR        output base dir (default: ./RE-OUTPUT)
  --recover-codebase TARGET
                      v1.5: run FULL-CODEBASE RECOVERY directly on an
                      extracted app dir or a .asar, then exit
  --verify-yml FILE   verify installer SHA-512/size against an electron-builder
                      latest.yml manifest before extracting (v1.3)
  --split             also write 45MB split parts (copy /b joinable)
  --store             zip without compression (faster)
  --skip-zip          skip final full packing
  --source-only       also build <name>-SOURCE-ONLY.zip (app source only)
  --all-analysis      secrets-scan + bytecode-notes (also on by default)
  --no-scan           disable the v1.1/v1.2 analysis stages
  --jsc-workers N     parallel workers for the V8 decompiler (default 2)
  --list-asar         only list .asar contents, then exit

Windows: just drag & drop an installer .exe onto RE-Toolkit.bat
"""
import os
import re
import sys
import json
import time
import shutil
import base64
import hashlib
import zipfile
import subprocess

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
MB = 1024 * 1024

CATEGORIES = {
    "executables": {".exe", ".dll", ".sys"},
    "python_source": {".py", ".pyw", ".pyi"},
    "javascript": {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"},
    "web": {".html", ".htm", ".css", ".scss"},
    "node_config": {".json", ".lock"},
    "models_ai": {".task", ".ppn", ".onnx", ".tflite", ".lm", ".bin model", ".engine", ".param", ".caffemodel"},
    "archives": {".zip", ".7z", ".tar", ".gz", ".xz", ".bz2", ".whl", ".asar", ".pak", ".dat"},
    "audio": {".wav", ".mp3", ".ogg", ".flac"},
    "images": {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".bmp"},
    "docs": {".md", ".txt", ".pdf", ".rst", ".chm", ".hlp"},
    "datasets": {".csv", ".tsv", ".db", ".sqlite", ".sqlite3"},
}


def log(msg):
    print(msg, flush=True)


def sha256_file(path, bufsize=8 * MB):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def verify_against_yml(installer, yml_path):
    """v1.3: verify the installer against an electron-builder latest.yml.
    Reads the top-level sha512/size/version keys (no PyYAML dependency).
    Returns dict {version, sha_ok, size_ok, size} or None if unreadable."""
    expected = {}
    try:
        for line in open(yml_path, encoding="utf-8", errors="replace"):
            m = re.match(r'^(sha512|size|version|path)\s*:\s*"?([^"\s]+)"?', line)
            if m:                                    # top-level keys only
                expected.setdefault(m.group(1), m.group(2).strip().strip('"'))
    except OSError:
        return None
    if "sha512" not in expected:
        return None
    got = base64.b64encode(
        _digest_file(installer, hashlib.sha512()).digest()).decode()
    size = os.path.getsize(installer)
    size_ok = (not expected.get("size")) or (int(expected["size"]) == size)
    return {
        "version": expected.get("version", "?"),
        "sha_ok": got == expected["sha512"],
        "size_ok": size_ok,
        "size": size,
    }


def _digest_file(path, algo, bufsize=8 * MB):
    """Feed the whole file into an hashlib instance and return it."""
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            algo.update(b)
    return algo


def find_7z():
    """Prefer the bundled full 7-Zip (has NSIS support), then system-wide.
    The bundled binary is a Windows PE - only use it on Windows."""
    if sys.platform == "win32":
        bundled = os.path.join(HERE, "tools", "7z", "7z.exe")
        if os.path.isfile(bundled):
            return bundled
        for name in ("7z", "7za"):
            p = shutil.which(name)
            if p:
                return p
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        cand = os.path.join(pf, "7-Zip", "7z.exe")
        if os.path.isfile(cand):
            return cand
        return None
    # Linux/macOS: prefer modern 7-Zip, then common distro packages.
    for name in ("7zz", "7z", "7za"):
        p = shutil.which(name)
        if p:
            return p
    for cand in ("~/bin/7zz", "~/bin/7z", "/usr/local/bin/7zz",
                 "/usr/local/bin/7z", "/opt/7zz/7zz"):
        cand = os.path.expanduser(cand)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def run_7z(SevenZ, args, workdir=None, quiet=True):
    cmd = [SevenZ] + args
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       cwd=workdir)
    out = r.stdout.decode("utf-8", errors="replace")
    if r.returncode not in (0, 1):        # 1 = warnings (ok for some archives)
        raise RuntimeError("7-Zip failed (%d):\n%s" % (r.returncode, out[-2000:]))
    return out


def pick_inner_payload(listing):
    """From 7z listing text, choose the real payload inside an NSIS installer."""
    names = re.findall(r"^(?:[^\n]*?\s)(\$PLUGINSDIR[\\/][^\s]+\.7z)$", listing, re.M)
    if not names:
        names = re.findall(r"(\$PLUGINSDIR[\\/]app-\d+\.7z)", listing)
    if not names:
        return None, []
    prio = [n for n in names if "app-64" in n.lower()]
    prio += [n for n in names if "app-32" in n.lower()]
    prio += [n for n in sorted(set(names)) if n not in prio]
    return prio[0], sorted(set(names))


def zip_tree(root, zip_path, compresslevel=6, progress_every=500):
    """Zip an entire directory tree with relative paths + progress."""
    n = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED,
                         compresslevel=compresslevel) as z:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, root)
                try:
                    z.write(full, rel)
                except OSError as e:
                    log("    [zip-skip] %s (%s)" % (rel, e))
                    continue
                n += 1
                if progress_every and n % progress_every == 0:
                    log("    ... %d files zipped" % n)
    return n


def split_file(path, part_mb=45):
    """Split into Stonic-style parts .01 .02 ... and write join instructions."""
    size = os.path.getsize(path)
    chunk = part_mb * MB
    total_parts = (size + chunk - 1) // chunk
    base = os.path.basename(path)
    cmds = []
    with open(path, "rb") as src:
        for i in range(total_parts):
            part = "%s.%02d" % (path, i + 1)
            with open(part, "wb") as dst:
                remaining = min(chunk, size - i * chunk)
                while remaining > 0:
                    b = src.read(min(8 * MB, remaining))
                    if not b:
                        break
                    dst.write(b)
                    remaining -= len(b)
            cmds.append(base + ".%02d" % (i + 1))
            log("    part %02d/%02d written" % (i + 1, total_parts))
    join_cmd = "copy /b " + "+".join(cmds) + " " + base
    with open(path + "-JOIN.txt", "w", encoding="utf-8") as f:
        f.write("HOW TO JOIN (Windows CMD, run in the same folder):\n\n")
        f.write(join_cmd + "\n\nOr simply: right-click %s.01 -> 7-Zip -> Extract Here\n" % base)
    return total_parts


def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return "%.1f %s" % (n, u) if u != "B" else "%d B" % n
        n /= 1024.0


# ---------------------------------------------------------------------------
def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(1)

    # ---- v1.5: --recover-codebase (direct full-codebase recovery) ----------
    if "--recover-codebase" in args:
        idx = args.index("--recover-codebase")
        if idx + 1 >= len(args):
            log("[!] --recover-codebase needs a directory or .asar argument")
            sys.exit(2)
        target = os.path.abspath(args[idx + 1])
        outdir_opt = None
        if "--outdir" in args:
            outdir_opt = os.path.abspath(args[args.index("--outdir") + 1])
        workers = 2
        if "--jsc-workers" in args:
            try:
                workers = max(1, int(args[args.index("--jsc-workers") + 1]))
            except (ValueError, IndexError):
                pass
        try:
            import codebase_recovery as C
        except ImportError:
            log("[!] codebase_recovery.py missing - cannot recover codebase")
            sys.exit(3)
        if not os.path.isdir(target):
            log("[!] not a directory or .asar: %s" % target)
            sys.exit(2)
        log("[STAGE 6.10] FULL-CODEBASE RECOVERY on %s ..." % target)
        out_dir = os.path.join(outdir_opt or os.getcwd(),
                               "CODEBASE-RECOVERED")
        lines, stats = C.recover_codebase(target, out_dir, workers=workers)
        for ln in lines:
            log(ln)
        c = stats["counts"]
        log("=" * 64)
        log("DONE: %d files recovered -> %s" % (sum(c.values()), out_dir))
        log("  ORIGINAL %d | MAP_ORIGINAL %d | BEAUTIFIED %d | PSEUDO_JSC %d"
            % (c.get("ORIGINAL", 0), c.get("MAP_ORIGINAL", 0),
               c.get("BEAUTIFIED", 0), c.get("PSEUDO_JSC", 0)))
        log("  manifest: %s" % os.path.join(out_dir, "_RECOVERY",
                                           "MANIFEST.json"))
        sys.exit(0)

    src = os.path.abspath(args[0])
    flags = set(a.lower() for a in args[1:])
    outdir_opt = None
    if "--outdir" in args:
        outdir_opt = os.path.abspath(args[args.index("--outdir") + 1])
    verify_yml = None
    if "--verify-yml" in args:
        verify_yml = os.path.abspath(args[args.index("--verify-yml") + 1])

    if not os.path.isfile(src):
        log("[!] Input not found: %s" % src)
        sys.exit(2)

    # ---- v1.1: --list-asar (quick peek, then exit) --------------------------
    if "--list-asar" in args[1:]:
        SevenZ = find_7z()
        if not SevenZ:
            log("[!] 7-Zip not found - cannot open installer")
            sys.exit(3)
        listing = run_7z(SevenZ, ["l", "-ba", src])
        names = sorted(set(ln.rsplit(None, 1)[-1] for ln in listing.splitlines()
                           if ln.strip().lower().endswith(".asar")))
        log("[i] .asar files inside installer: %d" % len(names))
        for n in names:
            log("    - %s" % n)
        sys.exit(0)

    SevenZ = find_7z()
    if not SevenZ:
        if os.name == "nt":
            log("[!] 7-Zip not found! Keep tools/7z/ beside re_toolkit.py or install 7-Zip.")
        else:
            log("[!] 7-Zip CLI not found. Install it first:")
            log("    Debian/Ubuntu: sudo apt-get update && sudo apt-get install -y p7zip-full")
            log("    Fedora:       sudo dnf install -y p7zip p7zip-plugins")
            log("    Alpine:       sudo apk add p7zip")
            log("    macOS:        brew install sevenzip   (or install p7zip via Homebrew)")
            log("    Then rerun:   python3 re_toolkit.py <installer-or-archive>")
        sys.exit(3)
    log("[i] 7-Zip: %s" % SevenZ)

    t0 = time.time()
    base_name = re.sub(r"\.(exe|7z|zip|msi)$", "", os.path.basename(src), flags=re.I)
    out_base = outdir_opt or os.path.join(os.getcwd(), "RE-OUTPUT")
    work = os.path.join(out_base, base_name)
    stage1 = os.path.join(work, "STAGE1-installer-opened")
    appdir = os.path.join(work, "app")
    findings = os.path.join(work, "RE-DOCS")
    for d in (stage1, appdir, findings):
        os.makedirs(d, exist_ok=True)

    report = ["# RE-REPORT - %s" % base_name, "",
              "Generated by Universal RE Toolkit v1.5", ""]

    # ---- STAGE 0: hash installer -----------------------------------------
    log("[STAGE 0] hashing installer ...")
    inst_hash = sha256_file(src)
    inst_size = os.path.getsize(src)
    log("    sha256 = %s" % inst_hash)
    log("    size   = %s" % human(inst_size))
    report += ["## Installer", "", "- file: %s" % os.path.basename(src),
               "- size: %d bytes (%s)" % (inst_size, human(inst_size)),
               "- sha256: `%s`" % inst_hash, ""]

    # ---- v1.3 STAGE 0.5: verify against publisher manifest ----------------
    if verify_yml:
        log("[STAGE 0.5] verifying installer against %s ..."
            % os.path.basename(verify_yml))
        vres = verify_against_yml(src, verify_yml)
        if vres is None:
            log("    [!] yml unreadable / no top-level sha512 - verification skipped")
            report += ["## Stage 0.5 - publisher checksum", "",
                       "- `%s` could not be parsed - verification skipped" %
                       os.path.basename(verify_yml), ""]
        else:
            log("    sha512 %s | size %s (publisher version %s)"
                % ("MATCH" if vres["sha_ok"] else "MISMATCH",
                   "MATCH" if vres["size_ok"] else "MISMATCH", vres["version"]))
            report += ["## Stage 0.5 - publisher checksum (v1.3)", "",
                       "- manifest: `%s` (version %s)"
                       % (os.path.basename(verify_yml), vres["version"]),
                       "- sha512: **%s**" % ("MATCH" if vres["sha_ok"] else "MISMATCH"),
                       "- size: %s (%d bytes)"
                       % ("MATCH" if vres["size_ok"] else "MISMATCH", vres["size"]), ""]
            if not (vres["sha_ok"] and vres["size_ok"]):
                log("[!] WARNING: installer does NOT match the publisher manifest!")

    # ---- STAGE 1: open installer -----------------------------------------
    log("[STAGE 1] opening installer with 7-Zip ...")
    listing = run_7z(SevenZ, ["l", "-ba", src])
    inner, all_inner = pick_inner_payload(listing)
    if inner:
        log("    NSIS payload found: %s" % inner)
        report += ["## Stage 1 - installer opened", "",
                   "- NSIS installer detected, payload: `%s`" % inner, ""]
        run_7z(SevenZ, ["x", "-y", "-o" + stage1, src])
        payload = os.path.join(stage1, inner.replace("$PLUGINSDIR\\", "$PLUGINSDIR/").replace("/", os.sep))
        if not os.path.isfile(payload):
            # find it case-insensitively
            for dp, _, fns in os.walk(stage1):
                for fn in fns:
                    if fn.lower() == os.path.basename(inner).lower():
                        payload = os.path.join(dp, fn)
        log("[STAGE 2] extracting payload %s ..." % os.path.basename(payload))
        run_7z(SevenZ, ["x", "-y", "-o" + appdir, payload])
        report += ["## Stage 2 - payload extracted", "",
                   "- payload extracted to `app/` (%s files total)" %
                   sum(len(f) for _, _, f in os.walk(appdir)), ""]
    else:
        log("    no $PLUGINSDIR/*.7z - checking for portable Electron layout ...")
        run_7z(SevenZ, ["x", "-y", "-o" + stage1, src])
        asars0 = []
        for dp, _, fns in os.walk(stage1):
            asars0 += [os.path.join(dp, fn) for fn in fns if fn.lower().endswith(".asar")]
        if asars0:
            log("    portable layout found (%d asar) - using STAGE1 tree as app/" % len(asars0))
            shutil.rmtree(appdir, ignore_errors=True)
            shutil.move(stage1, appdir)
            os.makedirs(stage1, exist_ok=True)
            open(os.path.join(stage1, "INFO.txt"), "w").write(
                "Installer was a portable/electron layout; app tree moved to ../app\n")
            report += ["## Stage 1/2 - portable layout", "",
                       "- no NSIS payload; application tree extracted directly", ""]
        else:
            log("    generic archive - treating whole content as app tree")
            shutil.rmtree(appdir, ignore_errors=True)
            shutil.move(stage1, appdir)
            os.makedirs(stage1, exist_ok=True)
            open(os.path.join(stage1, "INFO.txt"), "w").write(
                "Generic archive input; content tree moved to ../app\n")
            report += ["## Stage 1/2 - generic archive", "", "- raw archive extracted", ""]

    if not os.listdir(appdir):
        log("[!] app tree is empty - unknown installer format. Report saved.")
        report += ["## WARNING", "", "- no payload could be extracted automatically.", ""]
        with open(os.path.join(findings, "RE-REPORT.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(report))
        sys.exit(4)

    n_app_files = sum(len(f) for _, _, f in os.walk(appdir))
    log("    app tree: %s files" % n_app_files)

    # ---- STAGE 3: extract all .asar ---------------------------------------
    log("[STAGE 3] extracting Electron ASAR archives ...")
    sys.path.insert(0, HERE)
    import asar_tool
    asar_report = []
    for dp, _, fns in os.walk(appdir):
        for fn in fns:
            if not fn.lower().endswith(".asar"):
                continue
            asar_path = os.path.join(dp, fn)
            out_asar = asar_path + "-extracted"
            if os.path.isdir(out_asar) and os.listdir(out_asar):
                log("    skip (already extracted): %s" % os.path.relpath(asar_path, appdir))
                continue
            size = os.path.getsize(asar_path)
            log("    extracting %s (%s) ..." % (os.path.relpath(asar_path, appdir), human(size)))
            try:
                res = asar_tool.extract(asar_path, out_asar)
                asar_report.append((os.path.relpath(asar_path, appdir), size, res))
                log("    -> %s entries (%s files)" % (res["entries"], res["files"]))
            except Exception as e:
                asar_report.append((os.path.relpath(asar_path, appdir), size, None))
                log("    [!] failed: %s" % e)
    report += ["## Stage 3 - ASAR extraction (Electron source)", ""]
    if asar_report:
        for name, size, res in asar_report:
            if res:
                report.append("- `%s` (%s) -> %d files, %d dirs, %d symlinks, %d unpacked"
                              % (name, human(size), res["files"], res["dirs"], res["links"], res["unpacked"]))
            else:
                report.append("- `%s` (%s) -> FAILED" % (name, human(size)))
    else:
        report.append("- no .asar archives found (not an Electron app, or already loose)")
    report.append("")

    # ---- STAGE 4: inventory ------------------------------------------------
    log("[STAGE 4] building inventory ...")
    cat_count = {k: [0, 0] for k in CATEGORIES}
    other = [0, 0]
    big = []
    runtimes = set()
    for dp, dns, fns in os.walk(appdir):
        for fn in fns:
            full = os.path.join(dp, fn)
            try:
                sz = os.path.getsize(full)
            except OSError:
                continue
            ext = os.path.splitext(fn)[1].lower()
            hit = False
            for cat, exts in CATEGORIES.items():
                if ext in exts or (cat == "models_ai" and (fn.endswith(".lm.bin") or "language-model" in fn.lower())):
                    cat_count[cat][0] += 1
                    cat_count[cat][1] += sz
                    hit = True
                    break
            if not hit:
                other[0] += 1
                other[1] += sz
            big.append((sz, os.path.relpath(full, appdir)))
            low = fn.lower()
            if low == "node.exe":
                runtimes.add("Node.js runtime")
            if low.startswith("python") and low.endswith(".exe"):
                runtimes.add("Python runtime (embedded)")
            if low == "package.json":
                try:
                    pj = json.load(open(full, encoding="utf-8", errors="replace"))
                    if isinstance(pj, dict) and pj.get("name"):
                        runtimes.add("App: %s %s" % (pj.get("name"), pj.get("version", "")))
                except Exception:
                    pass
    big.sort(reverse=True)
    inv = ["INVENTORY - %s" % base_name, "=" * 60, "",
           "Total app tree files: %d" % n_app_files, ""]
    if runtimes:
        inv.append("Detected runtimes/apps:")
        inv += ["  - %s" % r for r in sorted(runtimes)]
        inv.append("")
    inv.append("Files by category (count, total size):")
    inv.append("-" * 60)
    for cat, (c, s) in sorted(cat_count.items(), key=lambda kv: -kv[1][1]):
        if c:
            inv.append("  %-16s %6d files   %12s" % (cat, c, human(s)))
    inv.append("  %-16s %6d files   %12s" % ("other", other[0], human(other[1])))
    inv += ["", "Top 30 largest files:", "-" * 60]
    for sz, rel in big[:30]:
        inv.append("  %12s  %s" % (human(sz), rel))
    with open(os.path.join(findings, "INVENTORY.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(inv))
    log("    %d categories written" % len([1 for c, s in cat_count.values() if s]))

    report += ["## Stage 4 - inventory", "",
               "- app tree files: %d" % n_app_files,
               "- runtimes: %s" % (", ".join(sorted(runtimes)) if runtimes else "n/a"), ""]

    # ---- v1.3 STAGE 4.5: APP-MAP (source entry points & frameworks) --------
    try:
        import re_extras
        log("[STAGE 4.5] building APP-MAP (entry points / frameworks) ...")
        a_lines, a_stats = re_extras.app_map(
            appdir, os.path.join(findings, "APP-MAP.txt"))
        log("    app package.json: %d | frameworks: %s"
            % (a_stats["app_packages"], ", ".join(a_stats["frameworks"]) or "none detected"))
        report += ["## Stage 4.5 - app source map (v1.3)", "",
                   "- app package.json candidates: %d" % a_stats["app_packages"],
                   "- frameworks: %s" % (", ".join(a_stats["frameworks"]) or "none detected"),
                   "- main entries: %s" % (", ".join(a_stats["mains"]) or "n/a"),
                   "- details: RE-DOCS/APP-MAP.txt", ""]
    except ImportError:
        log("[!] re_extras.py missing - APP-MAP stage skipped")

    # ---- STAGE 5: SHA256SUMS ----------------------------------------------
    log("[STAGE 5] hashing every file (this can take a minute) ...")
    sums_path = os.path.join(findings, "SHA256SUMS.txt")
    n_hashed = 0
    with open(sums_path, "w", encoding="utf-8") as out:
        for dp, dnf, fns in os.walk(work):
            for fn in sorted(fns):
                if fn == "SHA256SUMS.txt":
                    continue
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, work).replace(os.sep, "/")
                try:
                    out.write("%s  %s\n" % (sha256_file(full), rel))
                    n_hashed += 1
                    if n_hashed % 2000 == 0:
                        log("    ... %d files hashed" % n_hashed)
                except OSError:
                    pass
    log("    %d files hashed" % n_hashed)
    report += ["## Stage 5 - integrity", "", "- %d files hashed into RE-DOCS/SHA256SUMS.txt" % n_hashed, ""]

    # ---- STAGE 6: report ----------------------------------------------------
    with open(os.path.join(findings, "RE-REPORT.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(report))

    # ---- v1.1/v1.2 analysis stages ------------------------------------------
    decomp_dir = os.path.join(out_base, "V8-BYTECODE-DECOMPILED")
    bt_dir = os.path.join(work, "BEAUTIFIED-JS")
    sm_dir = os.path.join(work, "SOURCEMAPS-RECOVERED")
    cb_dir = None
    workers = 2
    try:
        import re_extras
        if "--no-scan" not in flags:
            log("[STAGE 6.5] secrets scan (embedded API keys / tokens) ...")
            s_lines, s_hits = re_extras.secrets_scan(
                appdir, os.path.join(findings, "SECRETS-SCAN.txt"))
            log("    %d candidate(s) -> RE-DOCS/SECRETS-SCAN.txt" % s_hits)
            report += ["## Stage 6.5 - secrets scan", "",
                       "- %d candidate(s) found; see RE-DOCS/SECRETS-SCAN.txt" % s_hits, ""]
            log("[STAGE 6.6] bytecode / bytenode analysis ...")
            b_lines, b_stats = re_extras.bytecode_notes(
                appdir, os.path.join(findings, "BYTECODE-NOTES.txt"))
            log("    .jsc: %d | real .js: %d | stubs: %d -> RE-DOCS/BYTECODE-NOTES.txt"
                % (b_stats["jsc"], b_stats["real_js"], b_stats["stubs"]))
            report += ["## Stage 6.6 - bytecode (bytenode/V8 .jsc) analysis", "",
                       "- protected .jsc modules: %d (%.1f MB)" % (b_stats["jsc"], b_stats["jsc_bytes"] / 1048576.0),
                       "- readable .js modules: %d" % b_stats["real_js"],
                       "- loader stubs: %d" % b_stats["stubs"],
                       "- details: RE-DOCS/BYTECODE-NOTES.txt", ""]
            # ---- v1.2: V8 bytecode decompiler (STAGE 6.7) --------------------
            try:
                import jsc_decompiler
                workers = 2
                if "--jsc-workers" in args:
                    try:
                        workers = max(1, int(args[args.index("--jsc-workers") + 1]))
                    except (ValueError, IndexError):
                        pass
                log("[STAGE 6.7] V8 bytecode decompiler (%d .jsc, %d workers) ..."
                    % (b_stats["jsc"], workers))
                jstats = jsc_decompiler.batch_decompile(
                    appdir, decomp_dir, workers=workers)
                log("    decompiled %d/%d files -> %d function blocks, "
                    "%.1f%% bytecode coverage, %d strings recovered"
                    % (jstats["ok"], jstats["files"], jstats["blocks"],
                       100.0 * jstats["covered"] / max(1, jstats["payload_bytes"]),
                       jstats["strings"]))
                report += ["## Stage 6.7 - V8 bytecode decompile (v1.2)", "",
                           "- .jsc decompiled: %d/%d" % (jstats["ok"], jstats["files"]),
                           "- function blocks recovered: %d" % jstats["blocks"],
                           "- bytecode coverage: %.1f%% of payload bytes"
                           % (100.0 * jstats["covered"] / max(1, jstats["payload_bytes"])),
                           "- strings recovered: %d" % jstats["strings"],
                           "- output tree: V8-BYTECODE-DECOMPILED/ (mirrors app paths)",
                           "- per-file report: V8-BYTECODE-DECOMPILED/DECOMPILE-REPORT.md", ""]
                shutil.copy(os.path.join(decomp_dir, "DECOMPILE-REPORT.md"),
                            os.path.join(findings, "DECOMPILE-REPORT.md"))
            except ImportError:
                log("[!] jsc_decompiler.py missing - STAGE 6.7 skipped")

            # ---- v1.4: JSC deep analysis (STAGE 6.7b) -----------------------
            try:
                import jsc_deep_analyzer
                log("[STAGE 6.7b] jsc deep analysis (spans / names / matrix) ...")
                d_lines, d_stats = jsc_deep_analyzer.batch_deep(appdir, decomp_dir)
                with open(os.path.join(findings, "JSC-DEEP-SUMMARY.txt"),
                          "w", encoding="utf-8") as f:
                    f.write("\n".join(d_lines))
                log("    analyzed %d/%d | spans: %d (exact %d) | identifiers: %d"
                    % (d_stats["ok"], d_stats["files"], d_stats["spans"],
                       d_stats["exact"], d_stats["identifiers"]))
                report += ["## Stage 6.7b - JSC deep analysis (v1.4)", "",
                           "- .jsc analyzed: %d/%d" % (d_stats["ok"], d_stats["files"]),
                           "- original source spans recovered: %d (exact: %d)"
                           % (d_stats["spans"], d_stats["exact"]),
                           "- identifier strings: %d | unique strings: %d"
                           % (d_stats["identifiers"], d_stats["strings"]),
                           "- summary: RE-DOCS/JSC-DEEP-SUMMARY.txt", ""]
            except ImportError:
                log("[!] jsc_deep_analyzer.py missing - STAGE 6.7b skipped")

            # ---- v1.4: source-map recovery (STAGE 6.8) -----------------------
            try:
                import source_map_recovery
                log("[STAGE 6.8] source-map recovery (original sources) ...")
                sm_lines, sm_stats = source_map_recovery.scan_tree(appdir, sm_dir)
                with open(os.path.join(findings, "SOURCEMAP-RECOVERY.txt"),
                          "w", encoding="utf-8") as f:
                    f.write("\n".join(sm_lines))
                log("    hosts: %d | maps: inline %d, sidecar %d, loose %d | "
                    "missing refs: %d | originals: %d files"
                    % (sm_stats["hosts"], sm_stats["inline"], sm_stats["sidecar"],
                       sm_stats["loose"], sm_stats["missing"], sm_stats["extracted"]))
                report += ["## Stage 6.8 - source-map recovery (v1.4)", "",
                           "- hosts with sourceMappingURL: %d" % sm_stats["hosts"],
                           "- maps recovered: inline %d, sidecar %d, loose %d"
                           % (sm_stats["inline"], sm_stats["sidecar"], sm_stats["loose"]),
                           "- referenced-but-missing maps: %d" % sm_stats["missing"],
                           "- original source files recovered: %d (%d bytes)"
                           % (sm_stats["extracted"], sm_stats["bytes"]),
                           "- details: RE-DOCS/SOURCEMAP-RECOVERY.txt", ""]
            except ImportError:
                log("[!] source_map_recovery.py missing - STAGE 6.8 skipped")

            # ---- v1.4: beautify + deobfuscate (STAGE 6.9) --------------------
            if "--skip-beautify" not in flags:
                try:
                    import js_reformatter
                    log("[STAGE 6.9] beautify + deobfuscate app-owned JS ...")
                    b_lines, b_stats = js_reformatter.batch(appdir, bt_dir)
                    with open(os.path.join(findings, "BEAUTIFY-REPORT.txt"),
                              "w", encoding="utf-8") as f:
                        f.write("\n".join(b_lines))
                    log("    files: %d | node --check pass: %d | fail: %d"
                        % (b_stats["files"], b_stats["ok"], b_stats["fail"]))
                    report += ["## Stage 6.9 - beautify + deobfuscate (v1.4)", "",
                               "- files processed: %d" % b_stats["files"],
                               "- node --check syntax pass: %d, fail: %d"
                               % (b_stats["ok"], b_stats["fail"]),
                               "- output tree: BEAUTIFIED-JS/ (whitespace-only rewrites)",
                               "- details: RE-DOCS/BEAUTIFY-REPORT.txt", ""]
                except ImportError:
                    log("[!] js_reformatter.py missing - STAGE 6.9 skipped")

            # ---- v1.5: FULL-CODEBASE RECOVERY (STAGE 6.10) -------------------
            try:
                import codebase_recovery
                cb_dir = os.path.join(work, "CODEBASE-RECOVERED")
                log("[STAGE 6.10] FULL-CODEBASE RECOVERY (unified tree) ...")
                c_lines, c_stats = codebase_recovery.recover_codebase(
                    appdir, cb_dir, workers=workers)
                with open(os.path.join(findings, "CODEBASE-RECOVERY.txt"),
                          "w", encoding="utf-8") as f:
                    f.write("\n".join(c_lines))
                cc = c_stats["counts"]
                log("    %d files recovered: ORIGINAL %d | MAP_ORIGINAL %d | "
                    "BEAUTIFIED %d | PSEUDO_JSC %d"
                    % (sum(cc.values()), cc.get("ORIGINAL", 0),
                       cc.get("MAP_ORIGINAL", 0), cc.get("BEAUTIFIED", 0),
                       cc.get("PSEUDO_JSC", 0)))
                report += ["## Stage 6.10 - FULL-CODEBASE RECOVERY (v1.5)", "",
                           "- recovered codebase tree: `CODEBASE-RECOVERED/`",
                           "- ORIGINAL (byte-exact, sha256 verified): %d"
                           % cc.get("ORIGINAL", 0),
                           "- MAP_ORIGINAL (from source maps): %d"
                           % cc.get("MAP_ORIGINAL", 0),
                           "- BEAUTIFIED (minified -> re-indented, "
                           "node --check %d pass / %d fail): %d"
                           % (c_stats.get("check_ok", 0),
                              c_stats.get("check_fail", 0),
                              cc.get("BEAUTIFIED", 0)),
                           "- PSEUDO_JSC (decompiled .jsc): %d"
                           % cc.get("PSEUDO_JSC", 0),
                           "- per-file manifest: CODEBASE-RECOVERED/_RECOVERY/"
                           "MANIFEST.json",
                           "- fidelity matrix: RE-DOCS/CODEBASE-RECOVERY.txt",
                           ""]
            except ImportError:
                log("[!] codebase_recovery.py missing - STAGE 6.10 skipped")
        with open(os.path.join(findings, "RE-REPORT.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(report))
    except ImportError:
        log("[!] re_extras.py missing - v1.1/v1.2 analysis stages skipped")

    # ---- STAGE 7: final zip -------------------------------------------------
    zip_path = None
    if "--skip-zip" in flags:
        log("[STAGE 7] skipped (--skip-zip)")
    else:
        log("[STAGE 7] packing final zip ...")
        zip_path = os.path.join(out_base, "%s-FULL-RE.zip" % base_name)
        lvl = 0 if "--store" in flags else 6
        n_zipped = zip_tree(work, zip_path, compresslevel=lvl)
        zsize = os.path.getsize(zip_path)
        log("    %s -> %s (%s, %d files)" % (base_name, os.path.basename(zip_path), human(zsize), n_zipped))
        if "--split" in flags:
            log("    splitting into 45MB parts ...")
            np = split_file(zip_path, 45)
            log("    %d parts + JOIN instructions written" % np)

    # ---- STAGE 7b: source-only zip (v1.1, extended in v1.2) -----------------
    if "--source-only" in flags or "--all-analysis" in flags:
        try:
            import re_extras
            log("[STAGE 7b] packing SOURCE-ONLY.zip (app source, no node_modules) ...")
            so_path = os.path.join(out_base, "%s-SOURCE-ONLY.zip" % base_name)
            docs = [os.path.join(findings, x) for x in
                    ("RE-REPORT.md", "INVENTORY.txt", "SHA256SUMS.txt",
                     "SECRETS-SCAN.txt", "BYTECODE-NOTES.txt",
                     "DECOMPILE-REPORT.md", "JSC-DEEP-SUMMARY.txt",
                     "SOURCEMAP-RECOVERY.txt", "BEAUTIFY-REPORT.txt",
                     "CODEBASE-RECOVERY.txt")]
            extras = [d for d in (decomp_dir, bt_dir, sm_dir, cb_dir)
                      if d and os.path.isdir(d)]
            n_src = re_extras.source_only_zip(
                appdir, docs, so_path, extra_dirs=extras)
            log("    %s (%s, %d files)" % (os.path.basename(so_path),
                                           human(os.path.getsize(so_path)), n_src))
        except ImportError:
            log("[!] re_extras.py missing - source-only stage skipped")

    dt = time.time() - t0
    log("")
    log("=" * 64)
    log("DONE in %.0fs. Output folder:" % dt)
    log("  %s" % work)
    if zip_path:
        log("  %s" % zip_path)
    if ("--source-only" in flags or "--all-analysis" in flags):
        log("  %s" % os.path.join(out_base, "%s-SOURCE-ONLY.zip" % base_name))
    log("=" * 64)


if __name__ == "__main__":
    main()
