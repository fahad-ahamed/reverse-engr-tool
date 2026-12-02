#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 re_extras.py - Universal RE Toolkit v1.1 upgrade modules
 Added by the v1.1 upgrade, based on real-world extraction learnings
 (Archer AI 2.2.0 Electron app, bytenode-protected main process).

 Modules:
   1. secrets_scan()      - find embedded API keys / tokens / private keys
   2. bytecode_notes()    - detect bytenode/V8 .jsc protection, classify
                            stub-vs-real .js files, pull strings + URLs
                            out of the bytecode (no execution, read only)
   3. source_only_zip()   - pack ONLY the recoverable app source
                            (code files, node_modules excluded) into a
                            small -SOURCE-ONLY.zip deliverable
============================================================================
"""
import os
import re
import zipfile

MB = 1024 * 1024

# ---------------------------------------------------------------------------
# 1. SECRETS SCAN
# ---------------------------------------------------------------------------
SECRET_PATTERNS = [
    ("Google API key",        r"AIza[0-9A-Za-z_\-]{35}"),
    ("OpenAI key",            r"sk-(?:proj-)?[0-9A-Za-z_\-]{20,}"),
    ("Groq key",              r"gsk_[0-9A-Za-z]{20,}"),
    ("HuggingFace token",     r"hf_[0-9A-Za-z]{20,}"),
    ("GitHub token",          r"gh[pousr]_[0-9A-Za-z]{20,}"),
    ("Slack token",           r"xox[abprs]-[0-9A-Za-z\-]{10,}"),
    ("Telegram bot token",    r"[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}"),
    ("AWS access key",        r"AKIA[0-9A-Z]{16}"),
    ("Firebase OAuth secret", r"[0-9A-Za-z_\-]{24}\\.apps\\.googleusercontent\\.com"),
    ("Private key block",     r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("JWT (hardcoded)",       r"eyJ[A-Za-z0-9_\-]{15,}\\.[A-Za-z0-9_\-]{15,}\\.[A-Za-z0-9_\-]{15,}"),
]

# lines that are pure base64/binary blobs produce false positives; cap scan size
MAX_SCAN_BYTES = 8 * MB


def secrets_scan(appdir, out_txt, skip_dirs=("node_modules",)):
    """Scan candidate source files for embedded secrets. Returns (report_lines, hits)."""
    exts = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".html",
            ".css", ".py", ".yml", ".yaml", ".env", ".txt", ".md", ".xml"}
    lines = ["SECRETS-SCAN - %s" % os.path.basename(appdir.rstrip('/\\')),
             "=" * 60, "",
             "Scope: app source files (node_modules excluded), files < 8MB.",
             "Note: matches are candidates - manual review needed. Long base64", 
             "blobs (shaders, hashes) can trigger false positives.", ""]
    hits = 0
    for dirpath, dirnames, filenames in os.walk(appdir):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in sorted(filenames):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in exts:
                continue
            full = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(full) > MAX_SCAN_BYTES:
                    continue
                with open(full, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read(MAX_SCAN_BYTES)
            except OSError:
                continue
            for name, pat in SECRET_PATTERNS:
                try:
                    for m in re.finditer(pat, text):
                        frag = m.group(0)
                        # redact middle for safety in the report itself
                        red = frag[:8] + "..." + frag[-4:] if len(frag) > 16 else frag[:4] + "..."
                        pos = m.start()
                        lineno = text.count("\n", 0, pos) + 1
                        lines.append("[HIT] %-22s %s:%d  ->  %s"
                                     % (name, os.path.relpath(full, appdir), lineno, red))
                        hits += 1
                except re.error:
                    continue
    if hits == 0:
        lines.append("RESULT: no embedded secrets found (GOOD design - keys are")
        lines.append("        loaded from user-local storage at runtime).")
    else:
        lines.append("")
        lines.append("RESULT: %d candidate(s). Review each one manually." % hits)
    with open(out_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return lines, hits


# ---------------------------------------------------------------------------
# 2. BYTECODE NOTES (bytenode / V8 .jsc analysis)
# ---------------------------------------------------------------------------
URL_RE = re.compile(r"https?://[A-Za-z0-9\.\-/_~:%?=&#]+")


def _strings(path, minlen=8, cap=4 * MB):
    """Pure-Python strings(1) equivalent for a single file."""
    out = []
    try:
        with open(path, "rb") as f:
            buf = f.read(cap)
        cur = bytearray()
        for b in buf:
            if 32 <= b < 127:
                cur.append(b)
            else:
                if len(cur) >= minlen:
                    out.append(cur.decode("ascii", errors="replace"))
                cur = bytearray()
        if len(cur) >= minlen:
            out.append(cur.decode("ascii", errors="replace"))
    except OSError:
        pass
    return out


def bytecode_notes(appdir, out_txt, skip_dirs=("node_modules",)):
    """
    Detect bytenode/V8 bytecode protection and document:
      - how many .jsc files, where, total size
      - which .js files are real source vs 2-line bytenode stubs
      - endpoints/URLs recoverable from bytecode strings
    No execution - static read only. Returns (report_lines, stats).
    """
    lines = ["BYTECODE-NOTES - %s" % os.path.basename(appdir.rstrip('/\\')),
             "=" * 60, "",
             "V8 bytecode (.jsc, bytenode) cannot be decompiled back to JS",
             "source - it is machine-level code, not an intermediate format.",
             "Recoverable: strings, constants, endpoints, env-var names.", ""]
    jsc_files, real_js, stubs = [], [], []
    for dirpath, dirnames, filenames in os.walk(appdir):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, appdir).replace(os.sep, "/")
            if fn.lower().endswith(".jsc"):
                jsc_files.append((rel, os.path.getsize(full)))
            elif fn.lower().endswith((".js", ".mjs", ".cjs")):
                try:
                    with open(full, "r", encoding="utf-8", errors="replace") as f:
                        head = f.read(4096)
                except OSError:
                    continue
                nl = head.count("\n")
                if "bytenode" in head and nl <= 3:
                    stubs.append(rel)
                else:
                    real_js.append((rel, os.path.getsize(full)))
    total_jsc = sum(s for _, s in jsc_files)
    lines.append("Protected (compiled) modules : %d .jsc files, %.1f MB"
                 % (len(jsc_files), total_jsc / 1048576.0))
    lines.append("Readable source modules      : %d real .js files" % len(real_js))
    lines.append("Bytenode loader stubs        : %d (2-line require() shims)" % len(stubs))
    lines.append("")
    if jsc_files:
        lines.append("Top 15 largest bytecode modules:")
        lines.append("-" * 60)
        for rel, sz in sorted(jsc_files, key=lambda kv: -kv[1])[:15]:
            lines.append("  %9s  %s" % ("%.1f KB" % (sz / 1024.0), rel))
        lines.append("")
    if real_js:
        lines.append("Readable (unprotected) source files:")
        lines.append("-" * 60)
        for rel, sz in sorted(real_js, key=lambda kv: -kv[1])[:40]:
            lines.append("  %9s  %s" % ("%.1f KB" % (sz / 1024.0), rel))
        lines.append("")
    # endpoint harvest from bytecode strings
    urls = {}
    env_names = set()
    for rel, _ in jsc_files:
        for s in _strings(os.path.join(appdir, rel)):
            for u in URL_RE.findall(s):
                urls[u] = urls.get(u, 0) + 1
            for m in re.finditer(r"[A-Z][A-Z0-9_]{5,}_(?:API_KEY|TOKEN|URL|SECRET|KEY)", s):
                env_names.add(m.group(0))
    if env_names:
        lines.append("Env-var / config names found in bytecode:")
        lines.append("-" * 60)
        for n in sorted(env_names):
            lines.append("  - %s" % n)
        lines.append("")
    if urls:
        lines.append("Endpoints recoverable from bytecode strings:")
        lines.append("-" * 60)
        for u, c in sorted(urls.items(), key=lambda kv: (-kv[1], kv[0]))[:50]:
            lines.append("  - %s" % u)
        lines.append("")
    lines.append("Recovery guidance:")
    lines.append("  1. Frontend (dist/) JS bundles are minified but fully readable;")
    lines.append("     rename-and-beautify (prettier) to study the UI logic.")
    lines.append("  2. .jsc modules: only string-constant recovery is possible.")
    lines.append("  3. If you are the author: rebuild from your repo; .jsc is a")
    lines.append("     protection artifact, not a backup of source.")
    with open(out_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    stats = {"jsc": len(jsc_files), "jsc_bytes": total_jsc,
             "real_js": len(real_js), "stubs": len(stubs),
             "urls": len(urls), "env": len(env_names)}
    return lines, stats


# ---------------------------------------------------------------------------
# 3. SOURCE-ONLY ZIP
# ---------------------------------------------------------------------------
CODE_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json",
             ".html", ".htm", ".css", ".scss", ".py", ".yml", ".yaml",
             ".md", ".txt", ".jsc", ".xml", ".sh", ".bat"}


SKIP_DIRS_DEFAULT = ("node_modules", "venv", ".venv", "site-packages",
                     "__pycache__", ".git", ".svn", ".idea", ".vscode",
                     "python-runtime")  # embedded interpreter/stdlib, not app source


def source_only_zip(appdir, extra_files, zip_path, skip_dirs=SKIP_DIRS_DEFAULT,
                    extra_dirs=None):
    """Zip only code/config files (node_modules & media excluded).
    v1.2: extra_dirs - additional trees (e.g. the decompiled bytecode tree)
    packed under their own top-level folder."""
    n = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for dirpath, dirnames, filenames in os.walk(appdir):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            for fn in sorted(filenames):
                if os.path.splitext(fn)[1].lower() not in CODE_EXTS:
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.join("app-source", os.path.relpath(full, appdir))
                try:
                    z.write(full, rel)
                    n += 1
                except OSError:
                    continue
        for full in extra_files:
            if full and os.path.isfile(full):
                z.write(full, os.path.join("RE-DOCS", os.path.basename(full)))
                n += 1
        for d in (extra_dirs or []):
            if d and os.path.isdir(d):
                base = os.path.basename(d.rstrip("/\\"))
                for dirpath, dirnames, filenames in os.walk(d):
                    for fn in sorted(filenames):
                        full = os.path.join(dirpath, fn)
                        rel = os.path.join(base, os.path.relpath(full, d))
                        try:
                            z.write(full, rel)
                            n += 1
                        except OSError:
                            continue
    return n
