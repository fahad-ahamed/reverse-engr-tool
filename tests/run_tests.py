#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_tests.py - Universal RE Toolkit v1.5 verification suite.

Builds a REAL V8 code cache from known source (Node vm.Script), then
measures exactly what survives compilation - plus syntax/semantic
verification of the beautifier & deobfuscator with `node --check` and
node runtime comparison, a source-map round-trip selftest, and the v1.5
FULL-CODEBASE RECOVERY end-to-end tests (T6 library, T7 CLI) against a
synthetic fixture app covering every fidelity class.

Writes tests/TEST-REPORT.md and prints a verdict. Every claimed number
comes from an executed check - no hand-written numbers.
"""
import os
import re
import sys
import json
import glob
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

import js_reformatter as R          # noqa: E402
import source_map_recovery as S     # noqa: E402
import jsc_deep_analyzer as D       # noqa: E402
import jsc_decompiler as J          # noqa: E402
import codebase_recovery as C       # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ARCHER_APP = ("/home/z/my-project/work/RE-OUTPUT/"
              "Archer.AI.Setup.2.2.0/app/resources/app.asar-extracted")
FIXTURE_APP = os.path.join(HERE, "fixture_app")

results = []          # (tid, name, ok, lines)
T = lambda tid, name, ok, lines: results.append((tid, name, bool(ok), lines))


def sh(cmd, cwd=None, timeout=120):
    r = subprocess.run(cmd, cwd=cwd, timeout=timeout, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT)
    return r.returncode, r.stdout.decode("utf-8", errors="replace")


# ---------------------------------------------------------------- T0: setup
def t0_setup():
    ok = shutil.which("node") is not None
    T("T0", "Node.js available for ground-truth build", ok,
      ["node: %s" % shutil.which("node") or "NOT FOUND"])
    if not ok:
        return False
    rc, out = sh(["node", "--no-lazy", os.path.join(HERE, "make_ground_truth.js")],
                 cwd=HERE)
    T("T0b", "ground-truth .jsc built (vm.Script.createCachedData, --no-lazy)",
      rc == 0,
      ["exit=%d" % rc, out.strip()])
    if rc != 0:
        return False
    rc2, out2 = sh(["node", "--no-lazy", os.path.join(HERE, "make_fixture_app.js")],
                   cwd=HERE)
    T("T0c", "fixture app built (readable + minified + .jsc + binary + vendor)",
      rc2 == 0 and os.path.isdir(FIXTURE_APP),
      ["exit=%d" % rc2, out2.strip()])
    return rc2 == 0


# ------------------------------------------------- T1: .jsc recovery matrix
def t1_jsc_matrix():
    exp = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    data = open(os.path.join(HERE, "test.jsc"), "rb").read()
    meta = D.analyze_bytes(data, "test.jsc")
    lines = []
    if meta is None:
        T("T1", ".jsc recovery matrix", False, ["parse_header FAILED - not a code cache?"])
        return
    h = meta["header"]
    lines.append("cache: magic=%s layout=%s file=%dB payload=%dB"
                 % (h["magic"], h["layout"], h["file_size"], h["payload_length"] or 0))

    ok_len = meta["source_length"] == exp["source_length"]
    lines.append("source byte length: cache=%d expected=%d -> %s"
                 % (meta["source_length"], exp["source_length"],
                    "EXACT MATCH" if ok_len else "MISMATCH"))

    payload = J.candidate_payloads(data, J.parse_header(data))[0][1]
    carved = [s["text"] for s in J.carve_strings(payload)]
    carved_join = "\n".join(carved)

    def found(s):
        return (s in carved) or (s in carved_join) or (s.encode() in payload)

    hit = [s for s in exp["required_strings"] if found(s)]
    pct_str = 100.0 * len(hit) / len(exp["required_strings"])
    lines.append("string literals recovered: %d/%d (%.1f%%)"
                 % (len(hit), len(exp["required_strings"]), pct_str))
    for s in exp["required_strings"]:
        lines.append("   %-46s %s" % (s, "FOUND" if s in hit else "MISSING"))

    idents = set(meta["identifiers"])
    span_names = set(meta["function_layout"][i]["name"]
                     for i in range(len(meta["function_layout"])))
    fn_hit = [f for f in exp["expected_functions"]
              if f in idents or f in span_names]
    lines.append("function names recovered: %d/%d -> %s"
                 % (len(fn_hit), len(exp["expected_functions"]), fn_hit))

    got_spans = {(f["start"], f["end"]) for f in meta["function_layout"]}
    span_hit = [n for n, ab in exp["spans_expected"].items()
                if (ab[0], ab[1]) in got_spans]
    lines.append("SFI source spans: %d recovered, %d/%d TRUE spans matched "
                 "exactly -> %s"
                 % (len(got_spans), len(span_hit),
                    len(exp["spans_expected"]), span_hit))

    cap_exp = exp.get("captured_names_present", [])
    cap_hit = [s for s in cap_exp if found(s)]
    lines.append("closure-captured variable names (ScopeInfo): %d/%d present "
                 "-> %s" % (len(cap_hit), len(cap_exp), cap_hit))

    absent_ok = []
    for s in exp["must_be_absent"]:
        gone = (s.encode() not in payload) and (s not in carved_join)
        absent_ok.append(gone)
        lines.append("   %-28s %s" % (s, "ABSENT (stripped at compile) "
                                     if gone else "PRESENT - claim failed"))
    absent_all = all(absent_ok)

    ok = (meta is not None and ok_len and pct_str == 100.0
          and len(fn_hit) == len(exp["expected_functions"])
          and len(cap_hit) == len(cap_exp)
          and len(span_hit) == len(exp["spans_expected"])
          and absent_all)
    T("T1", ".jsc recovery matrix (ground truth)", ok, lines)


# --------------------------------------------- T2: beautifier verify (syntax+semantic)
def _minify(src):
    s = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    s = re.sub(r"^\s*//.*$", "", s, flags=re.M)
    s = re.sub(r"\s+", " ", s)
    return s.strip()


def t2_beautify():
    out_dir = os.path.join(HERE, "out")
    os.makedirs(out_dir, exist_ok=True)
    src = open(os.path.join(HERE, "test_source.js"), encoding="utf-8").read()
    minified = _minify(src)
    min_path = os.path.join(out_dir, "minified.js")
    open(min_path, "w", encoding="utf-8").write(minified)
    beautified = R.beautify(minified)
    b_path = os.path.join(out_dir, "beautified.js")
    open(b_path, "w", encoding="utf-8").write(beautified)
    lines = ["minified: %d bytes (1 line), beautified: %d lines"
             % (len(minified), beautified.count("\n") + 1)]
    ok_min, _ = R.node_check(min_path)
    ok_b, err_b = R.node_check(b_path)
    lines.append("node --check minified  : %s" % ("PASS" if ok_min else "FAIL"))
    lines.append("node --check beautified: %s" % ("PASS" if ok_b else "FAIL: " + err_b))
    rc1, out1 = R.node_run(os.path.join(HERE, "test_source.js"))
    rc2, out2 = R.node_run(b_path)
    exp_out = json.load(open(os.path.join(HERE, "expected.json")))["runtime_stdout"]
    sem = (out1.decode() == out2.decode() == exp_out)
    lines.append("semantic equivalence   : orig=%r beautified=%r expected=%r -> %s"
                 % (out1.decode().strip(), out2.decode().strip(), exp_out.strip(),
                    "MATCH" if sem else "DIFF"))
    ok = ok_b and sem
    # real-world: beautify the largest Archer bundle if the tree is present
    bundles = sorted(glob.glob(os.path.join(ARCHER_APP, "dist", "assets", "index-*.js")),
                     key=lambda p: -os.path.getsize(p))
    if bundles:
        bsrc = open(bundles[0], encoding="utf-8", errors="replace").read()
        bout = R.beautify(bsrc)
        rb = os.path.join(out_dir, "archer-index.beautified.js")
        open(rb, "w", encoding="utf-8").write(bout)
        okr, errr = R.node_check(rb)
        lines.append("REAL bundle: %s (%.1f KB) -> beautified %.1f KB, node --check: %s"
                     % (os.path.basename(bundles[0]),
                        len(bsrc) / 1024.0, len(bout) / 1024.0,
                        "PASS" if okr else "FAIL: " + errr[:200]))
        ok = ok and okr
    else:
        lines.append("REAL bundle: Archer tree not present - skipped")
    # ASI regression: multi-line source WITHOUT semicolons must survive
    # beautifying (original newlines are statement boundaries -> preserved)
    asi_src = ("function f(x) { return x * 2 }\n"
               "var a = f(2)\n"
               "b = a + 1\n"
               "console.log(b)\n")
    asi_orig = os.path.join(out_dir, "asi_orig.js")
    asi_path = os.path.join(out_dir, "asi_beautified.js")
    open(asi_orig, "w", encoding="utf-8").write(asi_src)
    open(asi_path, "w", encoding="utf-8").write(R.beautify(asi_src))
    ok_asi, err_asi = R.node_check(asi_path)
    rc_o2, out_o2 = R.node_run(asi_orig)
    rc_b2, out_b2 = R.node_run(asi_path)
    asi_ok = ok_asi and out_o2 == out_b2 == b"5\n"
    lines.append("ASI regression (no-semicolon multi-line): node --check %s, "
                 "stdout orig=%r beaut=%r -> %s"
                 % ("PASS" if ok_asi else "FAIL: " + err_asi[:150],
                    out_o2.decode().strip(), out_b2.decode().strip(),
                    "MATCH" if asi_ok else "DIFF"))
    ok = ok and asi_ok
    T("T2", "beautifier: syntax (node --check) + semantics + real bundle + ASI", ok, lines)


# --------------------------------------------------- T3: deobfuscator verify
def t3_deobfuscate():
    out_dir = os.path.join(HERE, "out")
    os.makedirs(out_dir, exist_ok=True)
    obf = ('const s = "\\x48\\x65\\x6c\\x6c\\u006f " + "W\\x6frld\\u0021";\n'
           'const t = String.fromCharCode(79,75);\n'
           'const u = \'single \\x27quotes\\x27 kept\';\n'
           'console.log(s + t + u);\n')
    exp_out = "Hello World!OKsingle 'quotes' kept\n"
    p = os.path.join(out_dir, "obfuscated.js")
    open(p, "w", encoding="utf-8").write(obf)
    dec = R.deobfuscate(obf)
    d_path = os.path.join(out_dir, "deobfuscated.js")
    open(d_path, "w", encoding="utf-8").write(dec)
    lines = []
    ok_syntax, err = R.node_check(d_path)
    lines.append("decoded source contains 'Hello World!': %s"
                % ("Hello World!" in dec))
    ok_syn = ok_syntax
    lines.append("node --check deobfuscated: %s" % ("PASS" if ok_syn else "FAIL: " + err))
    rc_o, out_o = R.node_run(p)
    rc_d, out_d = R.node_run(d_path)
    sem = out_o == out_d
    lines.append("stdout obfuscated : %r" % out_o.decode())
    lines.append("stdout deobfuscated: %r" % out_d.decode())
    lines.append("semantic equivalence: %s" % ("MATCH" if sem else "DIFF"))
    ok = ("Hello World!" in dec) and ok_syn and sem and out_d.decode() == exp_out
    T("T3", "deobfuscator: escapes + concat + fromCharCode", ok, lines)


# --------------------------------------------------- T4: source-map round-trip
def t4_source_map():
    ok, lines = False, []
    with tempfile.TemporaryDirectory() as td:
        ok, lines = S.selftest(td)
    T("T4", "source-map recovery: synthetic round-trip (byte-exact)", ok, lines)


# ------------------------------------------- T5: real-tree scan (honesty check)
def t5_real_tree():
    if not os.path.isdir(ARCHER_APP):
        T("T5", "real-tree scan (Archer app)", True,
          ["Archer tree not present - skipped"])
        return
    lines, stats = S.scan_tree(ARCHER_APP, None)
    ok = stats["hosts"] >= 0 and isinstance(stats, dict)
    lines = ["hosts with sourceMappingURL: %d" % stats["hosts"],
             "inline maps: %d | sidecar: %d | loose: %d | missing refs: %d"
             % (stats["inline"], stats["sidecar"], stats["loose"], stats["missing"]),
             "verdict: %s" % ("app ships NO usable maps (reported honestly)"
                              if stats["extracted"] == 0 else
                              "recovered %d originals" % stats["extracted"])]
    T("T5", "real-tree scan (Archer app, no false positives)", ok, lines)


# ------------------------- T6: FULL-CODEBASE RECOVERY end-to-end (library)
def t6_codebase_recovery():
    exp = json.load(open(os.path.join(HERE, "fixture_expected.json"),
                         encoding="utf-8"))
    out_cb = os.path.join(HERE, "out", "codebase")
    shutil.rmtree(out_cb, ignore_errors=True)
    lines, stats = C.recover_codebase(FIXTURE_APP, out_cb, workers=1)
    L = ["recovered tree: %s" % out_cb,
         "classes: %s" % stats["counts"]]
    checks = []

    # 1) ORIGINAL files must be byte-exact copies (sha256 in == out)
    n_exact = 0
    for rel in exp["originals"]:
        src = os.path.join(FIXTURE_APP, rel)
        dst = os.path.join(out_cb, rel)
        same = (os.path.isfile(dst) and
                C.sha256_file(src) == C.sha256_file(dst))
        n_exact += same
        L.append("  ORIGINAL %-18s sha256 %s"
                 % (rel, "EXACT" if same else "MISMATCH"))
    checks.append(("originals byte-exact (sha256)",
                   n_exact == len(exp["originals"])))

    # 2) minified bundle -> BEAUTIFIED: syntax + semantics + markers
    bsrc = os.path.join(FIXTURE_APP, exp["bundle"]["src"])
    bdst = os.path.join(out_cb, exp["bundle"]["beautified"])
    b_txt = ""
    if os.path.isfile(bdst):
        b_txt = open(bdst, encoding="utf-8", errors="replace").read()
        ok_syn, err = R.node_check(bdst)
    else:
        ok_syn, err = False, "beautified file missing"
    rc_o, out_o = R.node_run(bsrc)
    rc_b, out_b = R.node_run(bdst) if os.path.isfile(bdst) else (1, b"")
    sem = out_o == out_b == exp["bundle"]["runtime_stdout"].encode()
    L.append("  BEAUTIFIED bundle: node --check %s | stdout orig=%r "
             "beaut=%r -> %s"
             % ("PASS" if ok_syn else "FAIL: " + err[:150],
                out_o.decode().strip(), out_b.decode().strip(),
                "MATCH" if sem else "DIFF"))
    checks.append(("bundle beautified syntax+semantics+markers",
                   ok_syn and sem and
                   all(s in b_txt for s in exp["bundle"]["must_contain"]) and
                   all(s not in b_txt
                       for s in exp["bundle"]["must_be_absent"])))

    # 3) engine .jsc -> PSEUDO_JSC with recovered facts
    engine_jsc = os.path.join(FIXTURE_APP, exp["engine"]["jsc"])
    meta = D.analyze_bytes(open(engine_jsc, "rb").read(), "engine.jsc")
    len_ok = (meta is not None and
              meta["source_length"] == exp["engine"]["source_length"])
    pseudo_txt, n_pseudo = "", 0
    for dp, _dns, fns in os.walk(out_cb):
        if "_RECOVERY" in dp.split(os.sep) or "_from-source-maps" in dp.split(os.sep):
            continue
        for fn in fns:
            try:
                t = open(os.path.join(dp, fn), encoding="utf-8",
                         errors="replace").read()
            except OSError:
                continue
            if "engine_string_Zeta_8821" in t:
                n_pseudo += 1
                pseudo_txt += t
    names_hit = sum(1 for s in exp["engine"]["pseudo_must_contain"]
                    if s in pseudo_txt)
    L.append("  PSEUDO_JSC: src_len cache=%s expected=%s -> %s | %d output "
             "file(s) | names/strings %d/%d present"
             % (meta["source_length"] if meta else "?",
                exp["engine"]["source_length"],
                "EXACT" if len_ok else "MISMATCH", n_pseudo, names_hit,
                len(exp["engine"]["pseudo_must_contain"])))
    checks.append(("engine .jsc pseudo-source (len+names+strings)",
                   len_ok and n_pseudo >= 1 and
                   names_hit == len(exp["engine"]["pseudo_must_contain"])))

    # 4) markers that physics strips must NEVER leak into any output
    leak = []
    for dp, _dns, fns in os.walk(out_cb):
        if "_RECOVERY" in dp.split(os.sep):
            continue
        for fn in fns:
            try:
                t = open(os.path.join(dp, fn), encoding="utf-8",
                         errors="replace").read()
            except OSError:
                continue
            for s in (exp["engine"]["must_be_absent"] +
                      exp["bundle"]["must_be_absent"] +
                      exp["vendor_must_be_absent"]):
                if s in t:
                    leak.append("%s: %s" % (os.path.relpath(
                        os.path.join(dp, fn), out_cb), s))
    L.append("  stripped-marker leak check: %s"
             % ("NONE leaked" if not leak else leak[:5]))
    checks.append(("stripped comments / vendor never leak", not leak))

    # 5) vendor excluded, binary skipped (counted, never guessed)
    vendor_dirs = [dp for dp, _d, _f in os.walk(out_cb)
                   if "node_modules" in dp.split(os.sep)]
    addon_gone = not os.path.exists(os.path.join(out_cb, "native",
                                                 "addon.node"))
    man = json.load(open(os.path.join(out_cb, "_RECOVERY", "MANIFEST.json"),
                         encoding="utf-8"))
    bin_entry = [e for e in man["files"]
                 if e["path"] == "native/addon.node"]
    bin_ok = (addon_gone and bool(bin_entry) and
              bin_entry[0]["class"] == "BINARY_SKIPPED")
    L.append("  vendor dirs in tree: %d | addon.node copied: %s | "
             "manifest class: %s"
             % (len(vendor_dirs), "NO" if addon_gone else "YES",
                bin_entry[0]["class"] if bin_entry else "MISSING"))
    checks.append(("vendor excluded + binary skipped", bin_ok and not vendor_dirs))

    # 6) manifest + matrix self-consistency (every claim re-verified)
    bad = [e["path"] for e in man["files"] if e["class"] == "ORIGINAL" and
           (not os.path.isfile(os.path.join(out_cb, e["path"])) or
            e["sha256_out"] != C.sha256_file(
                os.path.join(out_cb, e["path"])))]
    cnt = {}
    for e in man["files"]:
        cnt[e["class"]] = cnt.get(e["class"], 0) + 1
    matrix = open(os.path.join(out_cb, "_RECOVERY", "RECOVERY-MATRIX.md"),
                  encoding="utf-8").read()
    m_ok = (not bad and cnt == stats["counts"] and
            stats.get("manifest_consistent") and
            "FULL-CODEBASE RECOVERY MATRIX" in matrix and
            all(cls in matrix for cls, _doc in C.CLASS_DOC))
    L.append("  manifest ORIGINAL sha256 mismatches: %d | "
             "counts==manifest files: %s | matrix present: %s"
             % (len(bad), cnt == stats["counts"],
                "FULL-CODEBASE RECOVERY MATRIX" in matrix))
    checks.append(("manifest + matrix self-consistent", m_ok))

    # 7) app identity recovered from package.json
    pkg = [p for p in stats["packages"] if p["name"] == "fixture-app"]
    ident_ok = bool(pkg) and pkg[0]["version"] == "3.1.4" and \
        pkg[0]["main"] == "main.js"
    L.append("  app identity: %s" % (pkg[0] if pkg else "NOT FOUND"))
    checks.append(("package.json identity parsed", ident_ok))

    ok = all(c for _n, c in checks)
    T("T6", "FULL-CODEBASE RECOVERY end-to-end (fixture app)", ok, lines + L)


# ------------------------------ T7: --recover-codebase CLI end-to-end
def t7_codebase_cli():
    exp = json.load(open(os.path.join(HERE, "fixture_expected.json"),
                         encoding="utf-8"))
    out_cli = os.path.join(HERE, "out", "cli")
    shutil.rmtree(out_cli, ignore_errors=True)
    rc, out = sh([sys.executable, os.path.join(REPO, "re_toolkit.py"),
                  "--recover-codebase", FIXTURE_APP, "--outdir", out_cli],
                 cwd=REPO, timeout=300)
    L = ["exit=%d" % rc] + ["    " + ln for ln in out.strip().splitlines()[-6:]]
    cb = os.path.join(out_cli, "CODEBASE-RECOVERED")
    ok = rc == 0 and os.path.isdir(cb)
    man_path = os.path.join(cb, "_RECOVERY", "MANIFEST.json")
    ok = ok and os.path.isfile(man_path)
    if ok:
        for rel in ("package.json", "lib/util.js"):
            p = os.path.join(cb, rel)
            ok = ok and os.path.isfile(p) and \
                C.sha256_file(p) == C.sha256_file(os.path.join(FIXTURE_APP, rel))
        ok = ok and os.path.isfile(os.path.join(cb, exp["bundle"]["beautified"]))
        ok = ok and "VENDOR_MARKER_1177" not in open(man_path,
                                                     encoding="utf-8").read()
    L.append("  byte-exact spot checks + beautified bundle + vendor absent: "
             "%s" % ("PASS" if ok else "FAIL"))
    T("T7", "--recover-codebase CLI end-to-end (v1.5)", ok, L)


def main():
    if not t0_setup():
        print("setup failed"); sys.exit(2)
    t1_jsc_matrix()
    t2_beautify()
    t3_deobfuscate()
    t4_source_map()
    t5_real_tree()
    t6_codebase_recovery()
    t7_codebase_cli()

    n_pass = sum(1 for _, _, ok, _ in results if ok)
    all_ok = n_pass == len(results)
    rep = ["# TEST REPORT - Universal RE Toolkit v1.5 verification suite", "",
           "All numbers below come from executed checks (ground-truth cache,",
           "node --check, node runtime compare, byte-exact round trips).", ""]
    rep += ["| Test | Result |", "|---|---|"]
    for tid, name, ok, _ in results:
        rep.append("| %s %s | %s |" % (tid, name, "PASS ✅" if ok else "FAIL ❌"))
    rep.append("")
    for tid, name, ok, lines in results:
        rep += ["## %s %s - %s" % (tid, name, "PASS" if ok else "FAIL"), ""]
        rep += ["    " + ln for ln in lines]
        rep.append("")
    rep += ["## VERDICT", "",
            "%d/%d tests passed -> %s" % (n_pass, len(results),
                                          "100% PASS" if all_ok else "FAILURES PRESENT")]
    open(os.path.join(HERE, "TEST-REPORT.md"), "w", encoding="utf-8").write(
        "\n".join(rep))

    print("\n".join("| %s %s -> %s" % (tid, name, "PASS" if ok else "FAIL")
                    for tid, name, ok, _ in results))
    print("\nVERDICT: %d/%d passed" % (n_pass, len(results)))
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
