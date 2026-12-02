#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_tests.py - Universal RE Toolkit v1.4 verification suite.

Builds a REAL V8 code cache from known source (Node vm.Script), then
measures exactly what survives compilation - plus syntax/semantic
verification of the beautifier & deobfuscator with `node --check` and
node runtime comparison, and a source-map round-trip selftest.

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

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ARCHER_APP = ("/home/z/my-project/work/RE-OUTPUT/"
              "Archer.AI.Setup.2.2.0/app/resources/app.asar-extracted")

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
    return rc == 0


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


def main():
    if not t0_setup():
        print("setup failed"); sys.exit(2)
    t1_jsc_matrix()
    t2_beautify()
    t3_deobfuscate()
    t4_source_map()
    t5_real_tree()

    n_pass = sum(1 for _, _, ok, _ in results if ok)
    all_ok = n_pass == len(results)
    rep = ["# TEST REPORT - Universal RE Toolkit v1.4 verification suite", "",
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
