#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
jsc_deep_analyzer.py - Universal RE Toolkit v1.4 module.

Deep static analysis of bytenode/V8 code-cache files (.jsc). Built on top
of jsc_decompiler.py's ground-truth-validated parsers, it answers the
question "what exactly survives compilation?" for every file:

  RECOVERED (present in the cache):
    - original source byte length (header field, exact)
    - string constant pool (Latin-1 + UTF-16): literals, URLs, env names
    - identifier-shaped strings (function names, property names, imports)
    - SFI source spans: every named function's original start..end offsets
      -> original function ORDER, NESTING and SIZE are reconstructable

  PROVABLY ABSENT (destroyed by the V8 parser before codegen):
    - comments, whitespace/formatting, local variable names, parameter
      names (stack/register slots only). The tests/run_tests.py suite
      proves this empirically against a fresh compiled cache.

Outputs per file (next to jsc_decompiler's outputs):
  *.deep.json   - machine-readable metadata
  *.layout.txt  - human-readable original function layout (tree by spans)

Usage:
  python jsc_deep_analyzer.py <file.jsc> [-o outdir]
  python jsc_deep_analyzer.py <app-tree> [-o outdir]   (batch, all .jsc)
"""
import os
import re
import sys
import json
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jsc_decompiler as J   # reuse validated parsers

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TOOL_VERSION = "1.4"


def analyze_bytes(data, file_hint=""):
    """Full metadata extraction from a .jsc byte blob. Returns dict."""
    h = J.parse_header(data)
    if not h:
        return None
    payloads = J.candidate_payloads(data, h)
    if not payloads:
        return None
    payload = payloads[0][1]
    source_len = h.get("source_length") or 0
    strings = J.carve_strings(payload)
    spans = J.extract_function_spans(payload, strings, source_len) \
        if source_len else {}

    texts = [s["text"] for s in strings]
    uniq = list(dict.fromkeys(texts))
    identifiers = [s["text"] for s in strings if s["kind"] == "identifier"]
    identifiers = list(dict.fromkeys(identifiers))
    urls = J.classify_urls(strings)
    env = [t for t in uniq if re.match(r"^[A-Z][A-Z0-9_]{4,}$", t)]

    # ---- original-source span layout (v1.4: two extraction paths) --------
    # path 1 (e33/n24 serializers): u32 pair at fixed distance from name
    # path 2 (newer 0xC0DE068x serializers): byte-packed triples
    #         (start @p, mid @p+4, end @p+8) - ground-truth exact
    span_list = []
    for name, sp in (spans or {}).items():
        span_list.append({"name": name, "start": sp["start"],
                          "end": sp["end"], "exact": bool(sp.get("exact"))})
    if not span_list and source_len:
        for p, a, b in J.extract_function_spans_triples(payload, source_len):
            span_list.append({"name": None, "start": a, "end": b,
                              "exact": True, "via": "triple-scan"})

    # layout forest: spans sorted by start; nesting depth via a stack
    ordered = sorted(span_list, key=lambda s: (s["start"], -s["end"]))
    forest = []
    stack = []
    for sp in ordered:
        while stack and stack[-1]["end"] <= sp["start"]:
            stack.pop()
        depth = len(stack)
        stack.append(sp)
        forest.append({
            "name": sp.get("name"),
            "start": sp["start"], "end": sp["end"],
            "size": sp["end"] - sp["start"], "depth": depth,
            "exact": bool(sp.get("exact")),
        })

    return {
        "file": file_hint,
        "header": {
            "magic": "0x%08X" % h["magic"],
            "version_hash": "0x%08X" % h["version_hash"],
            "layout": h.get("layout"),
            "payload_offset": h.get("payload_offset"),
            "payload_length": h.get("payload_length"),
            "file_size": h.get("file_size"),
        },
        "source_length": source_len,
        "counts": {
            "strings": len(uniq),
            "identifiers": len(identifiers),
            "urls": len(urls),
            "env_names": len(env),
            "functions_with_span": len(forest),
            "exact_spans": sum(1 for f in forest if f["exact"]),
        },
        "urls": urls[:200],
        "env_names": env[:100],
        "identifiers": identifiers[:2000],
        "function_layout": forest,
    }


def layout_text(meta, file_hint=""):
    """Human-readable original-layout report + the recoverable/lost matrix."""
    lines = ["JSC DEEP ANALYSIS - %s" % (file_hint or meta.get("file", "?")),
             "=" * 64, ""]
    if not meta:
        lines.append("not a V8 code cache (no 0xC0DE header)")
        return "\n".join(lines)
    c = meta["counts"]
    lines.append("cache header   : %s  layout=%s  payload=%dB"
                 % (meta["header"]["magic"], meta["header"]["layout"],
                    meta["header"]["payload_length"] or 0))
    lines.append("original source length: %d bytes [EXACT - header field]"
                 % meta["source_length"])
    lines.append("string constants     : %d unique" % c["strings"])
    lines.append("identifier strings   : %d" % c["identifiers"])
    lines.append("functions with source span: %d (exact: %d)"
                 % (c["functions_with_span"], c["exact_spans"]))
    lines.append("")
    if meta["function_layout"]:
        lines.append("ORIGINAL FUNCTION LAYOUT (source order / nesting):")
        lines.append("-" * 64)
        for k, f in enumerate(meta["function_layout"]):
            lines.append("  %s%s  %d..%d  (%d chars) %s"
                         % ("    " * f["depth"],
                            f["name"] or "function#%d" % k,
                            f["start"], f["end"], f["size"],
                            "[exact]" if f["exact"] else "[approx]"))
        lines.append("")
    if meta["urls"]:
        lines.append("Endpoints/URLs in constant pool (first 15):")
        lines.append("-" * 64)
        lines += ["  - %s" % u for u in meta["urls"][:15]]
        lines.append("")
    if meta["env_names"]:
        lines.append("ENV-style names in constant pool (first 15):")
        lines.append("-" * 64)
        lines += ["  - %s" % e for e in meta["env_names"][:15]]
        lines.append("")
    lines.append("RECOVERY MATRIX (proven by tests/run_tests.py):")
    lines.append("-" * 64)
    lines.append("  original source byte length   : RECOVERED (exact)")
    lines.append("  string literals / URLs / env  : RECOVERED (full pool)")
    lines.append("  function names                : RECOVERED (SFI name strings)")
    lines.append("  function source spans/order   : RECOVERED (pair or triple scan)")
    lines.append("  closure-captured variable names: RECOVERED (ScopeInfo)")
    lines.append("  non-captured locals & params  : NOT IN CACHE (register slots)")
    lines.append("  comments                      : NOT IN CACHE (parser strips)")
    lines.append("  whitespace / formatting       : NOT IN CACHE")
    return "\n".join(lines)


def analyze_file(path, out_dir=None):
    data = open(path, "rb").read()
    meta = analyze_bytes(data, os.path.basename(path))
    if meta is None:
        return None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        base = os.path.basename(path)
        with open(os.path.join(out_dir, base + ".deep.json"), "w",
                  encoding="utf-8") as f:
            json.dump(meta, f, indent=1, ensure_ascii=False)
        with open(os.path.join(out_dir, base + ".layout.txt"), "w",
                  encoding="utf-8") as f:
            f.write(layout_text(meta, base) + "\n")
    return meta


def batch_deep(appdir, out_dir, max_files=2000,
               skip_dirs=("node_modules", ".git")):
    """Analyze every .jsc under appdir. Returns (summary_lines, stats)."""
    os.makedirs(out_dir, exist_ok=True)
    n = ok = 0
    tot_strings = tot_funcs = tot_exact = 0
    tot_ids = 0
    biggest = []
    for dp, dns, fns in os.walk(appdir):
        dns[:] = [d for d in dns if d not in skip_dirs]
        for fn in sorted(fns):
            if not fn.lower().endswith(".jsc") or n >= max_files:
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, appdir).replace(os.sep, "/")
            n += 1
            try:
                meta = analyze_file(full, out_dir)
            except Exception:
                meta = None
            if not meta:
                continue
            ok += 1
            c = meta["counts"]
            tot_strings += c["strings"]
            tot_funcs += c["functions_with_span"]
            tot_exact += c["exact_spans"]
            tot_ids += c["identifiers"]
            biggest.append((meta["source_length"], rel, c))
    lines = ["JSC DEEP-ANALYSIS SUMMARY - %s" % os.path.basename(appdir.rstrip("/\\")),
             "=" * 64, "",
             ".jsc files analyzed      : %d/%d" % (ok, n),
             "unique strings recovered : %d" % tot_strings,
             "identifier strings       : %d" % tot_ids,
             "function spans recovered : %d (exact: %d)" % (tot_funcs, tot_exact),
             ""]
    if biggest:
        biggest.sort(reverse=True)
        lines.append("Top 15 files by original source length:")
        lines.append("-" * 64)
        for slen, rel, c in biggest[:15]:
            lines.append("  %8d B src  %3d funcs  %s" % (slen, c["functions_with_span"], rel))
    lines.append("")
    lines.append("Per-file outputs: *.deep.json + *.layout.txt (in %s)"
                 % os.path.basename(out_dir))
    lines.append("")
    stats = {"files": n, "ok": ok, "strings": tot_strings,
             "identifiers": tot_ids, "spans": tot_funcs, "exact": tot_exact}
    return lines, stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("-o", "--out", default=None)
    a = ap.parse_args()
    if os.path.isdir(a.target):
        out = a.out or "JSC-DEEP"
        lines, stats = batch_deep(a.target, out)
        print("\n".join(lines))
        print("stats:", stats)
    else:
        meta = analyze_file(a.target, a.out)
        print(layout_text(meta, os.path.basename(a.target)))


if __name__ == "__main__":
    main()
