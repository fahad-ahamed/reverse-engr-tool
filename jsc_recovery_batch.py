#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
jsc_recovery_batch.py - Universal RE Toolkit v1.6 module.

Bytecode-level recovery for every .jsc in an app tree (V8 13.0-era
code caches, e.g. Electron 33): validated BytecodeArray extraction,
opcode disassembly, constant pools, string inventory.

Usage:
  python jsc_recovery_batch.py <app-tree> [-o OUTDIR]

Writes <out>/<rel>.functions.txt per file + <out>/summary.json.
"""
import os
import sys
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jsc_bytecode_extract as X





def main():
    import argparse
    ap = argparse.ArgumentParser(description="v1.6 bytecode-level .jsc recovery")
    ap.add_argument("appdir", help="app tree containing .jsc files")
    ap.add_argument("-o", "--out", default="JSC-BYTECODE-RECOVERY")
    args = ap.parse_args()
    electron_dir = args.appdir
    out = args.out
    table = X.load_table()
    os.makedirs(out, exist_ok=True)
    files = []
    for dp, _dns, fns in os.walk(electron_dir):
        for fn in fns:
            if fn.endswith(".jsc"):
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, electron_dir)
                files.append((rel, full))
    files.sort()
    print("files: %d" % len(files), flush=True)

    summary = []
    tot_bca = tot_code = tot_sfi = tot_str = 0
    for rel, full in files:
        try:
            sc = X.extract(full, table)
        except Exception as e:
            summary.append({"file": rel, "error": str(e)[:120]})
            print("ERR %s: %s" % (rel, e), flush=True)
            continue
        nbca = len(sc.bcas)
        ncode = sum(b["length"] for b in sc.bcas)
        nsfi = len(sc.sfis)
        nstr = len(sc.strings)
        tot_bca += nbca
        tot_code += ncode
        tot_sfi += nsfi
        tot_str += nstr
        linked = sum(1 for s in sc.sfis
                     if s["fd_index"] is not None
                     and any(b["index"] == s["fd_index"] for b in sc.bcas))
        out_lines = []
        out_lines.append("JSC BYTECODE RECOVERY - %s" % rel)
        out_lines.append("=" * 64)
        out_lines.append("functions (validated bytecode arrays): %d" % nbca)
        out_lines.append("shared function info records       : %d (linked: %d)"
                         % (nsfi, linked))
        out_lines.append("bytecode bytes                     : %d" % ncode)
        out_lines.append("string constants (validated)       : %d" % nstr)
        out_lines.append("")
        # functions: bytecode + pool
        for bi, b in enumerate(sc.bcas):
            out_lines.append("-" * 64)
            out_lines.append("function#%d  backref=%d  code=%dB  "
                             "params(reg)=%d  frame=%d  pool=%s"
                             % (bi, b["index"], b["length"],
                                b["parameter_size"], b["frame_size"],
                                (b["pool"]["length"] if b.get("pool")
                                 else "-")))
            out_lines.append("  code sha256: %s" % b["sha256"])
            pt = X.pool_text(b)
            if pt:
                out_lines.append(pt)
            out_lines.append("  bytecode:")
            out_lines.append(X.disasm_text(b))
        # strings
        out_lines.append("")
        out_lines.append("string constants:")
        for s in sc.strings:
            t = s["text"] if len(s["text"]) <= 120 else \
                s["text"][:120] + "..."
            out_lines.append("  - %r%s" % (t, " [2B]" if s["two_byte"]
                                           else ""))
        outpath = os.path.join(out, rel + ".functions.txt")
        os.makedirs(os.path.dirname(outpath), exist_ok=True)
        with open(outpath, "w",
                  encoding="utf-8", errors="replace") as f:
            f.write("\n".join(out_lines) + "\n")
        summary.append({"file": rel, "bcas": nbca, "code_bytes": ncode,
                        "sfis": nsfi, "linked": linked, "strings": nstr})
        print("OK %-52s bca=%-3d code=%-7d sfi=%-3d str=%d"
              % (rel, nbca, ncode, nsfi, nstr), flush=True)

    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump({"files": summary,
                   "totals": {"bcas": tot_bca, "code_bytes": tot_code,
                              "sfis": tot_sfi, "strings": tot_str}}, f,
                  indent=1)
    print("", flush=True)
    print("TOTALS: bcas=%d code_bytes=%d sfis=%d strings=%d"
          % (tot_bca, tot_code, tot_sfi, tot_str), flush=True)


if __name__ == "__main__":
    main()
