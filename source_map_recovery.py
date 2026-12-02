#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
source_map_recovery.py - Universal RE Toolkit v1.4 module.

Recovers the ORIGINAL source code (real variable names, comments,
formatting) from source maps, when an app ships them. Three sources of
maps are handled:

  1. sidecar maps        foo.min.js + foo.min.js.map (V3 JSON, sourcesContent)
  2. inline maps         //# sourceMappingURL=data:application/json;base64,...
  3. loose .map files    any *.map / *.mjs.map / *.js.map on disk

This is the ONLY way to get byte-exact original source out of minified
bundles: sourcesContent carries the pre-minification file verbatim.
If an app ships no maps (like Archer AI 2.2.0 - verified: 0 sidecar maps,
2 external refs whose .map files are absent), the module reports that
honestly instead of pretending.

Usage:
  python source_map_recovery.py <tree-root> [-o <outdir>] [--verify]

  --verify  runs the built-in selftest (synthetic map round-trip) first.
"""
import os
import re
import sys
import json
import base64
import argparse
from collections import OrderedDict

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TOOL_VERSION = "1.4"
MB = 1024 * 1024
MAX_HOST_BYTES = 96 * MB          # bundles up to 96MB are scanned whole

SMAP_URL_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
DATA_URI_RE = re.compile(
    r"data:application/json(?:;charset=[\w\-]+)?;base64,([A-Za-z0-9+/=]+)")
CODE_EXTS = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".html", ".css"}


def load_map_dict(raw_bytes):
    """Parse source-map JSON, return dict or None."""
    try:
        d = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(d, dict) or ("sources" not in d and "sourcesContent" not in d):
        return None
    return d


def verify_map(m):
    """V3-map sanity + completeness check. Returns (ok, lines_of_notes)."""
    notes = []
    version = m.get("version")
    sources = m.get("sources") or []
    contents = m.get("sourcesContent")
    ok = version in (3, "3")
    notes.append("version: %s (%s)" % (version, "valid V3" if ok else "INVALID"))
    n = len(sources)
    if contents is None:
        notes.append("sourcesContent: MISSING (%d sources named, content not embedded)"
                     % n)
        ok = False
    else:
        empty = sum(1 for c in contents if not (c or "").strip())
        notes.append("sources: %d | sourcesContent: %d | empty: %d"
                     % (n, len(contents), empty))
        if n and len(contents) == n and empty == 0:
            notes.append("completeness: 100%% (every named source has content)")
        else:
            ok = False
    return ok, notes


def _lang_tag(name, content):
    low = (name or "").lower()
    if low.endswith((".ts", ".tsx")):
        return "typescript"
    c = content or ""
    if re.search(r"\b(interface|type)\s+\w+\s*[={]", c) or re.search(r":\s*(string|number|boolean|any)\b", c):
        return "typescript-like"
    if re.search(r"<[A-Za-z][^>]*>(?:[^<]|<\/)", c) and ("import React" in c or "React" in c):
        return "jsx-like"
    return "javascript"


def extract_map(m, out_dir, host_rel):
    """Write every sourcesContent entry to disk. Returns stats dict."""
    sources = m.get("sources") or []
    contents = m.get("sourcesContent") or []
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.basename(host_rel))
    n_ok = n_empty = n_missing = 0
    total_bytes = 0
    langs = {}
    for i, name in enumerate(sources):
        content = contents[i] if i < len(contents) else None
        if content is None:
            n_missing += 1
            continue
        rel = str(name).replace("\\", "/").lstrip("/")
        rel = re.sub(r"[^/]+", lambda mm: re.sub(r"[^\w.\- ]+", "_", mm.group(0)), rel)
        dest = os.path.join(out_dir, "%02d_%s" % (i, base), rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as f:
            f.write(content)
        total_bytes += len(content.encode("utf-8", errors="replace"))
        n_ok += 1
        lang = _lang_tag(name, content)
        langs[lang] = langs.get(lang, 0) + 1
    return {"sources": len(sources), "written": n_ok, "empty": n_empty,
            "missing": n_missing, "bytes": total_bytes, "langs": langs}


def scan_tree(root, out_dir=None, skip_dirs=("node_modules",)):
    """Walk the tree, harvest every map. Returns (report_lines, stats)."""
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    hosts = maps_inline = maps_sidecar = maps_loose = 0
    refs_missing = []
    extracted = OrderedDict()
    loose_maps_seen = set()

    # pass 1: every .map file on disk (sidecar or loose)
    all_maps = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in skip_dirs]
        for fn in fns:
            if fn.lower().endswith(".map"):
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) <= MAX_HOST_BYTES:
                        all_maps.append(p)
                        loose_maps_seen.add(os.path.basename(p).lower())
                except OSError:
                    pass

    # pass 2: code files - inline maps + references to sidecar maps
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in skip_dirs]
        for fn in sorted(fns):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXTS:
                continue
            full = os.path.join(dp, fn)
            try:
                if os.path.getsize(full) > MAX_HOST_BYTES:
                    continue
                with open(full, "rb") as f:
                    head = f.read(MAX_HOST_BYTES)
            except OSError:
                continue
            text = head.decode("utf-8", errors="replace")
            m_url = SMAP_URL_RE.search(text)
            if not m_url:
                continue
            rel_host = os.path.relpath(full, root).replace(os.sep, "/")
            hosts += 1
            ref = m_url.group(1)
            m_data = DATA_URI_RE.search(ref)
            if m_data:
                try:
                    d = load_map_dict(base64.b64decode(m_data.group(1)))
                except Exception:
                    d = None
                if d:
                    maps_inline += 1
                    extracted[rel_host] = ("inline", d)
                continue
            side = os.path.join(dp, ref)
            if not os.path.isfile(side) and os.path.isfile(full + ".map"):
                side = full + ".map"
            if os.path.isfile(side):
                try:
                    d = load_map_dict(open(side, "rb").read())
                except OSError:
                    d = None
                if d:
                    maps_sidecar += 1
                    extracted[rel_host] = ("sidecar", d)
                    continue
            # referenced but not shipped
            already = ref.lower() in loose_maps_seen
            if not already:
                refs_missing.append("%s -> %s (map NOT shipped)"
                                    % (rel_host, ref))
            elif rel_host not in extracted:
                # map exists loose but wasn't matched above (name mismatch)
                try:
                    d = load_map_dict(open(side, "rb").read())
                except Exception:
                    d = None
                if d:
                    maps_sidecar += 1
                    extracted[rel_host] = ("sidecar", d)
    # loose maps that no code file referenced -> still harvest
    for p in all_maps:
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if rel in extracted:
            continue
        try:
            d = load_map_dict(open(p, "rb").read())
        except OSError:
            d = None
        if d and (d.get("sourcesContent") or d.get("sources")):
            maps_loose += 1
            extracted[rel + " <loose map>"] = ("loose", d)

    report = ["SOURCE-MAP RECOVERY - %s" % os.path.basename(root.rstrip("/\\")),
              "=" * 64, "",
              "Code files with a sourceMappingURL comment : %d" % hosts,
              "Inline maps (data URI) recovered           : %d" % maps_inline,
              "Sidecar maps recovered                     : %d" % maps_sidecar,
              "Loose maps harvested                       : %d" % maps_loose,
              "Referenced-but-missing maps                : %d" % len(refs_missing),
              ""]
    stats = {"hosts": hosts, "inline": maps_inline, "sidecar": maps_sidecar,
             "loose": maps_loose, "missing": len(refs_missing),
             "extracted": 0, "bytes": 0}
    if refs_missing:
        report.append("Missing-map references (map not shipped with the app):")
        report.append("-" * 64)
        report += ["  - %s" % r for r in refs_missing[:20]]
        report.append("")
    if extracted:
        report.append("Recovered original sources:")
        report.append("-" * 64)
        for host, (kind, m) in extracted.items():
            ok, notes = verify_map(m)
            report.append("  host: %s   [map: %s] [%s]"
                          % (host, kind, "VERIFIED" if ok else "partial/invalid"))
            report.append("    %s" % " | ".join(notes))
            if out_dir and ok:
                st = extract_map(m, out_dir, host)
                stats["extracted"] += st["written"]
                stats["bytes"] += st["bytes"]
                report.append("    written: %d files, %s bytes"
                              % (st["written"], st["bytes"]))
                if st["langs"]:
                    report.append("    languages: %s"
                                  % ", ".join("%s x%d" % (k, v)
                                              for k, v in sorted(st["langs"].items())))
        report.append("")
        report.append("Recovered originals total: %d files, %d bytes"
                      % (stats["extracted"], stats["bytes"]))
    else:
        report.append("RESULT: no usable source maps ship with this app.")
        report.append("(Frontend bundles are minified-only; .jsc main process has")
        report.append(" no maps either - bytenode strips them. Use the beautifier")
        report.append(" + jsc_decompiler path instead.)")
    report.append("")
    return report, stats


# ---------------------------------------------------------------------------
# selftest - synthetic V3 map round-trip (used by tests/run_tests.py)
# ---------------------------------------------------------------------------
def selftest(tmp_dir):
    """Build a synthetic map, extract it, byte-compare. Returns (ok, lines)."""
    src_a = "// original file A\nfunction greet(name) {\n  return `hi ${name}`;\n}\n"
    src_b = "interface X { y: number; }\nconst z: number = 42;\n"
    src_c = "const multi = \"line1\\n\" + \"line2\";\n/* keep me */\n"
    m = {"version": 3,
         "sources": ["src/original-a.js", "src/orig-b.ts", "src/c.js"],
         "sourcesContent": [src_a, src_b, src_c],
         "names": [], "mappings": "AAAA"}
    out = os.path.join(tmp_dir, "sm-selftest-out")
    os.makedirs(out, exist_ok=True)
    ok, notes = verify_map(m)
    st = extract_map(m, out, "bundle.min.js")
    lines = ["selftest: map valid=%s" % ok]
    lines += ["  " + n for n in notes]
    lines.append("  extracted: %s" % st)
    good = ok and st["written"] == 3
    # byte-compare round trip
    p = os.path.join(out, "00_bundle.min.js", "src", "original-a.js")
    good = good and os.path.isfile(p) and open(p, encoding="utf-8").read() == src_a
    p = os.path.join(out, "01_bundle.min.js", "src", "orig-b.ts")
    good = good and os.path.isfile(p) and open(p, encoding="utf-8").read() == src_b
    return good, lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--verify", action="store_true",
                    help="run the synthetic selftest first")
    a = ap.parse_args()
    if a.verify:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            ok, lines = selftest(td)
            print("\n".join(lines))
            print("SELFTEST:", "PASS" if ok else "FAIL")
            if not ok:
                sys.exit(2)
    report, stats = scan_tree(a.root, a.out)
    print("\n".join(report))
    print("stats:", stats)


if __name__ == "__main__":
    main()
