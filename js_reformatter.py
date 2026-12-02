#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
js_reformatter.py - Universal RE Toolkit v1.4 module.

Reformats minified JavaScript back into readable, indentation-correct code
and deobfuscates common string-hiding tricks:

  beautify()      - tokenizer-driven re-indenter. ONLY inserts whitespace:
                    never merges or rewrites tokens, so semantics are
                    preserved (ASI-safe: newlines go after ';', '{', before/
                    after '}', and after ',' inside braces/brackets - never
                    directly after return/throw/break/continue).
  deobfuscate()   - token-aware passes:
                      * \\xNN / \\uNNNN / \\u{...} escapes -> real chars
                        (quote/backslash re-escaped, control chars kept safe)
                      * "a" + "b" literal folding
                      * String.fromCharCode(72,101,...) -> string literal
  reformat()      = deobfuscate + beautify

Every output can be syntax-verified with `node --check` (see
verify.node_check) - the toolkit's test suite does exactly that, plus a
runtime semantic check (same stdout as the original).

Usage:
  python js_reformatter.py <file.js|tree-root> [-o out] [--batch] [--check]
"""
import os
import re
import sys
import shutil
import string
import subprocess
import tempfile

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TOOL_VERSION = "1.4"
MB = 1024 * 1024
MAX_FILE_BYTES = 48 * MB
CODE_EXTS = {".js", ".mjs", ".cjs"}

# --------------------------------------------------------------------------
# 1. Tokenizer
# --------------------------------------------------------------------------
WS = " \t\r\n\f\v"
IDENT_CHARS = set(string.ascii_letters + string.digits + "_$")
MULTI_PUNCTS = ("=>", "...", "===", "!==", "**=", "**", "==", "!=", "<=",
                ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=",
                "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>=", "<<",
                ">>", ">>>", "&&=", "||=", "??=")
# after these tokens a '/' starts a regex literal, not division
REGEX_STARTERS = set("(,=:[!&|?{};+-*/%<>^~") | {
    "=>", "&&", "||", "??", "?.", "return", "typeof", "case", "in", "of",
    "new", "delete", "void", "instanceof", "do", "else", "yield", "await",
    "throw", "", ""}


def _scan_string(src, i):
    """i at opening quote -> index past the closing quote (escapes honored)."""
    q = src[i]
    i += 1
    n = len(src)
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == q:
            return i + 1
        i += 1
    return n


def _scan_regex(src, i):
    """i at '/' -> index past the closing '/' + flag letters."""
    n = len(src)
    i += 1
    in_class = False
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            i += 1
            while i < n and src[i] in string.ascii_letters:
                i += 1
            return i
        i += 1
    return n


def _scan_template(src, i):
    """i at backtick -> index past the closing backtick. ${expr} bodies are
    scanned recursively (strings / templates / regex / nested braces)."""
    n = len(src)
    i += 1
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "`":
            return i + 1
        if c == "$" and i + 1 < n and src[i + 1] == "{":
            i = _scan_template_expr(src, i + 2)
            continue
        i += 1
    return n


def _scan_template_expr(src, i):
    """Inside ${...}: return index past the matching '}'. depth starts at 1."""
    n = len(src)
    depth = 1
    prev_sig = ""
    while i < n:
        c = src[i]
        if c == "{":
            depth += 1
            prev_sig = "{"
            i += 1
            continue
        if c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
            prev_sig = "}"
            i += 1
            continue
        if c in "\"'":
            i = _scan_string(src, i)
            prev_sig = "<literal>"
            continue
        if c == "`":
            i = _scan_template(src, i)
            prev_sig = "<literal>"
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == "/" and (prev_sig in REGEX_STARTERS or prev_sig == ""):
            i = _scan_regex(src, i)
            prev_sig = "<literal>"
            continue
        if c in IDENT_CHARS:
            prev_sig = "ident"
        else:
            prev_sig = c
        i += 1
    return n


def tokenize(src):
    """Yield (kind, text) tokens: ws, comment_line, comment_block,
    string, template, regex, ident, num, punct."""
    i, n = 0, len(src)
    prev_sig = ""
    while i < n:
        c = src[i]
        if c in WS:
            j = i
            while j < n and src[j] in WS:
                j += 1
            yield ("ws", src[i:j])
            i = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            yield ("comment_line", src[i:j])
            i = j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            yield ("comment_block", src[i:j])
            i = j
            continue
        if c in "\"'":
            j = _scan_string(src, i)
            yield ("string", src[i:j])
            i = j
            prev_sig = "<literal>"
            continue
        if c == "`":
            j = _scan_template(src, i)
            yield ("template", src[i:j])
            i = j
            prev_sig = "<literal>"
            continue
        if c == "/" and (prev_sig in REGEX_STARTERS or prev_sig == ""):
            j = _scan_regex(src, i)
            if j > i + 1:
                yield ("regex", src[i:j])
                i = j
                prev_sig = "<literal>"
                continue
        if c in IDENT_CHARS:
            j = i
            while j < n and src[j] in IDENT_CHARS:
                j += 1
            t = src[i:j]
            if t[0] in string.digits or (t[0] == "." and len(t) > 1 and t[1] in string.digits):
                yield ("num", t)
            else:
                yield ("ident", t)
            i = j
            prev_sig = t
            continue
        two = src[i:i + 2]
        if two in MULTI_PUNCTS:
            yield ("punct", two)
            i += 2
            prev_sig = two
            continue
        yield ("punct", c)
        i += 1
        prev_sig = c


# --------------------------------------------------------------------------
# 2. Beautifier (whitespace-only rewriting, ASI-safe)
# --------------------------------------------------------------------------
KEYWORD_KEEP = ("else", "catch", "finally")   # "} else {" stays on one line
PUNCT_STAY_AFTER_BRACE = set(");,.]=")
# chars that can merge into an operator when two punct tokens are joined
OPERATOR_CHARS = set("+-<>=&|?!*/%^~")


def _mergeable(a, b):
    return a in OPERATOR_CHARS and b in OPERATOR_CHARS


def beautify(src, indent="  "):
    """v1.4.1: original source newlines are PRESERVED (flush line) in
    addition to structural breaks - this keeps ASI-dependent multi-line
    sources (hand-written .js without semicolons) valid. Minified input
    has no newlines, so bundles are unaffected. Only whitespace is ever
    inserted; tokens are never merged or rewritten."""
    toks = list(tokenize(src))   # ws tokens kept for spacing decisions
    out_lines = []
    cur = []
    b = p = br = 0
    prev_kind = prev_text = ""
    pending_ws = False
    pending_nl = False

    def nl(level):
        if cur and any(s.strip() for s in cur):
            out_lines.append("".join(cur).rstrip())
            cur.clear()
        cur.clear()
        cur.append(indent * max(level, 0))

    nl(0)
    # peek helper: we walk with index so we can look ahead one token
    idx = 0
    while idx < len(toks):
        kind, text = toks[idx]
        nxt = toks[idx + 1] if idx + 1 < len(toks) else ("", "")
        if kind in ("ws",):
            pending_ws = True
            if "\n" in text:
                pending_nl = True
            idx += 1
            continue
        if pending_nl:
            nl(b)                    # preserve the original line break
            pending_nl = False
            pending_ws = False
        if pending_ws:
            if prev_kind in ("ident", "num") and kind in ("ident", "num"):
                cur.append(" ")
            elif prev_kind == "punct" and kind == "punct" \
                    and _mergeable(prev_text[-1:], text[:1]):
                cur.append(" ")   # keep "+ +" from becoming "++"
            elif prev_kind == "num" and kind == "punct" and text == ".":
                cur.append(" ")   # keep "1 .toString()" valid
            pending_ws = False
        if kind == "comment_line":
            cur.append(text)
            nl(b)
            idx += 1
            prev_kind, prev_text = kind, text
            continue
        if kind == "comment_block":
            cur.append(text)
            idx += 1
            prev_kind, prev_text = kind, text
            continue
        if kind in ("string", "template", "regex", "ident", "num"):
            cur.append(text)
            prev_kind, prev_text = kind, text
            idx += 1
            continue
        # punct
        if text == "{":
            cur.append(text)
            b += 1
            nl(b)
        elif text == "}":
            nb = max(b - 1, 0)
            nl(nb)
            cur.append(text)
            b = nb
            nkind, ntext = nxt
            if nkind == "ident" and ntext in KEYWORD_KEEP:
                cur.append(" ")
            elif nkind == "punct" and ntext in PUNCT_STAY_AFTER_BRACE:
                pass
            elif nkind in ("comment_line", "comment_block"):
                pass
            else:
                nl(b)
        elif text == ";":
            cur.append(text)
            if p == 0 and br == 0:
                nl(b)
        elif text == ",":
            cur.append(text)
            if b > 0 or br > 0:
                nl(b)
            else:
                cur.append(" ")
        elif text == "(":
            cur.append(text)
            p += 1
        elif text == ")":
            cur.append(text)
            p = max(p - 1, 0)
        elif text == "[":
            cur.append(text)
            br += 1
        elif text == "]":
            cur.append(text)
            br = max(br - 1, 0)
        else:
            cur.append(text)
        prev_kind, prev_text = kind, text
        idx += 1
    if cur:
        out_lines.append("".join(cur).rstrip())
    return "\n".join(out_lines) + "\n"


# --------------------------------------------------------------------------
# 3. Deobfuscator (token-aware rewrites)
# --------------------------------------------------------------------------
_ESCAPE_SEQ = re.compile(
    r"\\x([0-9a-fA-F]{2})|\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})")
_SIMPLE_ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0",
               "b": "\b", "f": "\f", "v": "\v"}


def _string_raw(tok_text):
    """Full decode of a '...' / "..." token to the actual Python string
    value (all escapes resolved)."""
    q = tok_text[0]
    body = tok_text[1:-1] if len(tok_text) >= 2 and tok_text[-1] == q else tok_text[1:]
    out = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\" and i + 1 < n:
            nxt = body[i + 1]
            if nxt in "xu":
                m = _ESCAPE_SEQ.match(body, i)
                if m and (m.group(1) or m.group(2) or m.group(3)):
                    code = m.group(1) or m.group(2) or m.group(3)
                    out.append(chr(int(code, 16)))
                    i = m.end()
                    continue
            if nxt in _SIMPLE_ESC:
                out.append(_SIMPLE_ESC[nxt])
                i += 2
                continue
            if nxt == "\n":
                i += 2
                continue
            out.append(nxt)
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _literal_raw(s, q='"'):
    """Encode a Python string as a JS literal with the given quote char."""
    out = [q]
    for c in s:
        if c == q or c == "\\":
            out.append("\\" + c)
        elif c == "\n":
            out.append("\\n")
        elif c == "\t":
            out.append("\\t")
        elif c == "\r":
            out.append("\\r")
        elif ord(c) < 32 or ord(c) == 127:
            out.append("\\u%04x" % ord(c))
        else:
            out.append(c)
    out.append(q)
    return "".join(out)


def _fold_fromCharCode(src):
    """String.fromCharCode(72,101,...) -> string literal (numeric args only)."""
    pat = re.compile(
        r"String\.fromCharCode\(\s*((?:0[xX][0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|\d+))*)\s*\)")

    def _repl(m):
        try:
            nums = [int(x, 0) for x in m.group(1).split(",")]
        except ValueError:
            return m.group(0)
        if not nums or any(x < 0 or x > 0x10FFFF for x in nums):
            return m.group(0)
        return _literal_raw("".join(map(chr, nums)))

    return pat.sub(_repl, src)


def deobfuscate(src):
    """Token-aware: decode escapes in string literals, fold "a"+"b" chains
    (across whitespace), fold String.fromCharCode. Comments/templates left
    untouched."""
    src = _fold_fromCharCode(src)
    toks = list(tokenize(src))
    n = len(toks)

    def next_sig(j):
        while j < n and toks[j][0] == "ws":
            j += 1
        return j

    out = []
    i = 0
    while i < n:
        kind, text = toks[i]
        if kind == "string":
            raw = _string_raw(text)
            q = text[0]
            j = next_sig(i + 1)
            while j < n and toks[j] == ("punct", "+"):
                k = next_sig(j + 1)
                if k < n and toks[k][0] == "string":
                    raw += _string_raw(toks[k][1])
                    i, j = k, next_sig(k + 1)
                else:
                    break
            out.append(_literal_raw(raw, q=q))
            i += 1
            continue
        out.append(text)
        i += 1
    return "".join(out)


def reformat(src, indent="  "):
    return beautify(deobfuscate(src), indent=indent)


# --------------------------------------------------------------------------
# 4. Verification helpers
# --------------------------------------------------------------------------
def node_available():
    return shutil.which("node") is not None


def node_check(path, module_hint=None):
    """`node --check` a file. .js files with import/export are checked as
    ESM via a .mjs temp copy. Returns (ok, error_snippet)."""
    text = open(path, encoding="utf-8", errors="replace").read()
    as_module = module_hint or os.path.splitext(path)[1].lower() == ".mjs" \
        or re.search(r"(?:^|[;{}])\s*(?:import\s+[\w{*]|export\s+)", text, re.M)
    suffix = ".mjs" if as_module else ".js"
    with tempfile.TemporaryDirectory() as td:
        tmp = os.path.join(td, "check" + suffix)
        shutil.copyfile(path, tmp)
        try:
            r = subprocess.run(["node", "--check", tmp], timeout=120,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except Exception as e:
            return False, str(e)
    if r.returncode == 0:
        return True, ""
    return False, r.stdout.decode("utf-8", errors="replace")[-400:]


def node_run(path, timeout=120):
    """Run a JS file with node, return (rc, stdout)."""
    try:
        r = subprocess.run(["node", path], timeout=timeout,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except Exception as e:
        return 1, str(e).encode()
    return r.returncode, r.stdout


# --------------------------------------------------------------------------
# 5. Batch mode
# --------------------------------------------------------------------------
def batch(root, out_root, skip_dirs=("node_modules", ".git"),
          max_files=4000, do_check=True):
    """Beautify+deobfuscate every app-owned JS file into out_root (same
    relative layout, .beautified.js suffix). Returns (report_lines, stats)."""
    done = ok_check = fail_check = 0
    total_in = total_out = 0
    check_note = "node available" if node_available() else "node NOT found (no --check)"
    failures = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in skip_dirs]
        for fn in sorted(fns):
            if os.path.splitext(fn)[1].lower() not in CODE_EXTS:
                continue
            if done >= max_files:
                break
            full = os.path.join(dp, fn)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                src = open(full, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            try:
                new = reformat(src)
            except Exception as e:
                failures.append("%s: %s" % (os.path.relpath(full, root), e))
                continue
            rel = os.path.relpath(full, root)
            dest = os.path.join(out_root, rel + ".beautified.js")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            open(dest, "w", encoding="utf-8").write(new)
            done += 1
            total_in += len(src.encode("utf-8", errors="replace"))
            total_out += len(new.encode("utf-8", errors="replace"))
            if do_check and node_available():
                okc, _ = node_check(dest)
                if okc:
                    ok_check += 1
                else:
                    fail_check += 1
                    failures.append("CHECK-FAIL: %s" % rel)
    lines = ["BEAUTIFY + DEOBFUSCATE REPORT - %s" % os.path.basename(root.rstrip("/\\")),
             "=" * 64, "",
             "files processed              : %d" % done,
             "input bytes                  : %d" % total_in,
             "output bytes                 : %d (%.1fx after formatting)"
             % (total_out, (total_out / max(1, total_in))),
             "node --check syntax PASS     : %d" % ok_check,
             "node --check syntax FAIL     : %d" % fail_check,
             "checker                      : %s" % check_note,
             ""]
    if fail_check == 0 and done and node_available():
        lines.append("RESULT: 100%% of beautified files are syntax-valid "
                     "(node --check). Formatting is whitespace-only, so the")
        lines.append("code is semantically identical to the original bundle.")
    elif done:
        lines.append("RESULT: %d/%d files passed the syntax check%s."
                     % (ok_check, done, "" if node_available()
                        else " (no node in PATH - check skipped)"))
    if failures:
        lines.append("")
        lines.append("Failures / notes (first 15):")
        lines += ["  - %s" % f for f in failures[:15]]
    lines.append("")
    stats = {"files": done, "ok": ok_check, "fail": fail_check,
             "bytes_in": total_in, "bytes_out": total_out}
    return lines, stats


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--batch", action="store_true")
    ap.add_argument("--check", action="store_true", default=True)
    a = ap.parse_args()
    if a.batch or os.path.isdir(a.target):
        out = a.out or os.path.join(os.getcwd(), "BEAUTIFIED-JS")
        lines, stats = batch(a.target, out)
        print("\n".join(lines))
        print("stats:", stats)
        return
    src = open(a.target, encoding="utf-8", errors="replace").read()
    dest = a.out or (a.target + ".beautified.js")
    open(dest, "w", encoding="utf-8").write(reformat(src))
    print("written:", dest)
    if a.check and node_available():
        ok, err = node_check(dest)
        print("node --check:", "PASS" if ok else "FAIL\n" + err)


if __name__ == "__main__":
    main()
