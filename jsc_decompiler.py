#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 jsc_decompiler.py - V8 bytecode (.jsc / bytenode code cache) decompiler
 Universal RE Toolkit v1.2 upgrade module.

 What it does (offline, pure Python, no V8 build required):
   1. Parses the V8 code-cache header (magic/version/source/flag hashes,
      payload length, checksum).
   2. Carves the string constant pool out of the serialized snapshot
      (Latin-1 + UTF-16 strings, URLs, endpoint names, env vars, ...).
   3. Disassembles V8 Ignition bytecode with an exact opcode table derived
      from `node --print-bytecode` (V8 13.6 / Node 24 baseline) plus
      auto-calibration against the producing V8 (prefix-mode variants).
   4. Reconstructs pseudo-JavaScript source from the bytecode: loads,
      stores, property access with REAL property names, calls with arity,
      constructors, closures, arithmetic, control flow, returns.
   5. Writes .header.txt / .strings.txt / .disasm.txt / .pseudo.js per file
      and an aggregated DECOMPILE-REPORT.md in batch mode.

 Honest scope (stated in every output):
   - Output is a high-fidelity SKELETON: real strings, property names,
     call shapes and control flow. Original formatting, comments and
     variable names are NOT recoverable from bytecode alone.
   - Constant-pool indices are mapped heuristically (flagged [approx]).

 CLI:
   python3 jsc_decompiler.py <file.jsc | dir> [-o OUTDIR]
                             [--table auto|n24|n24-strict|minimal]
                             [--no-pseudo] [--quiet] [--max N]
 Usage from re_toolkit.py (STAGE 6.7):
   batch_decompile(appdir, outdir) -> stats dict
============================================================================
"""
import os
import re
import sys
import json
import struct
import argparse
from collections import OrderedDict

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TOOL_VERSION = "1.4"

# ===========================================================================
# 1. V8 code-cache header
# ===========================================================================
KNOWN_MAGICS = (0xC0DE066D, 0xC0DE0666, 0xC0DE0667)


def parse_header(data):
    """Parse V8 code cache header. Returns dict or None if not a code cache.
    Layouts auto-detected (V8 grew the header over versions):
      24B: magic|ver|source|flag|paylen@16|chk@20          -> payload @24
      28B: magic|ver|source|flag|rochk@16|paylen@20|chk@24 -> payload @28
      32B: ...paylen@20, payload @32 (V8 13.4-era, verified on Electron 33)
    """
    if len(data) < 40:
        return None
    magic = struct.unpack_from("<I", data, 0)[0]
    if (magic & 0xFFFF0000) != 0xC0DE0000:
        return None
    ver, src, flags = struct.unpack_from("<3I", data, 4)
    h = {
        "magic": magic, "version_hash": ver, "source_hash": src,
        # v1.3 ground truth (empirically verified on Node 24/V8 13.6):
        # the "source_hash" field at offset 8 stores the ORIGINAL SOURCE
        # BYTE LENGTH (validated across +1/+2 char source mutations).
        "source_length": src,
        "flag_hash": flags, "layout": None, "payload_offset": None,
        "payload_length": None, "checksum": None, "ro_checksum": None,
        "file_size": len(data),
    }
    for off, name in ((28, "V8>=11 (28B header)"),
                      (32, "V8 13.4-era (32B header)"),
                      (24, "classic (24B header)")):
        paylen = struct.unpack_from("<I", data, 20)[0] \
            if off in (28, 32) else struct.unpack_from("<I", data, 16)[0]
        if paylen == len(data) - off and paylen > 0:
            h.update(layout=name, payload_offset=off, payload_length=paylen)
            if off >= 28:
                h["ro_checksum"] = struct.unpack_from("<I", data, 16)[0]
                h["checksum"] = struct.unpack_from("<I", data, 24)[0]
            else:
                h["checksum"] = struct.unpack_from("<I", data, 20)[0]
            return h
    h.update(layout="assumed-32B (length mismatch)",
             payload_offset=32, payload_length=len(data) - 32,
             ro_checksum=struct.unpack_from("<I", data, 16)[0],
             checksum=struct.unpack_from("<I", data, 24)[0])
    return h


def candidate_payloads(data, h):
    """Resolve the payload offset. When the header's paylen field matches
    exactly one offset, use it; when ambiguous (padded caches), try the
    plausible offsets and let coverage decide."""
    n = len(data)
    matches = []
    for off in (28, 32, 24):
        field = 20 if off in (28, 32) else 16
        if off + 100 > n:
            continue
        paylen = int.from_bytes(data[field:field + 4], "little")
        if paylen == n - off:
            matches.append(off)
    if len(matches) == 1:
        return [(matches[0], data[matches[0]:])]
    if len(matches) > 1:
        return [(o, data[o:]) for o in matches]
    # no exact match: try best-guess offsets
    out = []
    for off in (h["payload_offset"], 32, 28, 24):
        if 24 <= off and off + 100 <= n and (not out or out[-1][0] != off):
            out.append((off, data[off:]))
    return out


# ===========================================================================
# 2. String pool carving
# ===========================================================================
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RUN = re.compile(
    (rb"(?:[\x20-\x7e]\x00){4,}").replace(rb"){4,}", rb"){4,}"))

_URL_RE = re.compile(r"^(https?|ws|wss|file|chrome|electron|data)://", re.I)
_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{4,}$")
_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{1,63}$")


def carve_strings(payload):
    """Extract likely string constants (Latin-1 and UTF-16LE) from payload."""
    out = OrderedDict()          # offset -> (text, is_utf16)
    for m in _ASCII_RUN.finditer(payload):
        s, o = m.group(0), m.start()
        # reject runs that are pure hex/binary noise
        if len(set(s)) < 3:
            continue
        out[o] = (s.decode("latin-1"), False)
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", payload):
        o = m.start()
        if o in out:
            continue
        out[o] = (m.group(0).decode("utf-16-le"), True)

    strings = []
    for o, (text, u16) in out.items():
        t = text.strip()
        if not t or len(t) < 3:
            continue
        kind = "text"
        if _URL_RE.match(t):
            kind = "url"
        elif _ENV_RE.match(t):
            kind = "env"
        elif _IDENT_RE.match(t) and len(t) >= 3:
            kind = "identifier"
        elif re.match(r"^\d+\.\d+\.\d+", t):
            kind = "version"
        strings.append({"off": o, "text": t, "kind": kind, "u16": u16})
    return strings


# ===========================================================================
# 2.5 SFI source-span extraction (v1.3)
# ---------------------------------------------------------------------------
# Ground truth (Node 24 / V8 13.6, empirically verified with differential
# cache analysis): for every SharedFunctionInfo the serializer writes a
# pair of u32s (start, end) a fixed distance BEFORE the function-name
# string:
#     start = offset of the function's '(' (param list)
#     end   = offset one past the closing '}'
# Both are offsets into the ORIGINAL source, whose byte length is the
# header "source_hash" field. Validated against source mutations that
# shifted positions by +1/+2 chars: the u32s tracked exactly.
#
#   - Node 24 (V8 13.6): distance = 21 bytes (pair end -> name start)
#     -> spans are EXACT (selftest-validated).
#   - Electron 33 (V8 13.0): SFI layout has several variants; pairs are
#     found at distances 21/13/12/16. Filtered by source-plausibility
#     (non-cache-aligned values, min span) + a nesting-forest check
#     (real spans never partially overlap) -> spans are approximate.
#
# Consequence: the ORIGINAL function layout (order, nesting, source spans)
# is largely recoverable from the code cache - not just strings.
# ===========================================================================

# pair-end -> name-start distance, preference order (n24 exact first)
SPAN_DISTANCES = (21, 13, 12, 16)


def _pair_ok(a, b, source_len):
    """Plausibility filters for a candidate (start, end) source span.
    Cache-internal junk values are typically small or 512-aligned
    (snapshot object alignment); real source offsets rarely are."""
    return (a < b and 16 <= a and b <= source_len
            and (b - a) >= 24 and (b - a) < source_len
            and a % 512 != 0 and b % 512 != 0)


def extract_function_spans(payload, strings, source_len):
    """Map name-string offset -> (start, end) original-source span.
    Returns dict: name_text -> {"start", "end", "name_off", "exact"}.
    "exact" = found at the Node-24-validated distance (d=21).
    A nesting-forest validation drops candidates that partially overlap
    an open span (real function spans nest or are disjoint)."""
    cands = []
    for s in strings:
        if s["kind"] != "identifier":
            continue
        o = s["off"]
        for d in SPAN_DISTANCES:
            p = o - 8 - d
            if p < 0 or p + 8 > len(payload):
                continue
            a, b = struct.unpack_from("<2I", payload, p)
            if _pair_ok(a, b, source_len):
                cands.append({"text": s["text"], "name_off": o,
                              "start": a, "end": b, "exact": d == 21})
                break
    # forest validation: sort by (start asc, end desc), keep a span only
    # if it is fully nested in or disjoint from all open spans
    cands.sort(key=lambda c: (c["start"], -c["end"]))
    spans = {}
    stack = []  # (end)
    for c in cands:
        while stack and stack[-1] <= c["start"]:
            stack.pop()
        if stack and c["end"] > stack[-1]:
            continue  # partial overlap -> not a real function span
        stack.append(c["end"])
        spans[c["text"]] = {"start": c["start"], "end": c["end"],
                            "name_off": c["name_off"], "exact": c["exact"]}
    return spans


def classify_urls(strings):
    urls = [s["text"] for s in strings if s["kind"] == "url"]
    seen, uniq = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq


def extract_function_spans_triples(payload, source_len):
    """v1.4: span extraction for the newer serializer layout (observed on
    Node 24.2x `vm.Script.createCachedData()`, magic 0xC0DE0689): spans are
    BYTE-PACKED TRIPLES (start u32 @p, mid u32 @p+4, end u32 @p+8), NOT
    adjacent to the name string at a fixed distance like the e33/n24 layout
    (distance scan finds nothing there).
    Ground truth (tests/run_tests.py): on a 700-byte source with 3 functions
    the byte-wise triple scan + nesting-forest validation finds EXACTLY the
    3 true spans - zero false positives, exact (start, end) values.
    Returns list of (payload_offset, start, end)."""
    if not source_len or len(payload) < 16:
        return []
    n = min(len(payload) - 12, 32 * 1024 * 1024)
    u32 = struct.Struct("<I").unpack_from
    cands = []
    for p in range(n):
        a = u32(payload, p)[0]
        if a < 16 or a >= source_len:
            continue
        b = u32(payload, p + 8)[0]
        if b <= a or b > source_len or (b - a) < 24:
            continue
        if a % 512 == 0 or b % 512 == 0:
            continue
        cands.append((p, a, b))
    # nesting-forest validation: real function spans nest or are disjoint -
    # candidates partially overlapping an open span are cache junk
    cands.sort(key=lambda c: (c[1], -c[2]))
    kept = []
    stack = []
    for p, a, b in cands:
        while stack and stack[-1] <= a:
            stack.pop()
        if stack and b > stack[-1]:
            continue
        stack.append(b)
        kept.append((p, a, b))
    return kept


# ===========================================================================
# 3. Opcode tables
# ---------------------------------------------------------------------------
# Baseline: exact values derived from `node --print-bytecode` (Node 24 /
# V8 13.6). Entries marked obs=True are empirically confirmed; others are
# structural fills from the bytecodes.h enumeration (low risk: rare ops).
# Prefix encodings: Wide = 0x00, ExtraWide = 0x01 (modern V8 >= 10.7);
# legacy layouts use 0xFE / 0xFF - auto-detected per file by scoring.
# ===========================================================================
WIDE_FRONT, XWIDE_FRONT = 0x00, 0x01
WIDE_BACK, XWIDE_BACK = 0xFE, 0xFF

# operand kinds: scalable(reg, idx, uidx, imm) scale x1/x2/x4 by prefix;
# fixed: tag=1, rtid=2(runtime id), loop4=4
_T = {
    "reg": "S", "idx": "U", "uidx": "U", "imm": "S", "rcount": "U",
    "jidx": "S",
    "tag": "F1", "rtid": "F2", "loop4": "F4",
}

# (name, opcode, (operands...), observed?)
OPS_N24 = [
    # -- prefixes (handled specially) --------------------------------------
    ("Wide", WIDE_FRONT, (), True),
    ("ExtraWide", XWIDE_FRONT, (), True),
    # -- transfers / accumulators ------------------------------------------
    ("Ldar", 0x0B, ("reg",), True),
    ("LdaZero", 0x0C, (), True),
    ("LdaSmi", 0x0D, ("imm",), True),
    ("LdaUndefined", 0x0E, (), True),
    ("LdaNull", 0x0F, (), True),
    ("LdaTheHole", 0x10, (), True),
    ("LdaTrue", 0x11, (), True),
    ("LdaFalse", 0x12, (), True),
    ("LdaConstant", 0x13, ("idx",), True),
    ("LdaContextSlot", 0x14, ("reg", "idx", "uidx"), True),
    ("LdaContextSlotNoCell", 0x15, ("reg", "idx", "uidx"), False),
    ("LdaImmutableContextSlot", 0x16, ("reg", "idx", "uidx"), True),
    ("LdaCurrentContextSlot", 0x17, ("idx",), True),
    ("LdaCurrentContextSlotNoCell", 0x18, ("idx",), False),
    ("LdaImmutableCurrentContextSlot", 0x19, ("idx",), True),
    ("Star", 0x1A, ("reg",), True),
    ("Mov", 0x1B, ("reg", "reg"), True),
    ("PushContext", 0x1C, ("reg",), True),
    ("PopContext", 0x1D, ("reg",), True),
    # -- tests ---------------------------------------------------------------
    ("TestReferenceEqual", 0x1E, ("reg",), True),
    ("TestUndetectable", 0x1F, ("idx",), True),
    ("TestNull", 0x20, (), False),
    ("TestUndefined", 0x21, (), False),
    ("TestTypeOf", 0x22, ("idx",), True),
    # -- globals / lookups ---------------------------------------------------
    ("LdaGlobal", 0x23, ("idx", "uidx"), True),
    ("LdaGlobalInsideTypeof", 0x24, ("idx", "uidx"), True),
    ("StaContextSlot", 0x25, ("reg", "idx", "uidx"), False),
    ("StaContextSlotNoCell", 0x26, ("reg", "idx", "uidx"), False),
    ("StaCurrentContextSlot", 0x27, ("idx",), True),
    ("StaCurrentContextSlotNoCell", 0x28, ("idx",), False),
    ("StaImmutableContextSlot", 0x29, ("reg", "idx", "uidx"), False),
    ("StaImmutableCurrentContextSlot", 0x2A, ("idx",), False),
    ("LdaLookupSlot", 0x2B, ("idx",), True),
    ("LdaLookupContextSlot", 0x2C, ("idx", "uidx", "uidx"), False),
    ("LdaLookupGlobalSlot", 0x2D, ("idx", "uidx", "uidx"), False),
    ("LdaLookupGlobalSlotInsideTypeof", 0x2E, ("idx", "uidx", "uidx"), False),
    ("StaLookupSlot", 0x32, ("idx", "uidx"), True),
    # -- property access ------------------------------------------------------
    ("GetNamedProperty", 0x33, ("reg", "idx", "idx"), True),
    ("GetNamedPropertyFromSuper", 0x34, ("reg", "idx", "idx"), False),
    ("GetKeyedProperty", 0x35, ("reg", "idx"), True),
    ("DefineKeyedOwnPropertyInLiteral", 0x36, ("reg", "reg", "idx", "idx"), False),
    ("GetNamedPropertyNoCell", 0x37, ("reg", "idx", "idx"), False),
    ("GetKeyedPropertyNoCell", 0x38, ("reg", "idx"), False),
    ("SetNamedProperty", 0x39, ("reg", "idx", "idx"), True),
    ("DefineNamedOwnProperty", 0x3A, ("reg", "idx", "idx"), True),
    ("SetKeyedProperty", 0x3B, ("reg", "reg", "idx"), True),
    ("DefineKeyedOwnProperty", 0x3C, ("reg", "reg", "idx", "idx"), True),
    ("StaInArrayLiteral", 0x3D, ("reg", "reg", "idx"), True),
    ("SetKeyedPropertyNoCell", 0x3E, ("reg", "reg", "idx"), False),
    # -- arithmetic / bitwise -------------------------------------------------
    ("Add", 0x3F, ("reg", "idx"), True),
    ("Sub", 0x40, ("reg", "idx"), True),
    ("Mul", 0x41, ("reg", "idx"), True),
    ("Div", 0x42, ("reg", "idx"), True),
    ("Mod", 0x43, ("reg", "idx"), True),
    ("Exp", 0x44, ("reg", "idx"), True),
    ("BitwiseOr", 0x45, ("reg", "idx"), True),
    ("BitwiseXor", 0x46, ("reg", "idx"), True),
    ("BitwiseAnd", 0x47, ("reg", "idx"), True),
    ("ShiftLeft", 0x48, ("reg", "idx"), True),
    ("ShiftRight", 0x49, ("reg", "idx"), True),
    ("ShiftRightLogical", 0x4A, ("reg", "idx"), True),
    ("AddSmi", 0x4B, ("imm", "idx"), True),
    ("SubSmi", 0x4C, ("imm", "idx"), False),
    ("MulSmi", 0x4D, ("imm", "idx"), True),
    ("DivSmi", 0x4E, ("imm", "idx"), False),
    ("ModSmi", 0x4F, ("imm", "idx"), False),
    ("ExpSmi", 0x50, ("imm", "idx"), False),
    ("BitwiseOrSmi", 0x51, ("imm", "idx"), False),
    ("BitwiseXorSmi", 0x52, ("imm", "idx"), False),
    ("BitwiseAndSmi", 0x53, ("imm", "idx"), False),
    ("ShiftLeftSmi", 0x54, ("imm", "idx"), False),
    ("ShiftRightSmi", 0x55, ("imm", "idx"), False),
    ("ShiftRightLogicalSmi", 0x56, ("imm", "idx"), False),
    ("Inc", 0x57, ("idx",), True),
    ("Dec", 0x58, ("idx",), True),
    ("Negate", 0x59, ("idx",), True),
    ("BitwiseNot", 0x5A, ("idx",), True),
    ("ToBooleanLogicalNot", 0x5B, (), True),
    ("LogicalNot", 0x5C, (), True),
    ("TypeOf", 0x5D, ("idx",), True),
    ("DeletePropertyStrict", 0x5E, ("idx",), False),
    ("DeletePropertySloppy", 0x5F, ("idx",), True),
    # -- classes / calls -------------------------------------------------------
    ("GetSuperConstructor", 0x60, ("reg",), False),
    ("FindNonDefaultConstructorOrConstruct", 0x61, ("reg", "reg", "idx"), True),
    ("CallNoReceive", 0x62, ("reg", "reg", "reg", "idx"), False),
    ("CallProperty", 0x63, ("reg", "reg", "rcount", "idx"), True),
    ("CallProperty0", 0x64, ("reg", "reg", "idx"), True),
    ("CallProperty1", 0x65, ("reg", "reg", "reg", "idx"), True),
    ("CallProperty2", 0x66, ("reg", "reg", "reg", "reg", "idx"), True),
    ("CallUndefinedReceiver", 0x67, ("reg", "rcount", "idx"), True),
    ("CallUndefinedReceiver0", 0x68, ("reg", "idx"), True),
    ("CallUndefinedReceiver1", 0x69, ("reg", "reg", "idx"), True),
    ("CallUndefinedReceiver2", 0x6A, ("reg", "reg", "reg", "idx"), True),
    ("CallWithSpread", 0x6B, ("reg", "reg", "rcount", "idx"), False),
    ("CallRuntime", 0x6C, ("rtid", "rcount", "reg"), True),
    ("CallRuntimeForPair", 0x6D, ("rtid", "rcount", "reg", "reg"), False),
    ("CallJSRuntime", 0x6E, ("rtid", "rcount", "reg"), False),
    ("InvokeIntrinsic", 0x6F, ("rtid", "rcount", "reg"), True),
    ("Construct", 0x70, ("reg", "reg", "rcount", "idx"), True),
    ("ConstructWithSpread", 0x71, ("reg", "reg", "rcount", "idx"), False),
    ("ConstructForwardAllArgs", 0x72, ("reg", "reg", "idx"), False),
    # -- comparisons -----------------------------------------------------------
    ("TestEqual", 0x73, ("reg", "idx"), True),
    ("TestEqualStrict", 0x74, ("reg", "idx"), True),
    ("TestLessThan", 0x75, ("reg", "idx"), True),
    ("TestGreaterThan", 0x76, ("reg", "idx"), True),
    ("TestLessThanOrEqual", 0x77, ("reg", "idx"), True),
    ("TestGreaterThanOrEqual", 0x78, ("reg", "idx"), True),
    ("TestInstanceOf", 0x79, ("reg", "idx"), True),
    ("TestIn", 0x7A, ("reg", "idx"), True),
    # -- conversions -----------------------------------------------------------
    ("ToName", 0x7B, (), True),
    ("CreateObjectLiteralNoCell", 0x7C, ("idx", "idx", "imm"), False),
    ("ToNumeric", 0x7D, ("idx",), True),
    ("ToObject", 0x7E, ("idx",), True),
    ("ToString", 0x7F, (), True),
    # -- literals / closures -----------------------------------------------------
    ("CreateRegExpLiteral", 0x81, ("idx", "idx", "imm"), True),
    ("CreateArrayLiteral", 0x82, ("idx", "idx", "imm"), True),
    ("CreateArrayFromIterable", 0x83, (), True),
    ("CreateEmptyArrayLiteral", 0x84, ("idx",), False),
    ("CreateObjectLiteral", 0x85, ("idx", "idx", "imm"), True),
    ("CreateEmptyObjectLiteral", 0x86, (), True),
    ("CreateEmptyArrayLiteralNoCell", 0x87, ("idx",), False),
    ("CreateObjectLiteralNoCell2", 0x88, ("idx", "idx", "imm"), False),
    ("CreateClosure", 0x89, ("idx", "uidx", "tag"), True),
    ("CreateBlockContext", 0x8A, ("idx",), True),
    ("CreateCatchContext", 0x8B, ("reg", "idx"), True),
    ("CreateFunctionContext", 0x8C, ("idx", "uidx"), True),
    ("CreateFunctionContextNoCell", 0x8D, ("idx", "uidx"), False),
    ("CreateWithContext", 0x8E, ("reg", "idx"), True),
    ("CreateMappedArguments", 0x8F, (), True),
    ("CreateUnmappedArguments", 0x90, (), False),
    ("CreateRestParameter", 0x91, (), True),
    # -- control flow --------------------------------------------------------------
    ("JumpLoop", 0x92, ("jidx", "idx", "idx"), True),
    ("Jump", 0x93, ("jidx",), True),
    ("JumpConstant", 0x94, ("idx",), False),
    ("JumpIfTrueConstant", 0x95, ("idx",), False),
    ("JumpIfFalseConstant", 0x96, ("idx",), False),
    ("JumpIfToBooleanTrueConstant", 0x97, ("idx",), False),
    ("JumpIfToBooleanFalseConstant", 0x98, ("idx",), False),
    ("JumpIfNullConstant", 0x99, ("idx",), False),
    ("JumpIfUndefinedConstant", 0x9A, ("idx",), False),
    ("JumpIfNotUndefinedConstant", 0x9B, ("idx",), False),
    ("JumpIfUndefinedOrNullConstant", 0x9C, ("idx",), False),
    ("JumpIfJSReceiverConstant", 0x9D, ("idx",), False),
    ("JumpIfForInDoneConstant", 0x9E, ("idx", "idx", "idx"), False),
    ("SwitchOnSmiNoFeedbackConstant", 0x9F, ("idx", "uidx", "idx"), False),
    ("JumpIfToBooleanTrue", 0xA0, ("jidx",), True),
    ("JumpIfToBooleanFalse", 0xA1, ("jidx",), True),
    ("JumpIfTrue", 0xA2, ("jidx",), True),
    ("JumpIfFalse", 0xA3, ("jidx",), True),
    ("JumpIfNull", 0xA4, ("jidx",), False),
    ("JumpIfNotNull", 0xA5, ("jidx",), False),
    ("JumpIfUndefined", 0xA6, ("jidx",), True),
    ("JumpIfNotUndefined", 0xA7, ("jidx",), True),
    ("JumpIfUndefinedOrNull", 0xA8, ("jidx",), True),
    ("JumpIfJSReceiver", 0xA9, ("jidx",), True),
    ("JumpIfForInDone", 0xAA, ("jidx", "reg", "reg"), True),
    ("SwitchOnSmiNoFeedback", 0xAB, ("idx", "uidx", "idx"), True),
    # -- for-in ---------------------------------------------------------------
    ("ForInEnumerate", 0xAC, ("reg",), True),
    ("ForInPrepare", 0xAD, ("reg", "idx"), True),
    ("ForInNext", 0xAE, ("reg", "reg", "reg", "idx"), True),
    ("ForInStep", 0xAF, ("reg",), True),
    # -- exceptions / generators --------------------------------------------------
    ("SetPendingMessage", 0xB0, (), True),
    ("Throw", 0xB1, (), True),
    ("ReThrow", 0xB2, (), True),
    ("Return", 0xB3, (), True),
    ("ThrowReferenceErrorIfHole", 0xB4, ("reg",), True),
    ("ThrowSuperNotCalledIfHole", 0xB5, (), True),
    ("ThrowSuperAlreadyCalledIfNotHole", 0xB6, (), True),
    ("ThrowIfNotSuperConstructor", 0xB7, ("reg",), True),
    ("SwitchOnGeneratorState", 0xB8, ("reg", "idx", "uidx"), True),
    ("SuspendGenerator", 0xB9, ("reg", "reg", "rcount", "idx"), True),
    ("ResumeGenerator", 0xBA, ("reg", "reg", "rcount"), True),
    ("GetIterator", 0xBB, ("reg", "idx", "idx"), True),
    # -- short stars -------------------------------------------------------------
    ("Star15", 0xBF, (), True), ("Star14", 0xC0, (), True),
    ("Star13", 0xC1, (), True), ("Star12", 0xC2, (), True),
    ("Star11", 0xC3, (), True), ("Star10", 0xC4, (), True),
    ("Star9", 0xC5, (), True), ("Star8", 0xC6, (), True),
    ("Star7", 0xC7, (), True), ("Star6", 0xC8, (), True),
    ("Star5", 0xC9, (), True), ("Star4", 0xCA, (), True),
    ("Star3", 0xCB, (), True), ("Star2", 0xCC, (), True),
    ("Star1", 0xCD, (), True), ("Star0", 0xCE, (), True),
]

# debug/special ops occupying 0x02..0x0A in modern V8 (verified from the
# V8 13.0 bytecodes.h: Wide, ExtraWide, DebugBreakWide, DebugBreakExtraWide,
# DebugBreak0..6, then Ldar at 0x0B)
DEBUG_OPS = {n: 0x02 + i for i, n in enumerate(
    ["DebugBreakWide", "DebugBreakExtraWide", "DebugBreak0", "DebugBreak1",
     "DebugBreak2", "DebugBreak3", "DebugBreak4", "DebugBreak5",
     "DebugBreak6"])}


def _build_table(observed_only=False):
    t = {}
    for name, op, operands, obs in OPS_N24:
        if observed_only and not obs:
            continue
        kinds = tuple(_T[k] for k in operands)
        t[op] = (name, kinds, operands, obs)
    if not observed_only:
        for name, op in DEBUG_OPS.items():
            t[op] = (name, (), (), False)
    return t


# ---------------------------------------------------------------------------
# Electron 33 / V8 13.0.245.25-electron.0 - derived EXACTLY the same way from
# `ELECTRON_RUN_AS_NODE=1 electron --no-lazy --print-bytecode`.
# This is the producing V8 of Archer AI 2.2.0 (version_hash 0x941DC555).
# ---------------------------------------------------------------------------
OPS_E33 = [
    ("Wide", WIDE_FRONT, (), True),
    ("ExtraWide", XWIDE_FRONT, (), True),
    ("Ldar", 0x0B, ("reg",), True),
    ("LdaZero", 0x0C, (), True),
    ("LdaSmi", 0x0D, ("imm",), True),
    ("LdaUndefined", 0x0E, (), True),
    ("LdaNull", 0x0F, (), True),
    ("LdaTheHole", 0x10, (), True),
    ("LdaTrue", 0x11, (), True),
    ("LdaFalse", 0x12, (), True),
    ("LdaConstant", 0x13, ("idx",), True),
    ("LdaContextSlot", 0x14, ("reg", "idx", "uidx"), True),
    ("LdaImmutableContextSlot", 0x15, ("reg", "idx", "uidx"), True),
    ("LdaCurrentContextSlot", 0x16, ("idx",), True),
    ("LdaImmutableCurrentContextSlot", 0x17, ("idx",), True),
    ("Star", 0x18, ("reg",), True),
    ("Mov", 0x19, ("reg", "reg"), True),
    ("PushContext", 0x1A, ("reg",), True),
    ("PopContext", 0x1B, ("reg",), True),
    ("TestReferenceEqual", 0x1C, ("reg",), True),
    ("TestUndetectable", 0x1D, ("idx",), True),
    ("TestNull", 0x1E, (), True),
    ("TestUndefined", 0x1F, (), True),
    ("TestTypeOf", 0x20, ("idx",), True),
    ("LdaGlobal", 0x21, ("idx", "uidx"), True),
    ("LdaGlobalInsideTypeof", 0x22, ("idx", "uidx"), True),
    ("StaGlobal", 0x23, ("idx", "uidx"), False),
    ("StaContextSlot", 0x24, ("reg", "idx", "uidx"), True),
    ("StaCurrentContextSlot", 0x25, ("idx",), True),
    ("StaScriptContextSlot", 0x26, ("reg", "idx", "uidx"), True),
    ("StaCurrentScriptContextSlot", 0x27, ("idx",), True),
    ("LdaLookupSlot", 0x28, ("idx",), True),
    ("LdaLookupContextSlot", 0x29, ("idx", "uidx", "uidx"), True),
    ("LdaLookupGlobalSlot", 0x2A, ("idx", "uidx", "uidx"), True),
    ("LdaLookupSlotInsideTypeof", 0x2B, ("idx",), True),
    ("LdaLookupContextSlotInsideTypeof", 0x2C, ("idx", "uidx", "uidx"), True),
    ("LdaLookupGlobalSlotInsideTypeof", 0x2D, ("idx", "uidx", "uidx"), True),
    ("StaLookupSlot", 0x2E, ("idx", "uidx"), True),
    ("GetNamedProperty", 0x2F, ("reg", "idx", "idx"), True),
    ("GetNamedPropertyFromSuper", 0x30, ("reg", "idx", "idx"), True),
    ("GetKeyedProperty", 0x31, ("reg", "idx"), True),
    ("GetEnumeratedKeyedProperty", 0x32, ("reg", "reg", "reg", "idx"), True),
    ("LdaModuleVariable", 0x33, ("imm", "uidx"), True),
    ("StaModuleVariable", 0x34, ("imm", "uidx"), True),
    ("SetNamedProperty", 0x35, ("reg", "idx", "idx"), True),
    ("DefineNamedOwnProperty", 0x36, ("reg", "idx", "idx"), True),
    ("SetKeyedProperty", 0x37, ("reg", "reg", "idx"), True),
    ("DefineKeyedOwnProperty", 0x38, ("reg", "reg", "idx", "idx"), True),
    ("StaInArrayLiteral", 0x39, ("reg", "reg", "idx"), True),
    ("DefineKeyedOwnPropertyInLiteral", 0x3A, ("reg", "reg", "idx", "idx"), True),
    ("Add", 0x3B, ("reg", "idx"), True),
    ("Sub", 0x3C, ("reg", "idx"), True),
    ("Mul", 0x3D, ("reg", "idx"), True),
    ("Div", 0x3E, ("reg", "idx"), True),
    ("Mod", 0x3F, ("reg", "idx"), True),
    ("Exp", 0x40, ("reg", "idx"), True),
    ("BitwiseOr", 0x41, ("reg", "idx"), True),
    ("BitwiseXor", 0x42, ("reg", "idx"), True),
    ("BitwiseAnd", 0x43, ("reg", "idx"), True),
    ("ShiftLeft", 0x44, ("reg", "idx"), True),
    ("ShiftRight", 0x45, ("reg", "idx"), True),
    ("ShiftRightLogical", 0x46, ("reg", "idx"), True),
    ("AddSmi", 0x47, ("imm", "idx"), True),
    ("SubSmi", 0x48, ("imm", "idx"), True),
    ("MulSmi", 0x49, ("imm", "idx"), True),
    ("DivSmi", 0x4A, ("imm", "idx"), True),
    ("ModSmi", 0x4B, ("imm", "idx"), True),
    ("ExpSmi", 0x4C, ("imm", "idx"), True),
    ("BitwiseOrSmi", 0x4D, ("imm", "idx"), True),
    ("BitwiseXorSmi", 0x4E, ("imm", "idx"), True),
    ("BitwiseAndSmi", 0x4F, ("imm", "idx"), True),
    ("ShiftLeftSmi", 0x50, ("imm", "idx"), True),
    ("ShiftRightSmi", 0x51, ("imm", "idx"), True),
    ("ShiftRightLogicalSmi", 0x52, ("imm", "idx"), True),
    ("Inc", 0x53, ("idx",), True),
    ("Dec", 0x54, ("idx",), True),
    ("Negate", 0x55, ("idx",), True),
    ("BitwiseNot", 0x56, ("idx",), True),
    ("ToBooleanLogicalNot", 0x57, (), True),
    ("LogicalNot", 0x58, (), True),
    ("TypeOf", 0x59, ("idx",), True),
    ("DeletePropertyStrict", 0x5A, ("idx",), True),
    ("DeletePropertySloppy", 0x5B, ("idx",), True),
    ("GetSuperConstructor", 0x5C, ("reg",), True),
    ("FindNonDefaultConstructorOrConstruct", 0x5D, ("reg", "reg", "idx"), True),
    ("CallAnyReceiver", 0x5E, ("reg", "reg", "rcount", "idx"), True),
    ("CallProperty", 0x5F, ("reg", "reg", "rcount", "idx"), True),
    ("CallProperty0", 0x60, ("reg", "reg", "idx"), True),
    ("CallProperty1", 0x61, ("reg", "reg", "reg", "idx"), True),
    ("CallProperty2", 0x62, ("reg", "reg", "reg", "reg", "idx"), True),
    ("CallUndefinedReceiver", 0x63, ("reg", "rcount", "idx"), True),
    ("CallUndefinedReceiver0", 0x64, ("reg", "idx"), True),
    ("CallUndefinedReceiver1", 0x65, ("reg", "reg", "idx"), True),
    ("CallUndefinedReceiver2", 0x66, ("reg", "reg", "reg", "idx"), True),
    ("CallWithSpread", 0x67, ("reg", "reg", "rcount", "idx"), True),
    ("CallRuntime", 0x68, ("rtid", "rcount", "reg"), True),
    ("CallRuntimeForPair", 0x69, ("rtid", "rcount", "reg", "reg"), True),
    ("CallJSRuntime", 0x6A, ("rtid", "rcount", "reg"), True),
    ("InvokeIntrinsic", 0x6B, ("rtid", "rcount", "reg"), True),
    ("Construct", 0x6C, ("reg", "reg", "rcount", "idx"), True),
    ("ConstructWithSpread", 0x6D, ("reg", "reg", "rcount", "idx"), True),
    ("ConstructForwardAllArgs", 0x6E, ("reg", "reg", "idx"), True),
    ("TestEqual", 0x6F, ("reg", "idx"), True),
    ("TestEqualStrict", 0x70, ("reg", "idx"), True),
    ("TestLessThan", 0x71, ("reg", "idx"), True),
    ("TestGreaterThan", 0x72, ("reg", "idx"), True),
    ("TestLessThanOrEqual", 0x73, ("reg", "idx"), True),
    ("TestGreaterThanOrEqual", 0x74, ("reg", "idx"), True),
    ("TestInstanceOf", 0x75, ("reg", "idx"), True),
    ("TestIn", 0x76, ("reg", "idx"), True),
    ("ToName", 0x77, (), True),
    ("ToNumber", 0x78, ("idx",), True),
    ("ToNumeric", 0x79, ("idx",), True),
    ("ToObject", 0x7A, ("idx",), True),
    ("ToString", 0x7B, (), True),
    ("ToBoolean", 0x7C, (), True),
    ("CreateRegExpLiteral", 0x7D, ("idx", "idx", "imm"), True),
    ("CreateArrayLiteral", 0x7E, ("idx", "idx", "imm"), True),
    ("CreateArrayFromIterable", 0x7F, (), True),
    ("CreateEmptyArrayLiteral", 0x80, ("idx",), True),
    ("CreateObjectLiteral", 0x81, ("idx", "idx", "imm"), True),
    ("CreateEmptyObjectLiteral", 0x82, (), True),
    ("CloneObject", 0x83, ("reg", "idx", "idx"), True),
    ("GetTemplateObject", 0x84, ("idx", "uidx"), True),
    ("CreateClosure", 0x85, ("idx", "uidx", "tag"), True),
    ("CreateBlockContext", 0x86, ("idx",), True),
    ("CreateCatchContext", 0x87, ("reg", "idx"), True),
    ("CreateFunctionContext", 0x88, ("idx", "uidx"), True),
    ("CreateEvalContext", 0x89, ("idx", "uidx"), True),
    ("CreateWithContext", 0x8A, ("reg", "idx"), True),
    ("CreateMappedArguments", 0x8B, (), True),
    ("CreateUnmappedArguments", 0x8C, (), True),
    ("CreateRestParameter", 0x8D, (), True),
    ("JumpLoop", 0x8E, ("jidx", "idx", "idx"), True),
    ("Jump", 0x8F, ("jidx",), True),
    ("JumpConstant", 0x90, ("idx",), True),
    ("JumpIfNullConstant", 0x91, ("idx",), True),
    ("JumpIfNotNullConstant", 0x92, ("idx",), True),
    ("JumpIfUndefinedConstant", 0x93, ("idx",), True),
    ("JumpIfNotUndefinedConstant", 0x94, ("idx",), False),
    ("JumpIfUndefinedOrNullConstant", 0x95, ("idx",), False),
    ("JumpIfTrueConstant", 0x96, ("idx",), True),
    ("JumpIfFalseConstant", 0x97, ("idx",), True),
    ("JumpIfJSReceiverConstant", 0x98, ("idx",), False),
    ("JumpIfToBooleanTrueConstantX", 0x99, ("idx",), False),
    ("JumpIfToBooleanTrueConstant", 0x9A, ("idx",), True),
    ("JumpIfToBooleanFalseConstant", 0x9B, ("idx",), True),
    ("JumpIfToBooleanTrue", 0x9C, ("jidx",), True),
    ("JumpIfToBooleanFalse", 0x9D, ("jidx",), True),
    ("JumpIfTrue", 0x9E, ("jidx",), True),
    ("JumpIfFalse", 0x9F, ("jidx",), True),
    ("JumpIfNull", 0xA0, ("jidx",), True),
    ("JumpIfNotNull", 0xA1, ("jidx",), True),
    ("JumpIfUndefined", 0xA2, ("jidx",), True),
    ("JumpIfNotUndefined", 0xA3, ("jidx",), True),
    ("JumpIfUndefinedOrNull", 0xA4, ("jidx",), True),
    ("JumpIfJSReceiver", 0xA5, ("jidx",), True),
    ("JumpIfForInDone", 0xA6, ("jidx", "reg", "reg"), True),
    ("SwitchOnSmiNoFeedback", 0xA7, ("idx", "uidx", "idx"), True),
    ("ForInEnumerate", 0xA8, ("reg",), True),
    ("ForInPrepare", 0xA9, ("reg", "idx"), True),
    ("ForInNext", 0xAA, ("reg", "reg", "reg", "idx"), True),
    ("ForInStep", 0xAB, ("reg",), True),
    ("SetPendingMessage", 0xAC, (), True),
    ("Throw", 0xAD, (), True),
    ("ReThrow", 0xAE, (), True),
    ("Return", 0xAF, (), True),
    ("ThrowReferenceErrorIfHole", 0xB0, ("reg",), True),
    ("ThrowSuperNotCalledIfHole", 0xB1, (), True),
    ("ThrowSuperAlreadyCalledIfNotHole", 0xB2, (), True),
    ("ThrowIfNotSuperConstructor", 0xB3, ("reg",), True),
    ("SwitchOnGeneratorState", 0xB4, ("reg", "idx", "uidx"), True),
    ("SuspendGenerator", 0xB5, ("reg", "reg", "rcount", "idx"), True),
    ("ResumeGenerator", 0xB6, ("reg", "reg", "rcount"), True),
    ("GetIterator", 0xB7, ("reg", "idx", "idx"), True),
    ("Debugger", 0xB8, (), True),
    ("IncBlockCounter", 0xB9, ("idx",), True),
    ("Abort", 0xBA, ("idx",), True),
    ("Star15", 0xBB, (), True), ("Star14", 0xBC, (), True),
    ("Star13", 0xBD, (), True), ("Star12", 0xBE, (), True),
    ("Star11", 0xBF, (), True), ("Star10", 0xC0, (), True),
    ("Star9", 0xC1, (), True), ("Star8", 0xC2, (), True),
    ("Star7", 0xC3, (), True), ("Star6", 0xC4, (), True),
    ("Star5", 0xC5, (), True), ("Star4", 0xC6, (), True),
    ("Star3", 0xC7, (), True), ("Star2", 0xC8, (), True),
    ("Star1", 0xC9, (), True), ("Star0", 0xCA, (), True),
]


def _build_table_from(lst, observed_only=False):
    t = {}
    for name, op, operands, obs in lst:
        if observed_only and not obs:
            continue
        kinds = tuple(_T[k] for k in operands)
        t[op] = (name, kinds, operands, obs)
    if not observed_only:
        for name, op in DEBUG_OPS.items():
            t[op] = (name, (), (), False)
    return t


TABLES = {
    "n24": _build_table_from(OPS_N24, False),        # Node 24 / V8 13.6
    "n24-strict": _build_table_from(OPS_N24, True),
    "e33": _build_table_from(OPS_E33, False),        # Electron 33 / V8 13.0
    "e33-strict": _build_table_from(OPS_E33, True),
}
# "minimal": conservative subset - only high-frequency structural ops,
# used to validate unknown versions without any guesswork.
_MIN_CORE = {op: v for op, v in TABLES["e33"].items() if v[3]}
TABLES["minimal"] = _MIN_CORE

# producing-V8 fingerprint: version_hash -> preferred table
VERSION_HINTS = {
    0x941DC555: "e33",   # Electron 33 / V8 13.0.245.25-electron.0
}

RETURN_OPS = {op for op, v in TABLES["e33"].items() if v[0] in ("Return",)}
PREFIX_MODES = {"front": (WIDE_FRONT, XWIDE_FRONT), "back": (WIDE_BACK, XWIDE_BACK)}

SCALE_BYTES = {"S": (1, 2, 4), "U": (1, 2, 4), "F1": (1, 1, 1),
               "F2": (2, 2, 2), "F4": (4, 4, 4)}


# ===========================================================================
# 4. Instruction decoder
# ===========================================================================
def _sval(bs, off, n):
    """signed little-endian int of n bytes"""
    if n == 1:
        v = bs[off]
        return v - 256 if v > 127 else v
    return int.from_bytes(bs[off:off + n], "little", signed=True)


def _uval(bs, off, n):
    return int.from_bytes(bs[off:off + n], "little", signed=False)


class Insn(object):
    __slots__ = ("off", "end", "name", "opcode", "vals", "scale", "kinds",
                 "ops")

    def __init__(self, off, end, name, opcode, vals, scale, kinds=(), ops=()):
        self.off, self.end, self.name = off, end, name
        self.opcode, self.vals, self.scale = opcode, vals, scale
        self.kinds = kinds
        self.ops = ops


def decode_at(bs, off, table, prefix_mode):
    """Decode one instruction at bs[off]. Returns Insn or None."""
    n = len(bs)
    if off >= n:
        return None
    wide, xwide = PREFIX_MODES[prefix_mode]
    scale = 1
    op = bs[off]
    cur = off + 1
    if op in (wide, xwide):
        scale = 2 if op == wide else 4
        if cur >= n:
            return None
        op = bs[cur]
        cur += 1
    ent = table.get(op)
    if ent is None:
        return None
    name, kinds, operands, _ = ent
    vals = []
    for k in kinds:
        try:
            if k in ("S", "U"):
                w = SCALE_BYTES[k][scale - 1]
                vals.append(_sval(bs, cur, w) if k == "S" else _uval(bs, cur, w))
            elif k == "F1":
                vals.append(bs[cur])
            elif k == "F2":
                vals.append(_uval(bs, cur, 2))
            elif k == "F4":
                vals.append(_uval(bs, cur, 4))
            else:  # unknown kind
                return None
            cur += SCALE_BYTES.get(k, (1, 1, 1))[scale - 1] if k in ("S", "U") \
                else {"F1": 1, "F2": 2, "F4": 4}[k]
        except IndexError:
            return None
    if cur > n:
        return None
    return Insn(off, cur, name, op, vals, scale, kinds, operands)


def decode_stream(bs, start, max_len, table, prefix_mode):
    """Decode until invalid byte / max_len / Return terminator after min run.
    Returns (insns, end, ok) where ok=True if terminated cleanly."""
    insns = []
    off = start
    limit = min(len(bs), start + max_len)
    last_return = None
    while off < limit:
        ins = decode_at(bs, off, table, prefix_mode)
        if ins is None:
            return insns, off, False
        insns.append(ins)
        off = ins.end
        if ins.name in ("Return", "ReThrow") and off - start >= 8:
            last_return = off
            break
        if len(insns) > 100000:
            break
    return insns, off, last_return is not None


def score_stream(bs, start, end, table, prefix_mode):
    """Re-decode [start,end) and compute a plausibility score."""
    insns = []
    off = start
    valid = 0
    n_semantic = 0
    returns = 0
    while off < end:
        ins = decode_at(bs, off, table, prefix_mode)
        if ins is None:
            return 0.0, 0, 0
        insns.append(ins)
        off = ins.end
        valid += 1
        if ins.name[0] in "LCSTJF" or ins.name in ("Return", "ReThrow", "Throw",
                                                  "CallProperty", "Construct"):
            n_semantic += 1
        if ins.name in ("Return", "ReThrow"):
            returns += 1
    total = end - start
    if total == 0:
        return 0.0, 0, 0
    density = valid / max(1, (total // max(1, (end - start) // max(1, valid))))
    return (n_semantic / max(1, valid)) * 1.0, returns, valid


# ===========================================================================
# 5. Region sweep - anchor-based (BytecodeArray header) + validated decode
# ---------------------------------------------------------------------------
# Verified structure (empirically, against `node --print-bytecode` ground
# truth): each serialized BytecodeArray begins with a 16-byte prefix
#   [frame_size u32][param_count u16][flags u16][8 bytes (mostly zero)]
# followed by the raw bytecode. frame_size is a multiple of 8.
# Validation while decoding: every direct-jump target must land exactly on
# an instruction start (kills false positives on non-code data), and the
# stream must terminate with Return/ReThrow.
# ===========================================================================
MIN_BLOCK = 24
MAX_BLOCK = 800000
MAX_BLOCK_BLIND = 8192     # blind-start cap: bigger functions are caught
                           # via anchors instead (keeps batch runs fast)


def _u32(bs, o):
    return int.from_bytes(bs[o:o + 4], "little")


RET_BOUNDARY_MARK = b"\xff\xff\xff\xff"   # follows every function's bytecode


def decode_validated(bs, start, table, prefix_mode, max_len=MAX_BLOCK,
                     max_skip=5):
    """Decode a bytecode stream from `start`, verifying:
       - every byte decodes to a known instruction. Unknown bytes are
         tolerated only AFTER a clean run of >= 32 bytes and only up to
         `max_skip` consecutive / 5% of the block (covers opcodes missing
         from the table without letting garbage through)
       - every direct jump target lands exactly on a decoded instruction
         start and stays within the block
       - the stream terminates with Return/ReThrow (functions may contain
         multiple Returns - e.g. switch/case - the block ends at the LAST
         Return before the first hard failure)
    Returns (insns, end, skipped) or (None, reason, skipped)."""
    n = len(bs)
    insns = []
    starts = set()
    targets = set()
    last_ret = None
    ret_candidates = []
    skipped = 0
    skip_marks = []          # offsets of skipped bytes
    run_unknown = 0
    clean = 0
    strict_until = 0         # after a terminator: no skips allowed
    off = start
    limit = min(n, start + max_len)
    while off < limit:
        ins = decode_at(bs, off, table, prefix_mode)
        if ins is None:
            b = bs[off]
            # 0xFE/0xFF never occur inside bytecode (front-prefix mode);
            # they mark serialized metadata - hard stop, no skipping
            if prefix_mode == "front" and b in (0xFE, 0xFF):
                break
            run_unknown += 1
            if clean >= 32 and off >= strict_until and run_unknown <= max_skip \
                    and skipped < 0.05 * max(1, clean):
                skipped += 1
                skip_marks.append(off)
                off += 1
                continue
            break
        run_unknown = 0
        clean = ins.end - start  # bytes decoded cleanly from start
        starts.add(off)
        insns.append(ins)
        off = ins.end
        nm = ins.name
        if nm == "Jump" or (nm.startswith("JumpIf")
                            and not nm.endswith("Constant")):
            if not ins.vals:
                return None, "jump without operand", skipped
            # V8 jump offsets are relative to the instruction START
            # (verified against `node --print-bytecode` ground truth)
            targets.add(ins.off + ins.vals[0])
        elif nm == "JumpLoop":
            targets.add(ins.off - ins.vals[0])
        elif nm in ("Return", "ReThrow"):
            last_ret = off
            ret_candidates.append(off)
            # continuation allowed only if the next bytes decode cleanly
            strict_until = off + 8
    if last_ret is None or len(insns) < 5:
        return None, "no terminator / too short", skipped, off
    # Choose the block end: the LAST Return whose segment up to the next
    # Return (or up to the serializer's ff-ff-ff-ff end marker, whichever
    # comes first) contains no skipped bytes, and whose jump targets all
    # stay inside the block. This correctly stops at a function's final
    # Return even when the following metadata decodes as plausible code.
    end = None
    for i in range(len(ret_candidates) - 1, -1, -1):
        cand = ret_candidates[i]
        nxt_ret = ret_candidates[i + 1] if i + 1 < len(ret_candidates) \
            else limit + 1
        mk = bs[cand:cand + 80].find(RET_BOUNDARY_MARK)
        stop = nxt_ret
        if mk >= 0 and cand + mk + 4 < stop:
            stop = cand + mk + 4
        seg_skips = [o for o in skip_marks if cand <= o < stop]
        if seg_skips:
            continue
        clipped = [x for x in insns if x.end <= cand]
        if len(clipped) < 5:
            continue
        if all(t in starts and t < cand for t in targets):
            end = cand
            insns = clipped
            skipped = sum(1 for o in skip_marks if o < end)
            break
    if end is None:
        return None, "no clean terminator", skipped, off
    return insns, end, skipped, off


def _anchor_starts(payload):
    """Yield candidate (start_offset, param_count) from BytecodeArray anchors.
    Verified pattern: [frame u32][param+flags u32] followed by a zero-run
    (4..12 bytes, length varies with object alignment) and then the raw
    bytecode. The frame value is checked loosely (any u32 <= 65536) because
    some serializer versions varint-encode it; the decode validation
    provides the real precision."""
    n = len(payload)
    off = 0
    seen = set()
    while off + 20 <= n:
        frame = _u32(payload, off)
        pp = _u32(payload, off + 4)
        param, flags = pp & 0xFFFF, pp >> 16
        if (8 <= frame <= 65536
                and 1 <= param <= 512 and flags <= 2):
            pair_end = off + 8
            for k in range(4, 13):
                s = pair_end + k
                if s > n:
                    continue
                pad = payload[pair_end:s]
                if pad.count(0) >= k - 1 and s not in seen:
                    seen.add(s)
                    yield s, param
        off += 1


def _u64z(bs, o):
    return int.from_bytes(bs[o:o + 8], "little") == 0


def sweep_payload(payload, table, prefix_mode, use_anchors=True):
    """Find bytecode blocks. Strategy:
       1. blind strict sweep (fast, dense-code skip-ahead)
       2. decode EVERY anchor candidate (strict, then tolerant on the rest)
       3. resolve overlaps preferring true anchor starts: a later block that
          extends past an earlier one by only a small overrun truncates the
          earlier block's tail (its overrun into the next header)
    Returns list of blocks {start, end, insns, score, params, skipped}."""
    n = len(payload)
    all_blocks = []

    def decode(s, max_skip, cap):
        insns, end, skipped, reached = decode_validated(
            payload, s, table, prefix_mode, max_skip=max_skip, max_len=cap)
        if not insns:
            return None, reached
        sc, _r, _v = score_stream(payload, s, end, table, prefix_mode)
        sc = max(0.0, sc - 0.05 * skipped)
        if (end - s) < MIN_BLOCK or sc < 0.30:
            return None, reached
        return {"start": s, "end": end, "insns": insns, "score": sc,
                "params": None, "skipped": skipped}, reached

    # ---- 1. blind strict sweep ----
    covered = bytearray(n)

    def covered_overlap(s, e):
        return covered[s] or covered[min(e - 1, n - 1)]

    def mark(s, e):
        covered[s:e] = b"\x01" * (e - s)

    tried = set()
    s = 0
    while s < max(0, n - MIN_BLOCK):
        # string-region gate: serialized template/text data is long runs of
        # pure ASCII; real bytecode always contains opcode bytes >= 0x80
        # (registers 0xF8-0xFF, Star 0xBB+, LdaGlobal 0x21... - the dense
        # 0x80-0xCA zone) within any 48-byte stretch. Skipping string runs
        # avoids decoding thousands of bytes of text as pseudo-instructions.
        if s + 48 <= n and payload[s:s + 48].isascii():
            s += 32
            continue
        if s in tried or covered_overlap(s, s + 8):
            s += 1
            continue
        tried.add(s)
        b, reached = decode(s, max_skip=0, cap=MAX_BLOCK_BLIND)
        if b is None:
            # dense-code optimization: a failed start that decoded far sits
            # inside some real function - skip the scan ahead
            if reached - s > 64:
                s = reached - 8
            else:
                s += 1
            continue
        all_blocks.append(b)
        mark(s, b["end"])
        s = b["end"] - 8          # resume scan just before the block end

    # ---- 2. anchor candidates (strict, then tolerant) ----
    anchors = list(_anchor_starts(payload)) if use_anchors else []
    anchor_blocks = []
    for s, p in anchors:
        b, _ = decode(s, max_skip=0, cap=MAX_BLOCK)
        if b:
            b["params"] = p
            anchor_blocks.append(b)
    covered_any = [(b["start"], b["end"]) for b in anchor_blocks]
    for s, p in anchors:
        if any(b["start"] == s for b in anchor_blocks):
            continue
        if any(a <= s < c for a, c in covered_any):
            continue
        b, _ = decode(s, max_skip=5, cap=8192)
        if b:
            b["params"] = p
            anchor_blocks.append(b)

    # ---- 3. resolve overlaps (earlier start wins; small overruns truncated) --
    combined = all_blocks + anchor_blocks
    combined.sort(key=lambda b: (b["start"], b["skipped"], -b["end"]))
    resolved = []
    for b in combined:
        if resolved and b["start"] < resolved[-1]["end"]:
            prev = resolved[-1]
            if b["end"] <= prev["end"]:
                continue                     # contained - keep earlier start
            if prev["end"] - b["start"] <= 24:
                # prev overran into b's header; trim its tail and keep b
                prev["end"] = b["start"]
                prev["insns"] = [i for i in prev["insns"] if i.end <= b["start"]]
                resolved.append(b)
            # else: heavy partial overlap of unrelated regions - keep prev
            continue
        resolved.append(b)
    resolved.sort(key=lambda x: x["start"])
    return resolved


def calibrate(payload, version_hash=None):
    """Pick the opcode table + prefix mode. Modern V8 (10.7+) always uses
    front prefixes (0x00/0x01), so only the table choice matters.
    If version_hash matches a known producing V8, its table is tried first
    and accepted immediately on plausible coverage."""
    hint = VERSION_HINTS.get(version_hash)
    order = ([hint] if hint else []) + [t for t in ("e33", "n24") if t != hint]
    best = None
    for tname in order:
        blocks = sweep_payload(payload, TABLES[tname], "front")
        cover = sum(b["end"] - b["start"] for b in blocks)
        nsem = sum(b["score"] for b in blocks)
        quality = cover + 400 * nsem
        if best is None or quality > best[4]:
            best = (tname, "front", blocks, cover, quality)
        if best[3] > 0.02 * len(payload):
            break   # hinted table already producing solid coverage
    return best


# ===========================================================================
# 6. Constant pool mapping (heuristic)
# ===========================================================================
class Pool(object):
    """Heuristic constant-pool for one block: strings nearest the block,
    in payload order. Flagged [approx] in all output."""

    def __init__(self, strings):
        self.items = sorted(strings, key=lambda s: s["off"])

    @classmethod
    def window(cls, strings, start, end, before=768, after=160):
        sel = [s for s in strings
               if start - before <= s["off"] < end + after]
        return cls(sel)

    def get(self, idx):
        if 0 <= idx < len(self.items):
            return self.items[idx]["text"]
        return None


# ===========================================================================
# 7. Disassembly renderer
# ===========================================================================
def reg_name(v):
    # V8 frame layout (verified vs ground truth):
    #   raw >= 3  -> parameter  a(N)   where N = v - 3
    #   raw 0..2  -> fixed frame slots (context / function / argc)
    #   raw < 0   -> register    r(N)  where N = -v - 7
    if v < 0:
        return "r%d" % (-v - 7)
    if v >= 3:
        return "a%d" % (v - 3)
    return "slot%d" % v


def pool_ref(pool, idx):
    s = pool.get(idx) if pool else None
    if s is None:
        return "CP[%d]" % idx
    if len(s) > 60:
        s = s[:57] + "..."
    one = s.replace("\\", "\\\\").replace('"', '\\"')
    one = "".join(c if c >= " " else "\\x%02x" % ord(c) for c in one)
    return 'CP[%d]("%s")' % (idx, one)


def render_insn(ins, pool):
    nm, vals = ins.name, list(ins.vals)
    pfx = {1: "", 2: ".W", 4: ".XW"}[ins.scale]

    def r(i):
        return reg_name(vals[i])

    def p(i):
        return pool_ref(pool, vals[i]) if pool else "CP[%d]" % vals[i]

    def imm(i):
        return str(vals[i])

    def idxf(i):
        return "[%d]" % vals[i]

    if nm == "Ldar":
        return "acc = %s" % r(0)
    if nm == "Star":
        return "%s = acc" % r(0)
    if nm.startswith("Star") and nm[4:].isdigit():
        return "r%s = acc" % nm[4:]
    if nm == "Mov":
        return "%s = %s" % (r(1), r(0))
    if nm == "LdaSmi":
        return "acc = %s" % imm(0)
    if nm == "LdaZero":
        return "acc = 0"
    if nm == "LdaUndefined":
        return "acc = undefined"
    if nm == "LdaNull":
        return "acc = null"
    if nm == "LdaTrue":
        return "acc = true"
    if nm == "LdaFalse":
        return "acc = false"
    if nm == "LdaTheHole":
        return "acc = <hole>"
    if nm == "LdaConstant":
        return "acc = %s" % p(0)
    if nm in ("LdaGlobal", "LdaGlobalInsideTypeof"):
        return "acc = global %s" % p(0)
    if nm == "GetNamedProperty":
        return "acc = %s.%s" % (r(0), p(1))
    if nm == "GetNamedPropertyFromSuper":
        return "acc = super.%s" % p(1)
    if nm in ("GetNamedPropertyNoCell",):
        return "acc = %s.%s" % (r(0), p(1))
    if nm == "GetKeyedProperty":
        return "acc = %s[acc]" % r(0)
    if nm in ("GetKeyedPropertyNoCell",):
        return "acc = %s[acc]" % r(0)
    if nm == "SetNamedProperty":
        return "%s.%s = acc" % (r(0), p(1))
    if nm == "DefineNamedOwnProperty":
        return "%s.%s =: acc  (define)" % (r(0), p(1))
    if nm == "SetKeyedProperty":
        return "%s[%s] = acc" % (r(0), r(1))
    if nm == "DefineKeyedOwnProperty":
        return "%s[%s] =: acc  (define)" % (r(0), r(1))
    if nm == "DefineKeyedOwnPropertyInLiteral":
        return "%s[%s] =: acc  (lit)" % (r(0), r(1))
    if nm == "SetKeyedPropertyNoCell":
        return "%s[%s] = acc" % (r(0), r(1))
    if nm == "StaInArrayLiteral":
        return "%s[%s] =: acc" % (r(0), r(1))
    if nm in ("StaGlobal",):
        return "global %s = acc" % p(0)
    if nm in ("StaContextSlot", "StaContextSlotNoCell",
              "StaImmutableContextSlot"):
        return "ctx%s[%s] = %s" % (".imm" if "Immutable" in nm else "",
                                   idxf(1), r(0))
    if nm in ("StaCurrentContextSlot", "StaCurrentContextSlotNoCell",
              "StaImmutableCurrentContextSlot"):
        return "ctx[imm %d] = acc" % vals[0]
    if nm in ("LdaContextSlot", "LdaContextSlotNoCell",
              "LdaImmutableContextSlot"):
        return "acc = ctx%s[%s][%d]" % (".imm" if "Immutable" in nm else "",
                                        r(0), vals[1])
    if nm in ("LdaCurrentContextSlot", "LdaCurrentContextSlotNoCell",
              "LdaImmutableCurrentContextSlot"):
        return "acc = ctx[%d]" % vals[0]
    if nm.startswith("LdaLookup"):
        return "acc = lookup %s" % p(0)
    if nm == "StaLookupSlot":
        return "lookup[%s] = %s" % (p(0), r(0) if len(vals) > 1 else "acc")
    if nm == "PushContext":
        return "push ctx -> %s" % r(0)
    if nm == "PopContext":
        return "pop ctx <- %s" % r(0)
    if nm.startswith("CallProperty") or nm.startswith("CallUndefinedReceiver") \
            or nm in ("CallNoReceive", "CallWithSpread"):
        if nm.endswith(("0", "1", "2")):
            n_arg = int(nm[-1])
            args = [r(2 + i) for i in range(n_arg)]
            return "%s = %s(%s)" % (r(0), r(1), ", ".join(args))
        return "%s = %s(...args@%s)" % (r(0), r(1), r(2) if len(vals) > 2 else "?")
    if nm in ("CallRuntime", "CallJSRuntime"):
        return "rt %s(%s)" % (p(0) if False else "id%s" % vals[0], r(2) if len(vals) > 2 else "")
    if nm == "CallRuntimeForPair":
        return "rt_pair id%s" % vals[0]
    if nm == "InvokeIntrinsic":
        return "intrinsic #%d(%s)" % (vals[0], r(2) if len(vals) > 2 else "")
    if nm in ("Construct", "ConstructWithSpread"):
        return "%s = new %s(...args@%s)" % (r(0), r(1), r(2) if len(vals) > 2 else "?")
    if nm == "ConstructForwardAllArgs":
        return "%s = new %s(...fwd)" % (r(0), r(1))
    if nm == "FindNonDefaultConstructorOrConstruct":
        return "%s/%s = FindNonDefault(%s)" % (r(0), r(1), r(2) if len(vals) > 2 else "")
    BIN = {"Add": "+", "Sub": "-", "Mul": "*", "Div": "/", "Mod": "%",
           "Exp": "**", "BitwiseOr": "|", "BitwiseXor": "^",
           "BitwiseAnd": "&", "ShiftLeft": "<<", "ShiftRight": ">>",
           "ShiftRightLogical": ">>>"}
    if nm in BIN:
        return "acc = %s %s acc" % (r(0), BIN[nm])
    BIN_SMI = {"AddSmi": "+", "SubSmi": "-", "MulSmi": "*", "DivSmi": "/",
               "ModSmi": "%", "ExpSmi": "**", "BitwiseOrSmi": "|",
               "BitwiseXorSmi": "^", "BitwiseAndSmi": "&",
               "ShiftLeftSmi": "<<", "ShiftRightSmi": ">>",
               "ShiftRightLogicalSmi": ">>>"}
    if nm in BIN_SMI:
        return "acc = %s %s acc" % (imm(0), BIN_SMI[nm])
    CMP = {"TestEqual": "==", "TestEqualStrict": "===", "TestLessThan": "<",
           "TestGreaterThan": ">", "TestLessThanOrEqual": "<=",
           "TestGreaterThanOrEqual": ">=", "TestInstanceOf": "instanceof",
           "TestIn": "in"}
    if nm in CMP:
        return "acc = (%s %s acc)" % (r(0), CMP[nm])
    if nm == "TestReferenceEqual":
        return "acc = (%s === acc)" % r(0)
    if nm == "TestUndetectable":
        return "acc = undetectable(%s)" % idxf(0)
    if nm == "TestTypeOf":
        return "acc = (typeof acc == %s)" % p(0)
    if nm in ("TestNull",):
        return "acc = (acc === null)"
    if nm in ("TestUndefined",):
        return "acc = (acc === undefined)"
    if nm == "Inc":
        return "acc = acc + 1"
    if nm == "Dec":
        return "acc = acc - 1"
    if nm == "Negate":
        return "acc = -acc"
    if nm == "BitwiseNot":
        return "acc = ~acc"
    if nm == "ToBooleanLogicalNot":
        return "acc = !ToBoolean(acc)"
    if nm == "LogicalNot":
        return "acc = !acc"
    if nm == "TypeOf":
        return "acc = typeof acc"
    if nm == "ToName":
        return "acc = ToName(acc)"
    if nm == "ToNumeric":
        return "acc = ToNumeric(%s)" % r(0)
    if nm == "ToObject":
        return "acc = ToObject(%s)" % r(0)
    if nm == "ToString":
        return "acc = ToString(acc)"
    if nm == "DeletePropertyStrict":
        return "acc = delete strict(%s[acc])" % r(0)
    if nm == "DeletePropertySloppy":
        return "acc = delete sloppy(%s[acc])" % r(0)
    if nm in ("CreateObjectLiteral", "CreateObjectLiteralNoCell",
              "CreateObjectLiteralNoCell2"):
        return "acc = {lit %s flags=%d}" % (p(0), vals[2] if len(vals) > 2 else 0)
    if nm in ("CreateArrayLiteral",):
        return "acc = [lit %s flags=%d]" % (p(0), vals[2] if len(vals) > 2 else 0)
    if nm in ("CreateEmptyArrayLiteral", "CreateEmptyArrayLiteralNoCell"):
        return "acc = []"
    if nm == "CreateArrayFromIterable":
        return "acc = [...iterable]"
    if nm == "CreateEmptyObjectLiteral":
        return "acc = {}"
    if nm == "CreateClosure":
        return "%s = closure %s" % ("acc", p(0))
    if nm in ("CreateBlockContext",):
        return "blockCtx %s" % p(0)
    if nm == "CreateCatchContext":
        return "catchCtx %s, %s" % (r(0), p(1))
    if nm in ("CreateFunctionContext", "CreateFunctionContextNoCell"):
        return "funcCtx nslots=%d" % (vals[0] if vals else 0)
    if nm == "CreateWithContext":
        return "withCtx %s, %s" % (r(0), p(1))
    if nm == "CreateMappedArguments":
        return "acc = arguments(mapped)"
    if nm == "CreateUnmappedArguments":
        return "acc = arguments(unmapped)"
    if nm == "CreateRestParameter":
        return "acc = ...rest"
    if nm in ("Jump",):
        return "goto L%d" % (ins.off + vals[0])
    if nm == "JumpConstant":
        return "goto CPrel[%d]" % vals[0]
    if nm.startswith("JumpIf") and not nm.endswith("Constant"):
        if nm == "JumpIfForInDone":
            return "if forInDone(%s) goto L%d" % (r(1), ins.off + vals[0])
        cond = nm[len("JumpIf"):]
        cond = {"ToBooleanTrue": "truthy(acc)", "ToBooleanFalse": "!truthy(acc)",
                "True": "acc == true", "False": "acc == false",
                "Null": "acc == null", "NotNull": "acc != null",
                "Undefined": "acc == undefined", "NotUndefined": "acc != undefined",
                "UndefinedOrNull": "acc == null || acc == undefined",
                "JSReceiver": "isObj(acc)"}.get(cond, cond)
        return "if (%s) goto L%d" % (cond, ins.off + vals[0])
    if nm == "JumpLoop":
        return "goto L%d  (loop)" % (ins.off - vals[0])
    if nm == "SwitchOnSmiNoFeedback":
        return "switch(smi) table@%s len=%d default=L%d" % (
            idxf(0), vals[1], ins.off + vals[2])
    if nm == "SwitchOnGeneratorState":
        return "switchGen %s" % r(0)
    if nm == "SuspendGenerator":
        return "suspend %s" % r(0)
    if nm == "ResumeGenerator":
        return "resume %s" % r(0)
    if nm == "GetIterator":
        return "acc = iterator(%s)" % r(0)
    if nm == "ForInEnumerate":
        return "acc = forInEnum(%s)" % r(0)
    if nm == "ForInPrepare":
        return "forInPrepare %s" % r(0)
    if nm == "ForInNext":
        return "acc = forInNext(%s, %s)" % (r(0), r(1))
    if nm == "ForInStep":
        return "forInStep %s" % r(0)
    if nm == "SetPendingMessage":
        return "setPendingMessage(acc)"
    if nm == "Throw":
        return "throw acc"
    if nm == "ReThrow":
        return "rethrow acc"
    if nm == "Return":
        return "return acc"
    if nm == "ThrowReferenceErrorIfHole":
        return "throwIfHole %s" % r(0)
    if nm == "ThrowSuperNotCalledIfHole":
        return "throwSuperNotCalledIfHole"
    if nm == "ThrowSuperAlreadyCalledIfNotHole":
        return "throwSuperAlreadyCalledIfNotHole"
    if nm == "ThrowIfNotSuperConstructor":
        return "throwIfNotSuperCtor %s" % r(0)
    if nm == "GetSuperConstructor":
        return "%s = superCtor(%s)" % (r(0), r(0))
    if nm in ("Abort",):
        return "abort(%d)" % (vals[0] if vals else -1)
    if nm.startswith("DebugBreak"):
        return "debugBreak"
    if nm in ("Wide", "ExtraWide"):
        return "<prefix>"
    # fallback: raw
    if vals:
        return "%s %s" % (nm, ", ".join(idxf(i) for i in range(len(vals))))
    return nm


def render_disasm(block, pool, idx):
    lines = ["", "=== block %d  [payload 0x%X..0x%X]  (%d bytes, %d insns, score %.2f) ==="
             % (idx, block["start"], block["end"], block["end"] - block["start"],
                len(block["insns"]), block["score"])]
    labels = set()
    for ins in block["insns"]:
        txt = render_insn(ins, pool)
        m = re.findall(r"L(\d+)", txt)
        for x in m:
            labels.add(int(x))
    for ins in block["insns"]:
        mark = "L%d:" % ins.off if ins.off in labels else "    "
        lines.append("  0x%05x  %-34s %s" % (ins.off, mark, render_insn(ins, pool)))
    return "\n".join(lines)


# ===========================================================================
# 8. Pseudo-source generator
# ===========================================================================
def guess_function_name(payload, strings, block):  # noqa: C901 (v1.3 wrapper added)
    """The SharedFunctionInfo (carrying the function name) is serialized
    right AFTER its BytecodeArray - verified pattern: name string appears
    within ~96 bytes after the block end."""
    lo, hi = block["end"], block["end"] + 112
    cands = [s["text"] for s in strings if lo <= s["off"] < hi
             and s["kind"] == "identifier"]
    # strict identifier: 3-40 chars, identifier-shaped, no junk
    for t in cands:
        if 3 <= len(t) <= 40 and re.match(r"^[A-Za-z_$][A-Za-z0-9_$./-]*$", t) \
                and not t.lower().startswith(("http", "chrome")):
            return t
    for t in cands:
        if 3 <= len(t) <= 48:
            return t
    any_str = [s["text"] for s in strings if lo <= s["off"] < hi]
    return any_str[0] if any_str else None


def _param_signature(block):
    """Parameter list from the BytecodeArray anchor header when available;
    fall back to the highest parameter register referenced (only true
    register operands count - immediates/indexes are ignored)."""
    np = block.get("params")
    if np is None:
        np = 1
        for ins in block["insns"]:
            for opname, v in zip(ins.ops, ins.vals):
                if opname in ("reg",) and v >= 3:
                    np = max(np, v - 3 + 2)
    np = max(1, min(int(np), 32))
    return ", ".join(["this"] + ["p%d" % i for i in range(1, np - 1)]), np


def blocks_to_pseudo(blocks, pool, file_hint="", strings=None, payload=b"",
                     source_len=0, spans=None):
    """Produce a pseudo-JS skeleton from decoded blocks.
    v1.3: functions are EMITTED IN ORIGINAL SOURCE ORDER (via SFI spans)
    and annotated with their original source offsets."""
    spans = spans or {}
    # v1.3: attach spans to blocks and sort by original source position
    def _span_of(i):
        block = blocks[i]
        gname = guess_function_name(payload, strings or [], block) \
            if strings else None
        sp = spans.get(gname) if (gname and spans) else None
        return (sp["start"] if sp else 0x7FFFFFFF, i)
    order = sorted(range(len(blocks)), key=_span_of)

    out = []
    out.append("// ============================================================")
    out.append("// V8 BYTECODE PSEUDO-SOURCE v%s (order-preserving skeleton)" % TOOL_VERSION)
    out.append("// File   : %s" % file_hint)
    out.append("// Tool   : jsc_decompiler.py v%s (Universal RE Toolkit v1.3)"
               % TOOL_VERSION)
    if source_len:
        out.append("// Original source length (from cache header): %d bytes" % source_len)
    out.append("//")
    out.append("// RECOVERED (validated on Node 24 ground truth):")
    out.append("//   - original function names + emission order + source spans")
    out.append("//   - string literals, property names, call shapes, control flow")
    out.append("// PROVABLY ABSENT from bytecode (parser strips pre-codegen):")
    out.append("//   - comments, whitespace/formatting, stack-allocated local")
    out.append("//     variable names (register-only, never serialized)")
    out.append("// ============================================================")
    out.append("")
    for bi, bidx in enumerate(order):
        block = blocks[bidx]
        insns = block["insns"]
        bpool = Pool.window(strings or [], block["start"], block["end"]) \
            if strings else pool
        gname = guess_function_name(payload, strings or [], block) \
            if strings else None
        sig, np = _param_signature(block)
        sp = spans.get(gname) if (spans and gname) else None
        span_txt = ""
        if sp:
            tag = "exact" if sp.get("exact") else "approx"
            span_txt = " @src %d..%d (%d chars) [%s]" % (sp["start"], sp["end"],
                                                         sp["end"] - sp["start"], tag)
        out.append("// ---- function block %d: %s%s  "
                   "(cache 0x%X..0x%X, %d insns, params~%d, score %.2f) ----"
                   % (bi, gname or "name-unknown", span_txt,
                      block["start"], block["end"],
                      len(insns), np, block["score"]))
        gname_ok = gname and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", gname)
        out.append("function %s(%s) {" % (
            gname if gname_ok else "fn_%d" % bi, sig))
        labels = set()
        for ins in insns:
            for m in re.findall(r"L(\d+)", render_insn(ins, bpool)):
                labels.add(int(m))
        for ins in insns:
            txt = render_insn(ins, bpool)
            if ins.off in labels:
                out.append("  L%d:" % ins.off)
            if txt in ("<prefix>",):
                continue
            out.append("  " + txt)
        out.append("}")
        out.append("")
    return "\n".join(out)


# ===========================================================================
# 9. Per-file pipeline
# ===========================================================================
def decompile_file(path, table_choice="auto", want_disasm=True,
                   want_pseudo=True, want_strings=True):
    with open(path, "rb") as f:
        data = f.read()
    h = parse_header(data)
    if h is None:
        return None

    best = None
    for poff, payload in candidate_payloads(data, h):
        if table_choice != "auto" and table_choice in TABLES:
            blocks = sweep_payload(payload, TABLES[table_choice], "front")
            cand = (table_choice, "front", blocks,
                    sum(b["end"] - b["start"] for b in blocks), 0, poff)
        else:
            t, m, blocks, cover, _q = calibrate(
                payload, version_hash=h["version_hash"])
            cand = (t, m, blocks, cover, _q, poff)
        if best is None or cand[3] > best[3]:
            best = cand
        if best[3] > 0.35 * len(payload):
            break  # clearly the right payload offset; stop trying
    tname, mode, blocks, cover, _q, poff = best
    h["payload_offset"] = poff
    h["payload_length"] = len(data) - poff if poff else h["payload_length"]
    payload = data[poff:]

    strings = carve_strings(payload)
    pool = Pool(strings)
    # v1.3: recover original-source function spans (SFI start/end u32 pairs)
    spans = extract_function_spans(payload, strings, h["source_length"])

    result = {
        "header": h,
        "table": tname, "prefix_mode": mode,
        "blocks": len(blocks),
        "covered_bytes": cover,
        "coverage_pct": 100.0 * cover / max(1, len(payload)),
        "n_strings": len(strings),
        "urls": classify_urls(strings),
        "strings": strings if want_strings else None,
        "spans": spans,
        "disasm": None, "pseudo": None,
    }
    if want_disasm and blocks:
        parts = []
        for i, b in enumerate(blocks):
            bpool = Pool.window(strings, b["start"], b["end"])
            parts.append(render_disasm(b, bpool, i))
        result["disasm"] = "\n".join(parts)
    if want_pseudo and blocks:
        result["pseudo"] = blocks_to_pseudo(blocks, pool,
                                            os.path.basename(path),
                                            strings=strings,
                                            payload=payload,
                                            source_len=h["source_length"],
                                            spans=spans)
    return result


def write_outputs(path, result, outdir, rel=""):
    base = os.path.splitext(os.path.basename(path))[0]
    dest = os.path.join(outdir, rel) if rel else outdir
    os.makedirs(dest, exist_ok=True)
    written = []

    hh = os.path.join(dest, base + ".header.txt")
    h = result["header"]
    with open(hh, "w", encoding="utf-8") as f:
        f.write("V8 code-cache header: %s\n" % os.path.basename(path))
        for k in ("magic", "version_hash", "source_hash", "flag_hash",
                  "layout", "payload_offset", "payload_length", "file_size"):
            f.write("  %-16s %s\n" % (k, h[k]))
        if h.get("ro_checksum") is not None:
            f.write("  %-16s 0x%08X\n" % ("ro_checksum", h["ro_checksum"]))
        if h.get("checksum") is not None:
            f.write("  %-16s 0x%08X\n" % ("checksum", h["checksum"]))
    written.append(hh)

    if result["strings"]:
        sf = os.path.join(dest, base + ".strings.txt")
        with open(sf, "w", encoding="utf-8") as f:
            f.write("String constants recovered from bytecode (%d)\n"
                    % len(result["strings"]))
            for s in result["strings"]:
                f.write("  0x%06x %-10s %s\n"
                        % (s["off"], "[" + s["kind"] + "]", s["text"]))
        written.append(sf)

    if result["disasm"]:
        df = os.path.join(dest, base + ".disasm.txt")
        with open(df, "w", encoding="utf-8") as f:
            f.write(result["disasm"])
        written.append(df)

    if result["pseudo"]:
        pf = os.path.join(dest, base + ".pseudo.js")
        with open(pf, "w", encoding="utf-8") as f:
            f.write(result["pseudo"])
        written.append(pf)

    # v1.3: source-fidelity map (original function layout reconstruction)
    if result.get("spans"):
        ff = os.path.join(dest, base + ".fidelity.txt")
        sp = result["spans"]
        ordered = sorted(sp.items(), key=lambda kv: kv[1]["start"])
        n_exact = sum(1 for _, d in ordered if d.get("exact"))
        with open(ff, "w", encoding="utf-8") as f:
            f.write("SOURCE FIDELITY MAP v%s: %s\n" % (TOOL_VERSION, os.path.basename(path)))
            f.write("Original source length: %d bytes (header field @8, validated)\n" % h["source_length"])
            f.write("Functions with recovered original-source spans: %d "
                    "(exact=%d, approx=%d)\n"
                    % (len(ordered), n_exact, len(ordered) - n_exact))
            f.write("\n".join([
                "VALIDATED RECOVERABLE (Node 24 ground truth):",
                "  function name / original source span (start,end) / emission order",
                "  string constants, property names, call shapes, control flow",
                "  [exact] = span found at the n24-validated SFI distance",
                "  [approx] = e33 SFI-layout variant (heuristic, forest-checked)",
                "PROVABLY ABSENT (stripped by parser before codegen):",
                "  comments, whitespace/formatting, stack-allocated local names",
                "",
                "original-order function layout:",
            ]))
            for name, d in ordered:
                f.write("  @%6d..%-6d (%5d ch) [%s]  %s\n"
                        % (d["start"], d["end"], d["end"] - d["start"],
                           "exact" if d.get("exact") else "approx", name))
        written.append(ff)

    return written


# ===========================================================================
# 10. Batch mode (used by re_toolkit.py STAGE 6.7)
# ===========================================================================
def _decompile_one(args):
    """Worker for parallel batch mode."""
    jp, appdir, outdir = args
    rel = os.path.relpath(os.path.dirname(jp), appdir)
    try:
        res = decompile_file(jp)
        if res is None:
            return {"file": os.path.relpath(jp, appdir), "error": "not a code cache"}
        write_outputs(jp, res, outdir, rel)
        return {
            "file": os.path.relpath(jp, appdir), "blocks": res["blocks"],
            "coverage_pct": round(res["coverage_pct"], 1),
            "covered": res["covered_bytes"], "payload": res["header"]["payload_length"],
            "strings": res["n_strings"], "table": res["table"],
            "mode": res["prefix_mode"], "pseudo": bool(res["pseudo"]),
            "spans": len(res.get("spans") or {}),
            "src_len": res["header"]["source_length"],
            "urls": res["urls"]}
    except Exception as e:
        return {"file": os.path.relpath(jp, appdir), "error": str(e)}


def batch_decompile(appdir, outdir, max_files=1000, workers=2):
    """Find every .jsc under appdir, decompile (in parallel), mirror the
    tree, write DECOMPILE-REPORT.md. Returns stats dict."""
    jscs = []
    for root, _dirs, files in os.walk(appdir):
        for fn in files:
            if fn.lower().endswith(".jsc"):
                jscs.append(os.path.join(root, fn))
        if len(jscs) >= max_files:
            break
    jscs = sorted(jscs)[:max_files]
    os.makedirs(outdir, exist_ok=True)

    results = []
    if workers > 1 and len(jscs) > 2:
        try:
            from concurrent.futures import ProcessPoolExecutor
            with ProcessPoolExecutor(max_workers=workers) as ex:
                results = list(ex.map(_decompile_one,
                                      [(j, appdir, outdir) for j in jscs]))
        except Exception:
            results = [_decompile_one((j, appdir, outdir)) for j in jscs]
    else:
        results = [_decompile_one((j, appdir, outdir)) for j in jscs]

    stats = {"files": 0, "ok": 0, "blocks": 0, "covered": 0,
             "payload_bytes": 0, "strings": 0, "pseudo_files": 0,
             "spans": 0, "per_file": results, "urls": set()}
    lines = ["# V8 BYTECODE DECOMPILE REPORT", "",
             "Tool: jsc_decompiler.py v%s (Universal RE Toolkit v1.3)" % TOOL_VERSION,
             "", "Scope: bytenode .jsc = V8 code cache. Output is pseudo-source"
             " reconstruction with ORIGINAL function names, emission order and"
             " source spans (v1.3, Node 24 ground truth validated). Real"
             " strings/property names/call shapes. Comments, whitespace and"
             " stack-allocated local names are provably absent from bytecode.", "",
             "| file | blocks | covered | strings | spans | src_len | table | prefix |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        stats["files"] += 1
        if "error" in r:
            continue
        stats["ok"] += 1
        stats["blocks"] += r["blocks"]
        stats["covered"] += r["covered"]
        stats["payload_bytes"] += r["payload"]
        stats["strings"] += r["strings"]
        stats["spans"] += r.get("spans", 0)
        for u in r["urls"]:
            stats["urls"].add(u)
        if r["pseudo"]:
            stats["pseudo_files"] += 1
        lines.append("| %s | %d | %.1f%% | %d | %d | %d | %s | %s |" % (
            r["file"], r["blocks"], r["coverage_pct"], r["strings"],
            r.get("spans", 0), r.get("src_len", 0), r["table"], r["mode"]))
    lines.append("")
    lines.append("## Endpoints recovered from bytecode strings")
    for u in sorted(stats["urls"]):
        lines.append("  - %s" % u)
    with open(os.path.join(outdir, "DECOMPILE-REPORT.md"), "w",
              encoding="utf-8") as f:
        f.write("\n".join(lines))

    # v1.3: aggregate source-fidelity report
    fl = ["# SOURCE FIDELITY REPORT (v%s)" % TOOL_VERSION, "",
          "What v1.3 adds over v1.2, with Node 24 empirical validation:", "",
          "| metric | value |", "|---|---|",
          "| files processed | %d |" % stats["ok"],
          "| function blocks | %d |" % stats["blocks"],
          "| functions with recovered original-source span | %d |" % stats["spans"],
          "| string constants | %d |" % stats["strings"], "",
          "Recovery matrix:", "",
          "| artifact | status | proof |", "|---|---|---|",
          "| function names | RECOVERED | present as SFI name strings |",
          "| original function order/nesting | RECOVERED | SFI (start,end) u32 spans |",
          "| original source length | RECOVERED | header field @8 = byte length |",
          "| module/context variable names | RECOVERED | ScopeInfo strings |",
          "| string literals / property names | RECOVERED | constant pool |",
          "| call shapes with arity | RECOVERED | bytecode operands |",
          "| comments | ABSENT | stripped by parser pre-codegen (validated) |",
          "| whitespace/formatting | ABSENT | never compiled |",
          "| stack-allocated local names | ABSENT | register-only, not serialized |",
          ""]
    with open(os.path.join(outdir, "SOURCE-FIDELITY-REPORT.md"), "w",
              encoding="utf-8") as f:
        f.write("\n".join(fl))
    return stats


# ===========================================================================
# 11. Ground-truth self-test (v1.3)
# ---------------------------------------------------------------------------
# Builds a reference code cache from source with KNOWN function names and
# positions (via the local Node/V8), then asserts that v1.3 recovers the
# names, the original source length and the exact source spans.
# This converts "impossible" claims into measurable, repeatable facts.
# ===========================================================================
SELFTEST_SOURCE = "\n".join([
    "// line 1: a comment that must NOT survive into the bytecode",
    "function alphaCalculator(userBalance) {",
    "  const taxRate = 0.15;",
    "  return userBalance * taxRate + 42;",
    "}",
    "",
    "const secretMultiplier = 7;",
    "",
    "function gammaProcessor(a, b) {",
    "  return a + b * secretMultiplier;",
    "}",
    "",
    "module.exports = { alphaCalculator, gammaProcessor };",
])
# Offsets verified with Node 24.22.3 (V8 13.6); spans shift 1:1 with the
# source text (differential-cache validated: a +9-char comment moves every
# span by exactly +9, and the tool tracks it exactly).
GT_SPANS = {"alphaCalculator": (85, 163), "gammaProcessor": (217, 262)}


def selftest(tmpdir=None):
    """Ground-truth regression test. Returns (passed: bool, report: str)."""
    import tempfile
    import subprocess
    lines = ["selftest: building reference cache with local node ..."]
    tmpdir = tmpdir or tempfile.mkdtemp(prefix="jsc-selftest-")
    src_path = os.path.join(tmpdir, "ref.js")
    with open(src_path, "w") as f:
        f.write(SELFTEST_SOURCE)
    cache_path = os.path.join(tmpdir, "ref.jsc")
    js = ("const vm=require('vm'),fs=require('fs');"
          "const s=new vm.Script(fs.readFileSync(%s,'utf8'),"
          "{produceCachedData:true});"
          "fs.writeFileSync(%s, s.cachedData);"
          % (json.dumps(src_path), json.dumps(cache_path)))
    try:
        r = subprocess.run(["node", "-e", js], capture_output=True,
                           text=True, timeout=60)
        if r.returncode != 0 or not os.path.exists(cache_path):
            return False, "\n".join(lines + ["FAIL: node could not produce a cache: " + r.stderr[:300]])
    except FileNotFoundError:
        return False, "\n".join(lines + ["SKIP: node not available on PATH"])
    lines.append("reference cache: %d bytes" % os.path.getsize(cache_path))

    res = decompile_file(cache_path, want_disasm=False)
    ok = res is not None
    if ok:
        h = res["header"]
        src_len = h["source_length"]
        lines.append("recovered source_length = %d (expected %d)"
                     % (src_len, len(SELFTEST_SOURCE)))
        ok &= src_len == len(SELFTEST_SOURCE)
        spans = res.get("spans") or {}
        for name, (gs, ge) in GT_SPANS.items():
            got = spans.get(name)
            if got:
                good = (got["start"], got["end"]) == (gs, ge)
                lines.append("span %-16s = (%d, %d) expected (%d, %d) -> %s"
                             % (name, got["start"], got["end"], gs, ge,
                                "OK" if good else "MISMATCH"))
                ok &= good
            else:
                lines.append("span %-16s = MISSING (expected (%d, %d))"
                             % (name, gs, ge))
                ok = False
        n_blocks = res["blocks"]
        lines.append("function blocks recovered: %d (expect >= 1)" % n_blocks)
        ok &= n_blocks >= 1
        # comments provably absent
        ptext = (res.get("pseudo") or "")
        absent = "must NOT survive" not in ptext
        lines.append("comment text absent from output: %s"
                     % ("OK" if absent else "FAIL (comment leaked!)"))
        ok &= absent
    return bool(ok), "\n".join(lines + (["RESULT: PASS"] if ok else ["RESULT: FAIL"]))


def main():
    ap = argparse.ArgumentParser(
        description="V8 bytecode (.jsc) decompiler - Universal RE Toolkit v1.3")
    ap.add_argument("input", nargs="?", default=None,
                    help=".jsc file or directory to scan")
    ap.add_argument("-o", "--outdir", default=None)
    ap.add_argument("--table", default="auto",
                    choices=["auto", "n24", "n24-strict", "minimal"])
    ap.add_argument("--no-pseudo", action="store_true")
    ap.add_argument("--no-disasm", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--max", type=int, default=1000)
    ap.add_argument("--selftest", action="store_true",
                    help="run the ground-truth regression test (needs node)")
    args = ap.parse_args()

    if args.selftest:
        ok, report = selftest()
        print(report)
        sys.exit(0 if ok else 1)

    if not args.input:
        ap.error("input is required unless --selftest is used")

    if os.path.isdir(args.input):
        outdir = args.outdir or os.path.join(os.getcwd(), "V8-BYTECODE-DECOMPILED")
        st = batch_decompile(args.input, outdir, args.max)
        print("files=%d ok=%d blocks=%d spans=%d coverage=%d/%d bytes "
              "(%.1f%%) strings=%d pseudo=%d"
              % (st["files"], st["ok"], st["blocks"], st["spans"],
                 st["covered"], st["payload_bytes"],
                 100.0 * st["covered"] / max(1, st["payload_bytes"]),
                 st["strings"], st["pseudo_files"]))
        print("output:", outdir)
    else:
        outdir = args.outdir or os.path.dirname(os.path.abspath(args.input))
        res = decompile_file(args.input, args.table,
                             want_disasm=not args.no_disasm,
                             want_pseudo=not args.no_pseudo)
        if res is None:
            print("not a V8 code cache:", args.input)
            sys.exit(2)
        write_outputs(args.input, res, outdir)
        if not args.quiet:
            print("blocks=%d spans=%d coverage=%.1f%% strings=%d table=%s/%s"
                  % (res["blocks"], len(res.get("spans") or {}),
                     res["coverage_pct"], res["n_strings"],
                     res["table"], res["prefix_mode"]))


if __name__ == "__main__":
    main()
