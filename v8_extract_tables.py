#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v8_extract_tables.py - build the V8 13.0 bytecode opcode table from
bytecodes.h + bytecode-operands.h (fetched from googlesource, tag
13.0.245.25 - the exact V8 that compiled Archer's .jsc files).

Output: work/v8src/opcode_table.json
  names[]              opcode index -> name (V8 enum order)
  ops{name}            {n, operands:[{type, scalable, signed, base_size}],
                        fixed_size, jump}
"""
import json
import re
import os

SRC = "/home/z/my-project/work/v8src"
OUT = os.path.join(SRC, "opcode_table.json")


def clean(h):
    h = re.sub(r"/\*.*?\*/", "", h, flags=re.S)
    h = re.sub(r"//[^\n]*", "", h)
    return h


def macro_body(header_text, name):
    m = re.search(r"#define\s+%s\b" % re.escape(name) + r"[^\n]*\\\n" +
                  r"((?:.*\\\n)*?.*)", header_text)
    if not m:
        # single-line macro without continuation
        m2 = re.search(r"#define\s+%s\b([^\n]*)" % re.escape(name),
                       header_text)
        if not m2:
            raise RuntimeError("macro not found: " + name)
        return m2.group(1)
    body = m.group(1)
    # stop at the first line that is not a continuation
    start = m.start(1)
    end = header_text.find("\n", start)
    # body lines keep joining while lines end with backslash
    lines = []
    pos = start
    while True:
        nl = header_text.find("\n", pos)
        if nl == -1:
            break
        line = header_text[pos:nl]
        if line.rstrip().endswith("\\"):
            lines.append(line.rstrip()[:-1])
            pos = nl + 1
        else:
            lines.append(line)
            break
    return "\n".join(lines)


def parse_entries(body):
    """Split a macro body into V/V_TSA entries -> list of
    (name, [OperandType tokens])."""
    # collapse continuations
    text = body.replace("\\\n", "\n")
    entries = []
    for mm in re.finditer(r"\bV(?:_TSA)?\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*(.*?)\)",
                          text, flags=re.S):
        name = mm.group(1)
        args = mm.group(2)
        if "ImplicitRegisterUse" not in args and args.strip() == "":
            ops = []
        else:
            ops = re.findall(r"OperandType::k([A-Za-z0-9_]+)", args)
        entries.append((name, ops))
    return entries


def main():
    bh = clean(open(os.path.join(SRC, "bytecodes.h"), encoding="utf-8",
                    errors="replace").read())
    oh = clean(open(os.path.join(SRC, "bytecode-operands.h"),
                    encoding="utf-8", errors="replace").read())

    # ---- operand type info -------------------------------------------------
    info = {}
    for m in re.finditer(r"V\(([A-Za-z0-9_]+),\s*"
                         r"OperandTypeInfo::k([A-Za-z0-9_]+)\)", oh):
        info[m.group(1)] = m.group(2)

    base_size = {"None": 0, "ScalableSignedByte": 1, "ScalableUnsignedByte": 1,
                 "FixedUnsignedByte": 1, "FixedUnsignedShort": 2}

    # ---- bytecode list -----------------------------------------------------
    impl = macro_body(bh, "BYTECODE_LIST_WITH_UNIQUE_HANDLERS_IMPL")
    short_star = macro_body(bh, "SHORT_STAR_BYTECODE_LIST")
    entries = parse_entries(impl) + parse_entries(short_star)
    entries.append(("Illegal", []))

    names = []
    ops = {}
    for name, operand_types in entries:
        n = len(names)
        names.append(name)
        operands = []
        for t in operand_types:
            ti = info.get(t, "ScalableUnsignedByte")
            scalable = ti.startswith("Scalable")
            signed = "Signed" in ti
            operands.append({"type": t, "scalable": scalable,
                             "signed": signed, "base": base_size[ti]})
        ops[name] = {"n": n, "operands": operands}

    # Wide / ExtraWide must be the first two opcodes (0, 1)
    assert names[0] == "Wide" and names[1] == "ExtraWide", names[:3]

    # ---- jump bytecodes (Imm operand = absolute offset target) -------------
    jump_lists = ["JUMP_UNCONDITIONAL_IMMEDIATE_BYTECODE_LIST",
                  "JUMP_UNCONDITIONAL_CONSTANT_BYTECODE_LIST",
                  "JUMP_TOBOOLEAN_CONDITIONAL_IMMEDIATE_BYTECODE_LIST",
                  "JUMP_TOBOOLEAN_CONDITIONAL_CONSTANT_BYTECODE_LIST",
                  "JUMP_CONDITIONAL_IMMEDIATE_BYTECODE_LIST",
                  "JUMP_CONDITIONAL_CONSTANT_BYTECODE_LIST",
                  "JUMP_CONSTANT_BYTECODE_LIST",
                  "JUMP_IMMEDIATE_BYTECODE_LIST",
                  "JUMP_TO_BOOLEAN_BYTECODE_LIST",
                  "JUMP_UNCONDITIONAL_BYTECODE_LIST",
                  "JUMP_CONDITIONAL_BYTECODE_LIST",
                  "JUMP_FORWARD_BYTECODE_LIST",
                  "JUMP_BYTECODE_LIST"]
    jumps = set()
    for jl in jump_lists:
        body = macro_body(bh, jl)
        for name, _ in parse_entries(body):
            jumps.add(name)

    for name in ops:
        o = ops[name]
        o["jump"] = name in jumps
        o["returns"] = name in ("Return", "ReThrow", "Throw",
                                "Abort", "SuspendGenerator")

    table = {"names": names, "ops": ops,
             "count": len(names)}
    with open(OUT, "w") as f:
        json.dump(table, f, indent=1)
    print("opcodes:", len(names))
    for nm in ("Wide", "ExtraWide", "LdaZero", "Ldar", "Star", "Star0",
               "Return", "JumpLoop", "CallProperty0", "CreateClosure",
               "LdaSmi", "InvokeIntrinsic"):
        e = ops.get(nm)
        print("  %-18s n=%-3d operands=%s" % (
            nm, e["n"], ",".join(x["type"] for x in e["operands"])))


if __name__ == "__main__":
    main()
