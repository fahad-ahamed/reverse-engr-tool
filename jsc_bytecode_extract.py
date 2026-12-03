#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
jsc_extract.py v3 - graph-free validated extractor for V8 13.0 code caches.

Strategy: pattern-scan + window validation (no deep graph parsing).

  BytecodeArray:
    header [03][size u30][map ref][1e self-indirect][60 length-Smi raw]
    [01][08][map][1d][04][u30 = the BCA's own backref index]
    then a WINDOW scan for merged raw groups whose content is
    frame(4)+param_size(2)+max_args(2)+incoming(4)+bytecode(length bytes);
    the bytecode is validated by full opcode decode against the V8 13.0
    opcode table (fail = not a bytecode array, keep scanning).

  SharedFunctionInfo:
    header [01][30][54][1d][04][u30 fd-index]
    then window scan for the 24-byte raw-int group (length, formal param
    count, function_token_offset, ...) and for the inline name string.

  SeqOneByteString / SeqTwoByteString: header [01][size][52|51][raw].

Everything extracted is validated; the rest of the stream is ignored.
"""
import os
import json
import struct
import hashlib

K_ROOT_CONSTANTS = 0x40
K_BACKREF = 0x04
K_ROOTARRAY = 0x07
K_INIT_SELF_INDIRECT = 0x1E
K_INDIRECT_PREFIX = 0x1D
K_PROTECTED_PREFIX = 0x20

TABLE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "data", "v13_opcode_table.json")

SFI_MAP_RC = 20
STR1_MAP_RC = 18
STR2_MAP_RC = 17


def load_table():
    return json.load(open(TABLE_PATH))


def u30_at(d, p):
    """Decode u30 at d[p]. Returns (value, nbytes) or (None, None)."""
    if p + 4 > len(d):
        return None, None
    v = d[p] | (d[p + 1] << 8) | (d[p + 2] << 16) | (d[p + 3] << 24)
    n = (v & 3) + 1
    if p + n > len(d):
        return None, None
    return (v & ((1 << (n * 8)) - 1)) >> 2, n


def validate_bytecode(blob, table, expected_len):
    """Full-decode `expected_len` bytes. Returns disassembly list or None."""
    names = table["names"]
    ops = table["ops"]
    out = []
    p = 0
    end = expected_len
    while p < end:
        scale = 1
        b = blob[p]
        if b == 0x00:
            scale = 2
            p += 1
        elif b == 0x01:
            scale = 4
            p += 1
        if p >= end:
            return None
        opnum = blob[p]
        if opnum >= len(names):
            return None
        name = names[opnum]
        if name in ("Wide", "ExtraWide"):
            return None
        p += 1
        used = []
        for od in ops[name]["operands"]:
            size = od["base"] * (scale if od["scalable"] else 1)
            if p + size > end:
                return None
            used.append((od["type"], blob[p:p + size]))
            p += size
        out.append((p - 1, name, used))
    if p != end:
        return None
    return out


class Scanner(object):
    def __init__(self, payload, table):
        self.d = payload
        self.table = table
        self.bcas = []
        self.sfis = []
        self.strings = []
        self.stats = {"bca_ok": 0, "bca_fail": 0, "sfi_ok": 0}

    # ---- raw group reader (header only) ----------------------------------
    def raw_group_at(self, q):
        """If d[q] starts a raw group, return (content, next_pos) else None."""
        d = self.d
        n = len(d)
        if q >= n:
            return None
        b = d[q]
        if 0x60 <= b < 0x80:
            ln = b - 0x60 + 1
            content = d[q + 1:q + 1 + ln * 4]
            if len(content) < ln * 4:
                return None
            return bytes(content), q + 1 + ln * 4
        if b == 0x11:
            v, vn = u30_at(d, q + 1)
            if v is None or v > 100000:
                return None
            s = q + 1 + vn
            e = s + v * 4
            if e > n:
                return None
            return bytes(d[s:e]), e
        return None

    # ---- BytecodeArray scan ----------------------------------------------
    def scan_bcas(self):
        d = self.d
        n = len(d)
        seen = set()
        for i in range(n - 24):
            if d[i] != 0x03:                       # kNewObject Trusted
                continue
            size, sn = u30_at(d, i + 1)
            if size is None or size < 10 or size > 20000:
                continue
            p = i + 1 + sn
            mb = d[p]
            p += 1
            if not (0x90 <= mb < 0x98 or mb == K_BACKREF
                    or mb == K_ROOTARRAY):
                continue
            if mb in (K_BACKREF, K_ROOTARRAY):
                _v, vn = u30_at(d, p)
                if vn is None:
                    continue
                p += vn
            if p >= n or d[p] != K_INIT_SELF_INDIRECT:
                continue
            p += 1
            # length raw group: [60 xxxx0000] (Smi)
            g = self.raw_group_at(p)
            if g is None:
                continue
            content, p2 = g
            if len(content) != 4:
                continue
            length = struct.unpack_from("<i", content, 0)[0] >> 1
            if length < 0 or length > 400000:
                continue
            # wrapper: [01][08][map(+u30)][1d][04][u30 bca-index]
            if p2 >= n or d[p2] != 0x01:
                continue
            ws, wsn = u30_at(d, p2 + 1)
            if ws != 2:
                continue
            wq = p2 + 1 + wsn
            wm = d[wq]
            wq += 1
            if wm in (K_BACKREF, K_ROOTARRAY):
                _v, vn = u30_at(d, wq)
                if vn is None:
                    continue
                wq += vn
            if wq + 2 > n or d[wq] != K_INDIRECT_PREFIX \
                    or d[wq + 1] != K_BACKREF:
                continue
            idx, idn = u30_at(d, wq + 2)
            if idx is None:
                continue
            if idx in seen:
                continue
            # window scan for the tail raw group(s)
            hit = self._find_bca_tail(p2 + 8, length, size)
            if hit is None:
                self.stats["bca_fail"] += 1
                continue
            code, frame, param_size, max_args, incoming, tail_end, dec = hit
            seen.add(idx)
            self.stats["bca_ok"] += 1
            pool = self._try_pool(d, p2, size)
            self.bcas.append({
                "header_pos": i, "index": idx, "length": length,
                "frame_size": frame, "parameter_size": param_size,
                "max_arguments": max_args, "incoming": incoming,
                "code": code, "decoded": dec, "tail_end": tail_end,
                "pool": pool,
                "sha256": hashlib.sha256(code).hexdigest(),
            })

    def _try_pool(self, d, wrapper_pos, objsize):
        """After the wrapper comes [20 (protected)][cp object]. If the cp is
        an inline kNewObject TrustedFixedArray, parse its refs shallowly:
        rootconsts, Smis (raw), backrefs (closure SFIs), inline strings."""
        n = len(d)
        p = wrapper_pos
        if p >= n or d[p] != K_PROTECTED_PREFIX:
            return None
        p += 1
        if p >= n or not (0x00 <= d[p] < 0x04):
            return None
        size, sn = u30_at(d, p + 1)
        if size is None or size < 2 or size > 4000:
            return None
        p += 1 + sn
        if p >= n:
            return None
        mb = d[p]
        p += 1
        if mb in (K_BACKREF, K_ROOTARRAY):
            _v, vn = u30_at(d, p)
            if vn is None:
                return None
            p += vn
        g = self.raw_group_at(p)
        if g is None:
            return None
        content, p = g
        if len(content) != 4:
            return None
        ln = struct.unpack_from("<i", content, 0)[0] >> 1
        if ln < 0 or ln > 800:
            return None
        refs = []
        for _ in range(ln):
            r = self._read_pool_ref(p)
            if r is None:
                return {"length": ln, "refs": refs, "partial": True}
            p, kind, val = r
            refs.append({"kind": kind, "value": val})
        return {"length": ln, "refs": refs}

    def _read_pool_ref(self, p):
        """Shallow pool ref reader. Returns (next_pos, kind, value)."""
        d = self.d
        n = len(d)
        if p >= n:
            return None
        b = d[p]
        if b in (K_INDIRECT_PREFIX, K_PROTECTED_PREFIX, 0x18):
            r = self._read_pool_ref(p + 1)
            if r is None:
                return None
            tag = ("protected" if b == K_PROTECTED_PREFIX else
                   ("indirect" if b == K_INDIRECT_PREFIX else "weak"))
            return (r[0], tag, r[2])
        if b == K_BACKREF:
            v, vn = u30_at(d, p + 1)
            if v is None:
                return None
            return (p + 1 + vn, "backref", v)
        if b == K_ROOTARRAY:
            v, vn = u30_at(d, p + 1)
            if v is None:
                return None
            return (p + 1 + vn, "root", v)
        if K_ROOT_CONSTANTS <= b < K_ROOT_CONSTANTS + 32:
            return (p + 1, "rootconst", b - K_ROOT_CONSTANTS)
        if 0x90 <= b < 0x98:
            return (p + 1, "hot", b - 0x90)
        if 0x60 <= b < 0x80:
            ln = b - 0x60 + 1
            content = d[p + 1:p + 1 + ln * 4]
            if len(content) < ln * 4:
                return None
            if ln == 1:
                iv = struct.unpack_from("<i", content, 0)[0]
                return (p + 1 + 4, "smi", iv >> 1)
            return (p + 1 + ln * 4, "raw", bytes(content))
        if b == 0x11:
            v, vn = u30_at(d, p + 1)
            if v is None:
                return None
            content = d[p + 1 + vn:p + 1 + vn + v * 4]
            if len(content) < v * 4:
                return None
            if v == 1:
                iv = struct.unpack_from("<i", content, 0)[0]
                return (p + 1 + vn + v * 4, "smi", iv >> 1)
            return (p + 1 + vn + v * 4, "raw", bytes(content))
        if b == 0x17:
            return (p + 1, "weaknull", None)
        if 0x00 <= b < 0x04:
            # inline object - string? SFI? FixedArray? try to classify
            size, sn = u30_at(d, p + 1)
            if size is None or size < 1 or size > 5000:
                return None
            mp = p + 1 + sn
            if mp >= n:
                return None
            mb = d[mp]
            if mb in (K_ROOT_CONSTANTS + STR1_MAP_RC,
                      K_ROOT_CONSTANTS + STR2_MAP_RC):
                text = self._string_at(mp + 1,
                                       mb == K_ROOT_CONSTANTS
                                       + STR1_MAP_RC)
                if text is not None:
                    g = self.raw_group_at(mp + 1)
                    if g:
                        return (g[1], "string", text)
            if mb == K_ROOT_CONSTANTS + SFI_MAP_RC:
                q = mp + 1
                if q + 1 < n and d[q] == K_INDIRECT_PREFIX \
                        and d[q + 1] == K_BACKREF:
                    v, vn = u30_at(d, q + 2)
                    if v is not None:
                        g = self.raw_group_at(q + 2 + vn)
                        return ((g[1] if g else q + 2 + vn), "sfiref", v)
            c = C(d, p)
            s = skip_full_slot(c)
            if s is None:
                return None
            return (c.p, "obj", None)
        return None

    def _find_bca_tail(self, qstart, length, objsize):
        """Bare-bytecode scan: the bytecode bytes live contiguously in the
        stream right after a 12-byte header (frame, params, max_args,
        incoming). Find any position where BOTH validate."""
        d = self.d
        n = len(d)
        if length < 1:
            return None
        q = max(qstart, 12)
        limit = min(n, qstart + 2048)
        best = None
        while q + length <= n:
            dec = validate_bytecode(d[q:q + length], self.table, length)
            if dec is not None and q - 12 >= qstart:
                hdr = d[q - 12:q]
                frame = struct.unpack_from("<i", hdr, 0)[0]
                param_size = struct.unpack_from("<H", hdr, 4)[0]
                max_args = struct.unpack_from("<H", hdr, 6)[0]
                incoming = struct.unpack_from("<i", hdr, 8)[0]
                if self._sane(frame, param_size, max_args, incoming):
                    best = (bytes(d[q:q + length]), frame, param_size,
                            max_args, incoming, q + length, dec)
                    break
            q += 1
        return best

    @staticmethod
    def _sane(frame, param_size, max_args, incoming):
        """Physical sanity for BytecodeArray header ints."""
        if frame % 8 != 0 or frame > 2 * 1024 * 1024:
            return False
        if param_size > 4096 or max_args > 4096:
            return False
        if incoming < -3 or incoming > 4096:
            return False
        return True

    # ---- SharedFunctionInfo scan -------------------------------------------
    def scan_sfis(self):
        d = self.d
        n = len(d)
        for i in range(n - 16):
            if d[i] != 0x01:                       # kNewObject Old
                continue
            size, sn = u30_at(d, i + 1)
            if size != 12:
                continue
            p = i + 1 + sn
            if p >= n or d[p] != K_ROOT_CONSTANTS + SFI_MAP_RC:
                continue
            p += 1
            if p >= n or d[p] != K_INDIRECT_PREFIX:
                continue
            p += 1
            # fd: [04][u30 backref]  OR  inline kNewObject (BCA right here)
            fd_idx = None
            q = p
            if d[q] == K_BACKREF:
                idx, fn = u30_at(d, q + 1)
                if idx is None:
                    continue
                fd_idx = idx
                q = q + 1 + fn
            elif 0x00 <= d[q] < 0x04:
                # inline trusted object: walk to ITS wrapper's backref
                if d[q] != 0x03:
                    # rarely SFI fd could be inline non-trusted - skip
                    continue
                s2, sn2 = u30_at(d, q + 1)
                if s2 is None:
                    continue
                w = q + 1 + sn2
                mb = d[w]
                w += 1
                if mb in (K_BACKREF, K_ROOTARRAY):
                    _v, vn = u30_at(d, w)
                    if vn is None:
                        continue
                    w += vn
                if w >= n or d[w] != K_INIT_SELF_INDIRECT:
                    continue
                w += 1
                g = self.raw_group_at(w)
                if g is None:
                    continue
                w = g[1]
                # wrapper: [01][08][map(+u30)][1d][04][u30]
                if w >= n or d[w] != 0x01:
                    continue
                ws, wsn = u30_at(d, w + 1)
                if ws != 2:
                    continue
                wq = w + 1 + wsn
                wm = d[wq]
                wq += 1
                if wm in (K_BACKREF, K_ROOTARRAY):
                    _v, vn = u30_at(d, wq)
                    if vn is None:
                        continue
                    wq += vn
                if wq + 2 > n or d[wq] != K_INDIRECT_PREFIX \
                        or d[wq + 1] != K_BACKREF:
                    continue
                idx, fn = u30_at(d, wq + 2)
                if idx is None:
                    continue
                fd_idx = idx
                q = wq + 2 + fn
            else:
                continue
            # window scan: inline name string + 24B raw ints
            window = 600 if fd_idx is not None else 200
            name, raws, endp = self._scan_sfi_tail(q, window)
            if name is None:
                # name may live inside a ScopeInfo object: try to find one
                name = self._scan_scopeinfo_name(q, window)
            if raws is None:
                continue
            flen = struct.unpack_from("<h", raws, 0)[0]
            fparam = struct.unpack_from("<H", raws, 2)[0]
            self.stats["sfi_ok"] += 1
            self.sfis.append({"stream_pos": i, "fd_index": fd_idx,
                              "length": flen,
                              "formal_param_count": fparam,
                              "name": name, "tail_end": endp})

    def _scan_scopeinfo_name(self, qstart, window):
        """Find a ScopeInfo (map=rootconst19) in the window and decode its
        function_name field: [01][size][53][raw length smi][raw flags smi]
        [function_name: inline string | rootconst]."""
        d = self.d
        n = len(d)
        q = qstart
        limit = min(n, qstart + window)
        while q < limit:
            if d[q] == 0x01:
                size, sn = u30_at(d, q + 1)
                mp = q + 1 + sn
                if size is not None and 3 <= size <= 4000 and mp < n \
                        and d[mp] == K_ROOT_CONSTANTS + 19:
                    # candidate ScopeInfo - parse header
                    c = mp + 1
                    g1 = self.raw_group_at(c)
                    if g1 is None:
                        q += 1
                        continue
                    c = g1[1]
                    g2 = self.raw_group_at(c)
                    if g2 is None:
                        q += 1
                        continue
                    c = g2[1]
                    # function_name: inline string?
                    if c < n and d[c] == 0x01:
                        size2, sn2 = u30_at(d, c + 1)
                        mp2 = c + 1 + sn2
                        if size2 is not None and 2 <= size2 <= 4000 \
                                and mp2 < n and d[mp2] in (
                                    K_ROOT_CONSTANTS + STR1_MAP_RC,
                                    K_ROOT_CONSTANTS + STR2_MAP_RC):
                            text = self._string_at(
                                mp2 + 1, d[mp2] == K_ROOT_CONSTANTS
                                + STR1_MAP_RC)
                            if text is not None:
                                return text
                    # rootconst = shared/no name sentinel - keep scanning
                    # for the NEXT scopeinfo candidate in window
            q += 1
        return None

    def _scan_sfi_tail(self, qstart, window=200):
        d = self.d
        n = len(d)
        q = qstart
        limit = min(n, qstart + 200)
        name = None
        raws = None
        endp = None
        while q < limit:
            # inline string?
            if d[q] == 0x01:
                size, sn = u30_at(d, q + 1)
                mp = q + 1 + sn
                if size is not None and 2 <= size <= 4000 \
                        and mp < n and d[mp] in (
                            K_ROOT_CONSTANTS + STR1_MAP_RC,
                            K_ROOT_CONSTANTS + STR2_MAP_RC):
                    text = self._string_at(mp + 1,
                                           d[mp] == K_ROOT_CONSTANTS
                                           + STR1_MAP_RC)
                    if text is not None and name is None:
                        name = text
                        q = self._string_end(mp + 1)
                        continue
            g = self.raw_group_at(q)
            if g is not None:
                content, nxt = g
                buf = bytearray(content)
                qq = nxt
                while len(buf) < 24 and qq < limit:
                    g2 = self.raw_group_at(qq)
                    if g2 is None:
                        break
                    c2, nn = g2
                    buf += c2
                    qq = nn
                if len(buf) >= 24:
                    # validate: formal_param_count sane?
                    fparam = struct.unpack_from("<H", buf, 2)[0]
                    if fparam <= 100 or fparam >= 0x7FFE:
                        raws = bytes(buf[:24])
                        endp = qq
                        break
            q += 1
        return name, raws, endp

    def _string_at(self, p, one_byte):
        d = self.d
        g = self.raw_group_at(p)
        if g is None:
            return None
        content, _ = g
        if len(content) < 8:
            return None
        length = struct.unpack_from("<I", content, 4)[0]
        if length == 0 or 8 + length > len(content) or length > 4096:
            return None
        body = content[8:8 + length]
        try:
            if one_byte:
                return body.decode("latin-1")
            return body.decode("utf-16-le", errors="replace")
        except Exception:
            return None

    def _string_end(self, p):
        g = self.raw_group_at(p)
        if g is None:
            return p
        return g[1]

    # ---- strings standalone ---------------------------------------------
    def scan_strings(self):
        d = self.d
        n = len(d)
        for i in range(n - 10):
            if d[i] != 0x01:
                continue
            size, sn = u30_at(d, i + 1)
            if size is None or size < 2 or size > 600:
                continue
            p = i + 1 + sn
            if p >= n:
                continue
            m = d[p]
            if m not in (K_ROOT_CONSTANTS + STR1_MAP_RC,
                         K_ROOT_CONSTANTS + STR2_MAP_RC):
                continue
            text = self._string_at(p + 1,
                                   m == K_ROOT_CONSTANTS + STR1_MAP_RC)
            if text is not None and text.strip():
                self.strings.append({"stream_pos": i, "text": text,
                                     "two_byte": m == K_ROOT_CONSTANTS
                                     + STR2_MAP_RC})


def disasm_text(bca):
    """Readable bytecode disassembly lines for one validated BCA."""
    out = []
    for (off, name, ops) in bca["decoded"]:
        parts = []
        for (t, raw) in ops:
            if t in ("Reg", "RegOut", "RegList", "RegPair", "RegOutList",
                     "RegOutPair", "RegOutTriple", "RegInOut"):
                parts.append("r%d" % int.from_bytes(raw, "little",
                                                    signed=True))
            elif t == "Imm":
                v = int.from_bytes(raw, "little", signed=True)
                if name.startswith("Jump"):
                    parts.append("->%d" % (off + v))
                else:
                    parts.append("[%d]" % v)
            else:
                parts.append("[%d]" % int.from_bytes(raw, "little"))
        out.append("  %4d  %-18s %s" % (off, name, " ".join(parts)))
    return "\n".join(out)


def pool_text(bca):
    pool = bca.get("pool")
    if not pool:
        return ""
    lines = ["  const-pool(%d):" % pool["length"]]
    for i, r in enumerate(pool["refs"]):
        k = r["kind"]
        v = r["value"]
        if k == "string":
            lines.append('    [%d] string %r' % (i, v))
        elif k == "smi":
            lines.append("    [%d] smi %d" % (i, v))
        elif k == "sfiref":
            lines.append("    [%d] closure-SFI(backref %d)" % (i, v))
        elif k == "rootconst":
            lines.append("    [%d] root#%d" % (i, v))
        elif k in ("backref", "hot", "protected", "indirect"):
            lines.append("    [%d] %s %s" % (i, k, v))
        else:
            lines.append("    [%d] %s" % (i, k))
    if pool.get("partial"):
        lines.append("    (partial - pool parse stopped)")
    return "\n".join(lines)


def extract(path, table=None):
    table = table or load_table()
    data = open(path, "rb").read()
    n = struct.unpack_from("<I", data, 20)[0]
    payload = data[32:32 + n]
    sc = Scanner(payload, table)
    sc.scan_bcas()
    sc.scan_sfis()
    sc.scan_strings()
    return sc


def summarize(sc):
    lines = []
    lines.append("bytecode arrays validated : %d (rejected: %d)"
                 % (sc.stats["bca_ok"], sc.stats["bca_fail"]))
    lines.append("shared function infos     : %d" % len(sc.sfis))
    linked = sum(1 for s in sc.sfis
                 if s["fd_index"] is not None
                 and any(b["index"] == s["fd_index"] for b in sc.bcas))
    lines.append("SFIs linked to a BCA      : %d" % linked)
    named = sum(1 for s in sc.sfis if s.get("name"))
    lines.append("SFIs with name            : %d" % named)
    lines.append("strings                   : %d" % len(sc.strings))
    total = sum(b["length"] for b in sc.bcas)
    lines.append("total bytecode bytes      : %d" % total)
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    for path in sys.argv[1:]:
        sc = extract(path)
        print("== %s" % os.path.basename(path))
        print(summarize(sc))
        print()
