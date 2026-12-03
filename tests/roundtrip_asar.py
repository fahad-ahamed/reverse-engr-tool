#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
roundtrip_asar.py - Universal RE Toolkit v1.5 round-trip verifier.

Answers: does the RECOVERED source tree reassemble into the ORIGINAL
asar archive, byte-for-byte? Streams everything (no temp file):

  1. reuse the original container header verbatim (pickle + JSON index),
  2. per file: sha256(original payload slice) vs sha256(recovered file),
  3. replica hash = sha256(header_blob + recovered bytes in original
     offset order) vs sha256(original archive),
  4. contiguity check (no gaps / slack in the payload region).

Usage:
  python3 roundtrip_asar.py <original.asar> <recovered-tree>
Exit 0 only when byte-identical.
"""
import os
import sys
import json
import hashlib

CHUNK = 8 * 1024 * 1024


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def walk_files(node, prefix=""):
    for name, ent in node.items():
        p = prefix + "/" + name if prefix else name
        if "files" in ent:
            yield from walk_files(ent["files"], p)
        else:
            yield p, ent


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    asar = os.path.abspath(sys.argv[1])
    tree = os.path.abspath(sys.argv[2])
    fsize = os.path.getsize(asar)
    print("original asar : %s" % asar)
    print("recovered tree: %s" % tree)
    print("asar size     : %d bytes" % fsize)

    with open(asar, "rb") as f:
        b0 = f.read(4)
        hsize = int.from_bytes(f.read(4), "little")
        pickle_size = int.from_bytes(f.read(4), "little")
        jsize = int.from_bytes(f.read(4), "little")
        json_bytes = f.read(jsize)
        payload_start = 8 + hsize
        payload_len = fsize - payload_start
    assert b0 == b"\x04\x00\x00\x00", "not an asar container"
    assert pickle_size == hsize - 4, "pickle size mismatch"
    header = json.loads(json_bytes.decode("utf-8"))
    with open(asar, "rb") as f:
        header_blob = f.read(payload_start)

    packed, unpacked = [], []
    for rel, ent in walk_files(header.get("files", {})):
        if ent.get("unpacked"):
            unpacked.append((rel, ent))
        else:
            packed.append((rel, int(ent["offset"]), int(ent["size"])))
    packed.sort(key=lambda t: t[1])
    total = sum(s for _r, _o, s in packed)
    print("header        : %d packed files (%d bytes payload), %d unpacked refs"
          % (len(packed), total, len(unpacked)))
    contiguous = (total == payload_len)
    print("contiguity    : %s" % ("CONTIGUOUS" if contiguous
                                  else "GAPS FOUND"))

    matched = mismatched = missing = 0
    rep_hash_run = hashlib.sha256()
    rep_hash_run.update(header_blob)
    last_end = payload_start

    with open(asar, "rb") as orig:
        for rel, off, size in packed:
            abs_start = payload_start + off
            if abs_start != last_end:
                contiguous = False
                print("  gap before %s" % rel)
            last_end = abs_start + size
            rp = os.path.join(tree, rel.replace("/", os.sep))
            if not os.path.isfile(rp):
                missing += 1
                print("  MISSING in recovered tree: %s" % rel)
                continue
            h1, h2 = hashlib.sha256(), hashlib.sha256()
            orig.seek(abs_start)
            left = size
            with open(rp, "rb") as rf:
                while True:
                    a = orig.read(min(CHUNK, left))
                    b = rf.read(min(CHUNK, left))
                    if not a and not b:
                        break
                    left -= len(a)
                    h1.update(a)
                    h2.update(b)
                    rep_hash_run.update(b)
            if h1.hexdigest() == h2.hexdigest() and size == os.path.getsize(rp):
                matched += 1
            else:
                mismatched += 1
                print("  MISMATCH: %s" % rel)

    print("per-file      : %d MATCH, %d MISMATCH, %d MISSING"
          % (matched, mismatched, missing))

    tree_files = set()
    for dp, _dns, fns in os.walk(tree):
        for fn in fns:
            tree_files.add(os.path.relpath(os.path.join(dp, fn),
                                           tree).replace(os.sep, "/"))
    extra = tree_files - {r for r, _o, _s in packed} - {r for r, _e in unpacked}
    print("tree extras   : %d file(s) not in asar index" % len(extra))

    orig_sha = sha256_file(asar)
    replica_sha = rep_hash_run.hexdigest()
    print("original asar sha256: %s" % orig_sha)
    print("replica     sha256: %s" % replica_sha)
    verdict = (orig_sha == replica_sha and mismatched == 0 and missing == 0
               and contiguous)
    print("VERDICT: %s" % (
        "BYTE-IDENTICAL - the recovered tree reassembles into the ORIGINAL "
        "asar byte-for-byte" if verdict else
        "DIFFERENT - see details above"))
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
