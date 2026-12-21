#!/usr/bin/env python3
"""Audit symlink rootfs: absolut vs relatif. Dasar aturan 'semua symlink harus relatif' di SPEC bagian 4.1.
Pakai: symlink_audit.py <pohon rootfs> [listing 7z -slt] > laporan.md"""
import os, sys, re
root = sys.argv[1]; ab, rel, n = [], [], 0
for d, dirs, files in os.walk(root):
    for x in dirs + files:
        p = os.path.join(d, x)
        if os.path.islink(p):
            t = os.readlink(p); n += 1; (ab if t.startswith("/") else rel).append((os.path.relpath(p, root), t))
print("# Audit symlink rootfs\n\nDi pohon hasil ekstrak: **%d** symlink, **%d** relatif, **%d** absolut.\n" % (n, len(rel), len(ab)))
for p, t in ab[:40]: print("- `%s` -> `%s`" % (p, t))
if len(sys.argv) > 2 and os.path.exists(sys.argv[2]):
    print("\n## Menurut isi arsip (`7z l -slt`)\n\nMembedakan isi asli arsip dari hasil penulisan ulang saat ekstrak.\n")
    arc = []
    for blk in open(sys.argv[2], errors="replace").read().split("\n\n"):
        f = dict(re.findall(r"^(Path|Attributes|Symbolic Link|Link) = (.*)$", blk, re.M))
        tgt = f.get("Symbolic Link") or f.get("Link")
        if tgt: arc.append((f.get("Path", "?"), tgt))
    if not arc: print("Versi 7z ini tidak menampilkan target symlink di listing; pakai 7-Zip >= 21 atau bandingkan manual.")
    else:
        aa = [x for x in arc if x[1].startswith("/")]
        print("Di arsip: %d symlink, absolut = %d." % (len(arc), len(aa)))
        for p, t in aa[:40]: print("- `%s` -> `%s`" % (p, t))
