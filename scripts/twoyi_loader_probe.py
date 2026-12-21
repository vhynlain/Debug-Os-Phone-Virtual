#!/usr/bin/env python3
"""Pindai semua ELF di sebuah rootfs: interpreter (PT_INTERP), kelas 32/64-bit, dan penanda loader.
Tujuan: membuktikan bagaimana Twoyi menjalankan /init tanpa root (apakah biner guest dipatch?).
Pakai: twoyi_loader_probe.py <rootfs> [nama]
"""
import collections, mmap, os, struct, sys

MARKERS = [b"TYLOADER", b"io.twoyi", b"/data/data/io.twoyi"]

def elf_info(f):
    h = f.read(64)
    if len(h) < 20 or h[:4] != b"\x7fELF":
        return None
    bits = 64 if h[4] == 2 else 32
    if bits != 64 or len(h) < 64:
        return bits, None
    phoff = struct.unpack_from("<Q", h, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", h, 54)
    f.seek(phoff)
    for _ in range(phnum):
        ph = f.read(phentsize)
        if len(ph) < 56:
            break
        t, _fl, off, _va, _pa, filesz = struct.unpack_from("<IIQQQQ", ph, 0)
        if t == 3:  # PT_INTERP
            pos = f.tell()
            f.seek(off)
            s = f.read(filesz).split(b"\0")[0].decode("latin1")
            f.seek(pos)
            return bits, s
    return bits, "(tanpa INTERP)"

def scan(root):
    interp = collections.Counter()
    klass = collections.Counter()
    hits = collections.defaultdict(list)
    total = 0
    for cur, _dirs, files in os.walk(root):
        for name in files:
            p = os.path.join(cur, name)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                with open(p, "rb") as f:
                    info = elf_info(f)
                    if not info:
                        continue
                    total += 1
                    bits, ip = info
                    klass[bits] += 1
                    interp[ip if ip else "(ELF32/tanpa baca)"] += 1
                    f.seek(0)
                    if os.path.getsize(p) == 0:
                        continue
                    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
                        for mk in MARKERS:
                            if m.find(mk) != -1:
                                hits[mk.decode()].append(os.path.relpath(p, root))
            except (OSError, ValueError):
                continue
    return total, klass, interp, hits

def main():
    root = sys.argv[1]
    label = sys.argv[2] if len(sys.argv) > 2 else root
    total, klass, interp, hits = scan(root)
    print(f"## {label}: {root}")
    print(f"ELF total: {total} | kelas: " + ", ".join(f"{k}-bit={v}" for k, v in sorted(klass.items())))
    print("\n### Interpreter (PT_INTERP) -> jumlah berkas")
    for k, v in interp.most_common():
        print(f"{v:6d}  {k}")
    print("\n### Berkas ELF yang memuat penanda loader")
    if not hits:
        print("(tidak ada)")
    for mk, lst in hits.items():
        print(f"\n[{mk}] {len(lst)} berkas")
        for x in sorted(lst)[:60]:
            print("  ", x)

if __name__ == "__main__":
    main()
