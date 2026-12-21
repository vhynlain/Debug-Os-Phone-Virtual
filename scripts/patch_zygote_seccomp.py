#!/usr/bin/env python3
"""Tambal libandroid_runtime.so Google: zygote tidak lagi memasang filter seccomp (4 byte).

Fungsi Seccomp_setPolicy (AOSP 8.1) kira-kira:
    if (security_getenforce()) { if (!set_seccomp_filter()) { log; exit(1); } return; }
    log("seccomp dimatikan karena SELinux permissive"); return;
Di HP, proses guest sudah berada di bawah filter seccomp aplikasi host, dan memasang filter baru ditolak
(EACCES) -> abort 'seccomp_policy.cpp:114' -> zygote mati berulang. Tambalan: cabang 'cbz w0, permissive'
diganti 'b permissive', jadi jalur permissive (hanya log lalu return) SELALU dipakai.

Dicari lewat TANDA-TANGAN instruksi (8 kata), bukan simbol, supaya jalan di pustaka yang di-strip dan bisa dites.
Bukti bentuk fungsinya: -SECCOMP-PROBE.txt (Google 0x111160, Twoyi 0x1111a0; kode keduanya identik).

Pemakaian: patch_zygote_seccomp.py PATH_libandroid_runtime.so [--check]
Keluar: 0 = ditambal / sudah ditambal; 3 = tanda-tangan tidak ditemukan atau ganda (JANGAN pakai paketnya).
"""
import struct, sys

# (nilai, mask) per kata 32-bit little-endian
SIG = [
    (0xA9BF7BFD, 0xFFFFFFFF),  # stp x29, x30, [sp, #-16]!
    (0x910003FD, 0xFFFFFFFF),  # mov x29, sp
    (0x94000000, 0xFC000000),  # bl security_getenforce@plt
    (0x340000A0, 0xFFFFFFFF),  # cbz w0, +0x14   <-- kata yang diubah (indeks 3)
    (0x94000000, 0xFC000000),  # bl set_seccomp_filter@plt
    (0x36000120, 0xFFFFFFFF),  # tbz w0, #0, +0x24
    (0xA8C17BFD, 0xFFFFFFFF),  # ldp x29, x30, [sp], #16
    (0xD65F03C0, 0xFFFFFFFF),  # ret
]
CBZ_IDX = 3
CBZ_WORD = 0x340000A0
B_PERMISSIVE = 0x14000005  # b +0x14 (sasaran sama dengan cbz tadi)


def find(data):
    """Offset awal semua kecocokan tanda-tangan (selaras 4 byte). Kata ke-3 boleh cbz asli ATAU hasil tambalan."""
    hits = []
    n = len(data) - 4 * len(SIG)
    for off in range(0, n + 1, 4):
        ok = True
        for i, (val, mask) in enumerate(SIG):
            w = struct.unpack_from("<I", data, off + 4 * i)[0]
            if i == CBZ_IDX and w == B_PERMISSIVE:
                continue
            if (w & mask) != val:
                ok = False
                break
        if ok:
            hits.append(off)
    return hits


def patch_bytes(data):
    """(data_baru, status, offset). status: 'ditambal' | 'sudah' | 'tidak-ditemukan' | 'ganda'."""
    hits = find(data)
    if not hits:
        return data, "tidak-ditemukan", None
    if len(hits) > 1:
        return data, "ganda", hits[0]
    at = hits[0] + 4 * CBZ_IDX
    cur = struct.unpack_from("<I", data, at)[0]
    if cur == B_PERMISSIVE:
        return data, "sudah", at
    b = bytearray(data)
    struct.pack_into("<I", b, at, B_PERMISSIVE)
    return bytes(b), "ditambal", at


def patch_file(path, check=False):
    import os
    os.chmod(path, os.stat(path).st_mode | 0o600)
    data = open(path, "rb").read()
    new, status, at = patch_bytes(data)
    if status == "ditambal" and not check:
        open(path, "wb").write(new)
    return status, at


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    status, at = patch_file(sys.argv[1], "--check" in sys.argv)
    print(f"{status}" + (f" @ {at:#x}" if at is not None else ""))
    sys.exit(0 if status in ("ditambal", "sudah") else 3)


if __name__ == "__main__":
    main()
