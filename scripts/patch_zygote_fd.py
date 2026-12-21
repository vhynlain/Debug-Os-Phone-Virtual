#!/usr/bin/env python3
"""Tambal libandroid_runtime.so Google 8.1 arm64: whitelist descriptor zygote tidak lagi menolak.

FileDescriptorInfo::CreateFromFd memanggil IsAllowed() di dua tempat (socket dan file). Bila ditolak,
'tbz w0, #0' melompat ke jalur gagal. Keduanya diganti NOP sehingga hasil IsAllowed diabaikan.
Jenis st_mode yang tidak didukung (mis. pipe) TETAP ditolak. Ini melonggarkan pemeriksaan di dalam guest.

Pemakaian: patch_zygote_fd.py PATH [--check]. Keluar 0 = ditambal/sudah; 3 = tanda-tangan tidak cocok.
"""
import os, struct, sys

NOP = 0xD503201F
BL = (0x94000000, 0xFC000000)
def x(v): return (v, 0xFFFFFFFF)
HEAD = [x(0x910083E1), x(0xAA1503E0), BL]   # add x1,sp,#0x20; mov x0,x21; bl IsAllowed
SITES = {
    "socket": HEAD + [x(0x360012E0), x(0x321A07E0)],
    "file":   HEAD + [x(0x36000C00), x(0x320003E1), x(0x2A1303E0)],
}
IDX = 3


def find(words, sig):
    return [i for i in range(len(words) - len(sig) + 1)
            if all((words[i + k] == NOP) if (k == IDX and words[i + k] == NOP) else (words[i + k] & m) == v
                   for k, (v, m) in enumerate(sig))]


def patch_bytes(data):
    """(data_baru, {lokasi: (status, offset)}). Semua-atau-tidak: gagal satu = data tidak diubah."""
    words = list(struct.unpack_from(f"<{len(data) // 4}I", data))
    out, res = bytearray(data), {}
    for name, sig in SITES.items():
        hit = find(words, sig)
        if len(hit) != 1:
            return data, {name: ("ganda" if hit else "tidak-ditemukan", None)}
        i = hit[0] + IDX
        res[name] = ("sudah" if words[i] == NOP else "ditambal", i * 4)
        struct.pack_into("<I", out, i * 4, NOP)
    return bytes(out), res


def patch_file(path, check=False):
    os.chmod(path, os.stat(path).st_mode | 0o600)
    with open(path, "rb") as f:
        data = f.read()
    new, res = patch_bytes(data)
    ok = all(s in ("ditambal", "sudah") for s, _ in res.values())
    if ok and not check and new != data:
        with open(path, "wb") as f:
            f.write(new)
    return ok, res


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    ok, res = patch_file(sys.argv[1], "--check" in sys.argv)
    print(res)
    sys.exit(0 if ok else 3)
