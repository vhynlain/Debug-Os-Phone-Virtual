#!/usr/bin/env python3
"""Tambal libandroid_runtime.so Google 8.1 arm64: whitelist descriptor tidak menolak, capset dilewati.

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
# nama: (tanda-tangan, indeks kata yang diganti, kata baru)
SITES = {
    "socket": (HEAD + [x(0x360012E0), x(0x321A07E0)], 3, NOP),
    "file": (HEAD + [x(0x36000C00), x(0x320003E1), x(0x2A1303E0)], 3, NOP),
    # ForkAndSpecializeCommon: 'bl capset' -> 'mov w0, #0'. Twoyi membuang capset; di guest tanpa root
    # capset ditolak dan zygote abort "capset failed".
    "capset": ([x(0x910723E1), x(0xB901D3FB), x(0xF90013E8), x(0xB901DFE8), BL,
                x(0x3100041F), x(0x54000221)], 4, 0x52800000),
}


def find(words, sig, idx, new):
    return [i for i in range(len(words) - len(sig) + 1)
            if all((k == idx and words[i + k] == new) or (words[i + k] & m) == v
                   for k, (v, m) in enumerate(sig))]


def patch_bytes(data):
    """(data_baru, {lokasi: (status, offset)}). Semua-atau-tidak: gagal satu = data tidak diubah."""
    words = list(struct.unpack_from(f"<{len(data) // 4}I", data))
    out, res = bytearray(data), {}
    for name, (sig, idx, new) in SITES.items():
        hit = find(words, sig, idx, new)
        if len(hit) != 1:
            return data, {name: ("ganda" if hit else "tidak-ditemukan", None)}
        i = hit[0] + idx
        res[name] = ("sudah" if words[i] == new else "ditambal", i * 4)
        struct.pack_into("<I", out, i * 4, new)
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
