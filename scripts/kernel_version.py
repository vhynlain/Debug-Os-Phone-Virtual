#!/usr/bin/env python3
"""Baca versi kernel ASLI dari file kernel (zImage/bzImage/Image), walau terkompresi.
Pakai: kernel_version.py <file>. Cetak satu baris 'Linux version ...' atau kosong."""
import bz2, lzma, re, sys, zlib

# Banner asli selalu diawali angka versi. String format "Linux version %s (%s)" (ada di kode kernel) DILEWATI.
PAT = re.compile(rb"Linux version [0-9]+\.[0-9]+[^\n\x00]{3,160}")

def grep(data):
    m = PAT.search(data)
    return m.group().decode(errors="replace") if m else ""

def payloads(data):
    """Hasilkan potongan hasil dekompresi dari setiap penanda kompresi di dalam file."""
    for magic, fn in ((b"\x1f\x8b\x08", lambda d: zlib.decompressobj(31).decompress(d)),
                      (b"\xfd7zXZ\x00", lambda d: lzma.LZMADecompressor(lzma.FORMAT_XZ).decompress(d)),
                      (b"BZh", lambda d: bz2.BZ2Decompressor().decompress(d)),
                      (b"\x5d\x00\x00", lambda d: lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(d))):
        n = 0
        for m in re.finditer(re.escape(magic), data):
            n += 1
            if n > 40: break
            try:
                out = fn(data[m.start():])
            except Exception:
                continue
            if out: yield out

def main():
    data = open(sys.argv[1], "rb").read()
    v = grep(data)
    if not v:
        for out in payloads(data):
            v = grep(out)
            if v: break
    print(v)

if __name__ == "__main__":
    main()
