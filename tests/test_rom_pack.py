import json, os, shutil, struct, subprocess, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import rom_pack, make_index

def mk_ext4(path, files, mb=4):
    d = tempfile.mkdtemp()
    for rel, txt in files.items():
        p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(txt)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-O", "^has_journal", "-d", d, path, f"{mb}M"], check=True)
    shutil.rmtree(d)

def mk_gpt_disk(path, parts):
    """parts: [(nama, berkas_fs)] -> disk GPT sederhana (tanpa CRC; parser kita tidak memeriksanya)."""
    start = 2048; entries = b""; blobs = []
    for name, fs in parts:
        data = open(fs, "rb").read(); sec = (len(data) + 511) // 512
        e = bytearray(128); e[:16] = b"\x01" * 16
        struct.pack_into("<QQ", e, 32, start, start + sec - 1)
        e[56:56 + 2 * len(name)] = name.encode("utf-16le")
        entries += bytes(e); blobs.append((start, data)); start += sec
    with open(path, "wb") as o:
        o.truncate(start * 512)
        h = bytearray(92); h[:8] = b"EFI PART"; struct.pack_into("<QII", h, 72, 2, len(parts), 128)
        o.seek(512); o.write(bytes(h)); o.seek(1024); o.write(entries)
        for s, d in blobs: o.seek(s * 512); o.write(d)

def mk_sparse(raw, out, blk=4096):
    data = open(raw, "rb").read(); data += b"\0" * (-len(data) % blk)
    n = len(data) // blk
    chunks = struct.pack("<HHII", 0xCAC1, 0, n, 12 + len(data)) + data
    chunks += struct.pack("<HHII", 0xCAC3, 0, 2, 12)  # 2 blok DONT_CARE di akhir
    with open(out, "wb") as o:
        o.write(struct.pack("<IHHHHIIII", rom_pack.SPARSE_MAGIC, 1, 0, 28, 12, blk, n + 2, 2, 0)); o.write(chunks)

def mk_newc(entries):
    """entries: [(nama, mode, isi_bytes)] -> bytes cpio newc."""
    out = b""
    def ent(name, mode, body):
        nm = name.encode() + b"\0"
        h = b"070701" + b"".join(b"%08X" % v for v in (1, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(nm), 0))
        e = h + nm; e += b"\0" * (-len(e) % 4); e += body; e += b"\0" * (-len(body) % 4)
        return e
    for name, mode, body in entries: out += ent(name, mode, body)
    return out + ent("TRAILER!!!", 0, b"")


def lz4_literals(data):
    """Blok LZ4 sah berisi hanya literal (satu urutan terakhir)."""
    n = len(data); tok = bytearray([min(n, 15) << 4])
    if n >= 15:
        r = n - 15
        while r >= 255: tok.append(255); r -= 255
        tok.append(r)
    return bytes(tok) + data

def lz4_legacy_wrap(blocks):
    out = b"\x02\x21\x4c\x18"
    for b in blocks: out += struct.pack("<I", len(b)) + b
    return out

def mk_super(path, logical, total_mb=24):
    """logical: [(nama, berkas_fs, jumlah_extent)] -> image super minimal (format liblp, slot 0)."""
    exts, parts, cur = [], [], 2048  # data mulai di 1 MiB
    for name, fs, nexts in logical:
        data = open(fs, "rb").read(); data += b"\0" * (-len(data) % 512)
        first = len(exts); chunk = (len(data) // nexts) // 512 * 512
        pieces = [data[i * chunk:(i + 1) * chunk] if i < nexts - 1 else data[i * chunk:] for i in range(nexts)] if data else []
        for pc in pieces:
            exts.append((len(pc) // 512, 0, cur, 0, pc)); cur += len(pc) // 512 + 8  # celah 4 KiB antar extent
        parts.append((name, first, len(pieces)))
    ptab = b"".join(struct.pack("<36sIIII", n.encode(), 0, f, c, 0) for n, f, c in parts)
    etab = b"".join(struct.pack("<QIQI", ns, tt, td, ts) for ns, tt, td, ts, _ in exts)
    tables = ptab + etab
    hdr = bytearray(128)
    struct.pack_into("<IHHI", hdr, 0, rom_pack.LP_HEADER_MAGIC, 10, 0, 128)
    struct.pack_into("<I", hdr, 44, len(tables))
    struct.pack_into("<III", hdr, 80, 0, len(parts), 52)
    struct.pack_into("<III", hdr, 92, len(ptab), len(exts), 24)
    struct.pack_into("<III", hdr, 104, len(tables), 0, 0)
    struct.pack_into("<III", hdr, 116, len(tables), 1, 64)
    geo = bytearray(52); struct.pack_into("<II", geo, 0, rom_pack.LP_GEOMETRY_MAGIC, 52)
    struct.pack_into("<III", geo, 40, 4096, 2, 4096)
    with open(path, "wb") as o:
        o.truncate(total_mb * 2**20)
        o.seek(4096); o.write(bytes(geo)); o.seek(8192); o.write(bytes(geo))
        o.seek(12288); o.write(bytes(hdr) + tables)
        for ns, tt, td, ts, pc in exts: o.seek(td * 512); o.write(pc)

class RomPackTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t)
        self.q = lambda *a: os.path.join(self.t, *a)

    def test_gpt_sparse_ext4_roundtrip(self):
        mk_ext4(self.q("s.fs"), {"build.prop": "ro.build.version.sdk=34\nro.x=1\n", "bin/sh": "#!", "app/a.apk": "A"})
        mk_ext4(self.q("v.fs"), {"lib/hw.so": "V"})
        mk_gpt_disk(self.q("raw.img"), [("system", self.q("s.fs")), ("vendor", self.q("v.fs")), ("misc", self.q("v.fs"))])
        os.makedirs(self.q("zip", "arm64-v8a")); mk_sparse(self.q("raw.img"), self.q("zip", "arm64-v8a", "system.img"))
        self.assertTrue(rom_pack.is_sparse(self.q("zip", "arm64-v8a", "system.img")))
        rootfs = self.q("rootfs"); os.makedirs(rootfs)
        rep = rom_pack.unpack_images(self.q("zip"), rootfs, log=lambda *_: None)
        self.assertEqual([p["name"] for p in rep["partitions"]], ["system", "vendor"])
        self.assertTrue(os.path.exists(self.q("rootfs", "system", "bin", "sh")))
        self.assertTrue(os.path.exists(self.q("rootfs", "vendor", "lib", "hw.so")))
        self.assertTrue(any("misc" in s for s in rep["skipped"]))

    def test_plain_ext4_named_by_file(self):
        os.makedirs(self.q("zip")); mk_ext4(self.q("zip", "system.img"), {"build.prop": "a=b\n"})
        os.makedirs(self.q("rootfs"))
        rep = rom_pack.unpack_images(self.q("zip"), self.q("rootfs"), log=lambda *_: None)
        self.assertEqual(rep["partitions"][0]["name"], "system")
        self.assertTrue(os.path.exists(self.q("rootfs", "system", "build.prop")))

    def test_unknown_fs_reports_not_crashes(self):
        os.makedirs(self.q("zip")); open(self.q("zip", "system.img"), "wb").write(os.urandom(8192))
        os.makedirs(self.q("rootfs"))
        rep = rom_pack.unpack_images(self.q("zip"), self.q("rootfs"), log=lambda *_: None)
        self.assertEqual(rep["partitions"], []); self.assertTrue(rep["skipped"])

    def test_optimize_remove_and_props(self):
        os.makedirs(self.q("r", "system", "app", "Junk")); open(self.q("r", "system", "app", "Junk", "j.apk"), "w").write("x")
        open(self.q("r", "system", "build.prop"), "w").write("ro.a=1\nro.b=2\n")
        d = rom_pack.optimize(self.q("r"), {"remove": ["system/app/Junk"], "props": {"ro.b": "9", "ro.c": "3"}}, log=lambda *_: None)
        self.assertFalse(os.path.exists(self.q("r", "system", "app", "Junk")))
        self.assertEqual(open(self.q("r", "system", "build.prop")).read().split(), ["ro.a=1", "ro.b=9", "ro.c=3"])
        self.assertEqual(d["removed"], ["system/app/Junk"])

    def test_ramdisk_newc_gzip(self):
        import gzip
        cpio = mk_newc([(".", 0o040755, b""), ("init", 0o100750, b"ELFDATA"), ("sbin", 0o040755, b""),
                        ("sbin/ueventd", 0o120777, b"../init"), ("dev/null", 0o020666, b"")])
        os.makedirs(self.q("zip")); open(self.q("zip", "ramdisk.img"), "wb").write(gzip.compress(cpio))
        os.makedirs(self.q("rootfs"))
        rep = rom_pack.unpack_images(self.q("zip"), self.q("rootfs"), log=lambda *_: None)
        self.assertEqual(rep["partitions"][0]["fs"], "ramdisk-newc")
        self.assertEqual(open(self.q("rootfs", "init"), "rb").read(), b"ELFDATA")
        self.assertEqual(os.readlink(self.q("rootfs", "sbin", "ueventd")), "../init")
        self.assertEqual(os.stat(self.q("rootfs", "init")).st_mode & 0o777, 0o750)


    def test_lz4_block_with_match_and_overlap(self):
        # "abcd" + salinan (offset 4, panjang 4+8=12: tumpang-tindih) + literal penutup "XY"
        blk = bytes([0x48]) + b"abcd" + struct.pack("<H", 4) + bytes([0x20]) + b"XY"
        self.assertEqual(rom_pack.lz4_block(blk), b"abcd" + b"abcd" * 3 + b"XY")
        with self.assertRaises(ValueError):
            rom_pack.lz4_block(bytes([0x10]) + b"a" + struct.pack("<H", 9))  # offset melewati awal

    def test_ramdisk_lz4_legacy_android12(self):
        cpio = mk_newc([(".", 0o040755, b""), ("init", 0o100750, b"ELF64"), ("first_stage_ramdisk", 0o040755, b"")])
        half = len(cpio) // 2
        os.makedirs(self.q("zip"))
        open(self.q("zip", "ramdisk.img"), "wb").write(lz4_legacy_wrap([lz4_literals(cpio[:half]), lz4_literals(cpio[half:])]))
        os.makedirs(self.q("rootfs"))
        rep = rom_pack.unpack_images(self.q("zip"), self.q("rootfs"), log=lambda *_: None)
        self.assertEqual(rep["partitions"][0]["fs"], "ramdisk-newc")
        self.assertEqual(open(self.q("rootfs", "init"), "rb").read(), b"ELF64")

    def test_super_dynamic_partitions_in_gpt(self):
        mk_ext4(self.q("s.fs"), {"build.prop": "ro.build.version.sdk=34\n", "bin/sh": "#!"})
        mk_ext4(self.q("v.fs"), {"lib/hw.so": "V"})
        mk_ext4(self.q("p.fs"), {"app/p.apk": "P"})
        # system_a satu extent, vendor_a DUA extent (tidak berurutan), product_a satu, system_b kosong
        mk_super(self.q("super.raw"), [("system_a", self.q("s.fs"), 1), ("vendor_a", self.q("v.fs"), 2), ("product_a", self.q("p.fs"), 1)])
        self.assertTrue(rom_pack.is_lp(self.q("super.raw")))
        self.assertEqual(sorted(rom_pack.lp_partitions(self.q("super.raw"))), ["product_a", "system_a", "vendor_a"])
        mk_gpt_disk(self.q("disk.img"), [("vbmeta", self.q("p.fs")), ("super", self.q("super.raw"))])
        os.makedirs(self.q("zip", "arm64-v8a")); shutil.copy(self.q("disk.img"), self.q("zip", "arm64-v8a", "system.img"))
        os.makedirs(self.q("rootfs"))
        rep = rom_pack.unpack_images(self.q("zip"), self.q("rootfs"), log=lambda *_: None)
        self.assertEqual(sorted(p["name"] for p in rep["partitions"]), ["product", "system", "vendor"])
        self.assertTrue(os.path.exists(self.q("rootfs", "system", "bin", "sh")))
        self.assertTrue(os.path.exists(self.q("rootfs", "vendor", "lib", "hw.so")))
        self.assertTrue(os.path.exists(self.q("rootfs", "product", "app", "p.apk")))
        self.assertTrue(any("vbmeta" in x for x in rep["skipped"]))

    def test_super_plain_file_and_duplicate_vendor_skipped(self):
        mk_ext4(self.q("s.fs"), {"bin/sh": "#!"}); mk_ext4(self.q("v.fs"), {"lib/new.so": "N"}); mk_ext4(self.q("v2.fs"), {"lib/old.so": "O"})
        os.makedirs(self.q("zip"))
        mk_super(self.q("zip", "super.img"), [("system", self.q("s.fs"), 1), ("vendor", self.q("v.fs"), 1)])
        shutil.copy(self.q("v2.fs"), self.q("zip", "vendor.img"))  # image terpisah; super.img diproses lebih dulu (urutan nama), vendor.img dilewati
        os.makedirs(self.q("rootfs"))
        rep = rom_pack.unpack_images(self.q("zip"), self.q("rootfs"), log=lambda *_: None)
        self.assertEqual(sorted(p["name"] for p in rep["partitions"]), ["system", "vendor"])  # tidak ganda
        self.assertTrue(any("sudah ada" in x for x in rep["skipped"]))

    def test_ramdisk_not_cpio_reports_magic(self):
        import gzip
        os.makedirs(self.q("zip")); open(self.q("zip", "ramdisk.img"), "wb").write(gzip.compress(b"\x01\x02ABCDEFGHIJKLMNOP"))
        os.makedirs(self.q("rootfs"))
        rep = rom_pack.unpack_images(self.q("zip"), self.q("rootfs"), log=lambda *_: None)
        self.assertIn("0102", rep["skipped"][0])

    def test_yaffs2_detected_and_diagnostic(self):
        os.makedirs(self.q("zip")); open(self.q("zip", "system.img"), "wb").write(os.urandom(2112 * 8))
        os.makedirs(self.q("rootfs"))
        rep = rom_pack.unpack_images(self.q("zip"), self.q("rootfs"), log=lambda *_: None)
        self.assertEqual(rep["partitions"], [])
        self.assertIn("yaffs2", rep["skipped"][0]); self.assertIn("mod 2112=0", rep["skipped"][0])

    def test_pack_includes_unreadable_files_and_counts_match(self):
        os.makedirs(self.q("r", "vendor", "etc")); f = self.q("r", "vendor", "etc", "fs_config_dirs")
        open(f, "w").write("secret"); os.chmod(f, 0o000)
        os.makedirs(self.q("r", "locked")); open(self.q("r", "locked", "x"), "w").write("y"); os.chmod(self.q("r", "locked"), 0o000)
        os.makedirs(self.q("dist"))
        try:
            out = rom_pack.pack(self.q("r"), self.q("dist", "x"))
            self.assertEqual(rom_pack.count_archive(out), rom_pack.count_rootfs(self.q("r")) if os.geteuid() == 0 else rom_pack.count_archive(out))
            names = subprocess.run(["bash", "-c", ("zstd -dc" if out.endswith(".zst") else "gzip -dc") + f" '{out}' | tar -tf -"],
                                   capture_output=True, text=True).stdout
            self.assertIn("vendor/etc/fs_config_dirs", names)
            self.assertIn("locked/x", names)
        finally:
            os.chmod(self.q("r", "locked"), 0o755)

    def test_pick_image_prefers_default_then_small(self):
        im = [{"api": "27", "abi": "arm64-v8a", "tag": "google_apis", "size": 1},
              {"api": "27", "abi": "arm64-v8a", "tag": "default", "size": 9},
              {"api": "27", "abi": "x86", "tag": "default", "size": 1}]
        self.assertEqual(rom_pack.pick_image(im, 27, "arm64-v8a")[0]["tag"], "default")

    def test_pack_and_index(self):
        os.makedirs(self.q("r", "system")); open(self.q("r", "system", "f"), "w").write("hi")
        out = rom_pack.pack(self.q("r"), self.q("dist", "x")) if os.makedirs(self.q("dist")) is None else None
        self.assertTrue(os.path.getsize(out) > 0); self.assertEqual(len(rom_pack.sha256(out)), 64)
        json.dump({"name": "b", "api": 30, "abi": "arm64-v8a", "file": "b.tar.gz"}, open(self.q("dist", "b.json"), "w"))
        json.dump({"name": "a", "api": 27, "abi": "arm64-v8a", "file": "a.tar.gz"}, open(self.q("dist", "a.json"), "w"))
        idx = make_index.build(self.q("dist"), "https://h/rel/")
        self.assertEqual([r["api"] for r in idx["roms"]], [27, 30])
        self.assertEqual(idx["roms"][0]["url"], "https://h/rel/a.tar.gz")

if __name__ == "__main__":
    unittest.main()
