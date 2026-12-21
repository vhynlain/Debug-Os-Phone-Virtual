import os, shutil, struct, subprocess, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import twoyi_binder_dissect as tb

STR_AT = 0x100
CODE_AT = 0x80


def fake_elf():
    """ELF64 aarch64 mini: 1 PT_LOAD (R+X) yang mencakup seluruh berkas, vaddr = offset.
    0x80 adrp x0,#0 | 0x84 add x0,x0,#0x100 | 0x88 bl 0xa0 | 0x8c stp x29,x30,[sp,#-32]! | 0xa0 ret"""
    b = bytearray(0x200)
    b[:4] = b"\x7fELF"; b[4] = 2; b[5] = 1
    struct.pack_into("<H", b, 18, 183)
    struct.pack_into("<Q", b, 32, 64)                      # e_phoff
    struct.pack_into("<HHHHH", b, 54, 56, 1, 64, 0, 0)     # phentsize, phnum, shentsize, shnum, shstrndx
    struct.pack_into("<IIQQQQQQ", b, 64, 1, 5, 0, 0, 0, len(b), len(b), 0x1000)
    code = [0x90000000, 0x91000000 | (STR_AT << 10), 0x94000000 | ((0xA0 - 0x88) // 4), 0xA9BE7BFD, 0xD65F03C0]
    # urutan di 0x80: adrp, add, (nop), bl di 0x88 -> sesuaikan: 0x80,0x84,0x88
    struct.pack_into("<5I", b, CODE_AT, *code)
    struct.pack_into("<I", b, 0xA0, 0xD65F03C0)
    b[STR_AT:STR_AT + 13] = b"/dev/vbinder\0"
    return bytes(b)


class BinderDissectTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t)
        self.p = os.path.join(self.t, "init")
        open(self.p, "wb").write(fake_elf())

    def test_decode_adrp_add_bl(self):
        e = tb.Elf(self.p)
        ev, starts = tb.decode(e)
        self.assertIn((0x84, "adrp+add", STR_AT), ev)
        self.assertIn((0x88, "bl", 0xA0), ev)
        self.assertIn(0x8C, starts)                         # prolog stp x29,x30,[sp,#-32]!

    def test_cstr(self):
        e = tb.Elf(self.p)
        self.assertEqual(e.cstr(STR_AT)[0], "/dev/vbinder")
        self.assertEqual(e.cstr(STR_AT + 5)[0], "vbinder")  # alamat di tengah string (tail merging)
        self.assertIsNone(e.cstr(CODE_AT))                  # byte kode bukan string

    def test_scan_and_end_to_end(self):
        root = os.path.join(self.t, "rootfs"); os.makedirs(os.path.join(root, "system"))
        shutil.copy(self.p, os.path.join(root, "init"))
        open(os.path.join(root, "ueventd.rc"), "w").write("/dev/vndbinder 0666 root root\n")
        hits = tb.scan_tree(root)
        self.assertTrue(hits["init"]["elf"])
        self.assertIn("ueventd.rc", hits)
        out = os.path.join(self.t, "out")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "twoyi_binder_dissect.py"), root, "--out", out],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = open(os.path.join(out, "BINDER-REPORT.md")).read()
        self.assertIn("/dev/vbinder", rep)
        self.assertIn("`init`", rep)

    def test_not_elf64_raises(self):
        q = os.path.join(self.t, "x"); open(q, "wb").write(b"\x7fELF\x01\x01" + b"\0" * 80)
        with self.assertRaises(ValueError):
            tb.Elf(q)


if __name__ == "__main__":
    unittest.main()
