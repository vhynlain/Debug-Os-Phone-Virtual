"""Tambalan seccomp zygote: tanda-tangan Seccomp_setPolicy dari disassembly nyata (Google 0x111160, Twoyi 0x1111a0)."""
import os, struct, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import patch_zygote_seccomp as psz

GOOGLE = [0xa9bf7bfd, 0x910003fd, 0x97fe38e8, 0x340000a0, 0x97fe38f6, 0x36000120, 0xa8c17bfd, 0xd65f03c0,
          0xf00004c2, 0x9103fc42, 0x321e03e0, 0xaa1f03e1]
TWOYI = [0xa9bf7bfd, 0x910003fd, 0x97fe38ea, 0x340000a0, 0x97fe38f8, 0x36000120, 0xa8c17bfd, 0xd65f03c0,
         0xd00004c2, 0x91355c42, 0x321e03e0, 0xaa1f03e1]


def blob(words, pad_before=0x40, pad_after=0x40):
    junk = struct.pack("<I", 0xd503201f)  # nop
    return junk * (pad_before // 4) + struct.pack(f"<{len(words)}I", *words) + junk * (pad_after // 4)


class PatchTest(unittest.TestCase):
    def test_google_ditambal_tepat_satu_kata(self):
        d = blob(GOOGLE)
        new, st, at = psz.patch_bytes(d)
        self.assertEqual(st, "ditambal")
        self.assertEqual(at, 0x40 + 4 * 3)
        self.assertEqual(struct.unpack_from("<I", new, at)[0], 0x14000005)
        diff = [i for i in range(len(d)) if d[i] != new[i]]
        self.assertTrue(all(at <= i < at + 4 for i in diff))  # hanya 4 byte yang berubah

    def test_twoyi_juga_cocok(self):
        self.assertEqual(psz.patch_bytes(blob(TWOYI))[1], "ditambal")

    def test_idempoten(self):
        once, _, _ = psz.patch_bytes(blob(GOOGLE))
        again, st, _ = psz.patch_bytes(once)
        self.assertEqual(st, "sudah")
        self.assertEqual(once, again)

    def test_tidak_ditemukan(self):
        self.assertEqual(psz.patch_bytes(b"\x00" * 256)[1], "tidak-ditemukan")
        w = list(GOOGLE); w[3] = 0x340000c0  # cbz sasaran lain = fungsi berbeda
        self.assertEqual(psz.patch_bytes(blob(w))[1], "tidak-ditemukan")

    def test_ganda_ditolak(self):
        d = blob(GOOGLE) + blob(GOOGLE)
        new, st, _ = psz.patch_bytes(d)
        self.assertEqual(st, "ganda")
        self.assertEqual(new, d)

    def test_patch_file_check_tidak_menulis(self):
        p = os.path.join(tempfile.mkdtemp(), "lib.so")
        open(p, "wb").write(blob(GOOGLE))
        self.assertEqual(psz.patch_file(p, check=True)[0], "ditambal")
        self.assertEqual(open(p, "rb").read(), blob(GOOGLE))
        self.assertEqual(psz.patch_file(p)[0], "ditambal")
        self.assertEqual(psz.patch_file(p)[0], "sudah")

    def test_instruksi_b_menuju_sasaran_cbz(self):
        # cbz w0,+0x14 = imm19 5 ; b +0x14 = imm26 5 -> sasaran identik
        self.assertEqual((psz.CBZ_WORD >> 5) & 0x7FFFF, 5)
        self.assertEqual(psz.B_PERMISSIVE & 0x3FFFFFF, 5)
        self.assertEqual(psz.B_PERMISSIVE >> 26, 0b000101)


if __name__ == "__main__":
    unittest.main()
