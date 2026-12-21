"""Kelompok rc di assemble_rootfs: rc donor menimpa rc Google. Plus laporan beda string."""
import os, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import assemble_rootfs as ar


def mk(root, files):
    for rel, data in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)


DONOR = {
    "init": b"\x7fELF TYLOADER",
    "init.rc": b"x",
    "system/etc/init/netd.rc": b"service netd\n class svc\n",
    "system/etc/init/vold.rc": b"service vold\n class svc\n",
    "system/etc/seccomp_policy/mediaextractor.policy": b"# for twoyi\nmemfd_create: 1\n",
    "system/lib64/libandroid_runtime.so": b"runtime-twoyi seccomp_skip_marker",
    "system/lib64/libprocessgroup.so": b"pg-twoyi",
    "system/lib64/libart.so": b"art",
}


class RcTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        mk(self.d, DONOR)
        self.entries = ar.walk_donor(self.d)

    def groups(self, boot="twoyi"):
        return ar.classify(self.d, self.entries, boot)

    def test_rc_donor_ditimpa_hanya_bila_boot_twoyi(self):
        g = self.groups("twoyi")
        self.assertEqual(g["system/etc/init/netd.rc"], "rc")
        self.assertEqual(g["system/etc/init/vold.rc"], "rc")
        self.assertEqual(g["system/etc/seccomp_policy/mediaextractor.policy"], "policy")
        g = self.groups("google")
        self.assertNotIn("system/etc/init/netd.rc", g)





    def test_probe_ada(self):
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "scripts", "seccomp_probe.py")))

    def test_strings_diff_melaporkan_tambah_dan_kurang(self):
        base = tempfile.mkdtemp()
        mk(base, {"system/lib64/libandroid_runtime.so": b"runtime-google set_seccomp_filter_x"})
        out = os.path.join(tempfile.mkdtemp(), "o.txt")
        n = ar.strings_diff(base, self.d, ("system/lib64/libandroid_runtime.so", "system/lib64/hilang.so"), out)
        txt = open(out).read()
        self.assertEqual(n, 2)
        self.assertIn("- runtime-google set_seccomp_filter_x", txt)
        self.assertIn("+ runtime-twoyi seccomp_skip_marker", txt)
        self.assertIn("hilang.so: tidak ada di salah satu sisi", txt)




if __name__ == "__main__":
    unittest.main()
