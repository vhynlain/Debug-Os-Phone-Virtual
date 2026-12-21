import os, shutil, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import fix_symlinks as fx


class FixSymlinksTest(unittest.TestCase):
    def setUp(self):
        self.t = os.path.realpath(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, self.t)
        self.out = os.path.join(self.t, "twoyi", "rootfs")           # folder -o 7z
        self.rootfs = os.path.join(self.out, "rootfs")               # arsip membawa folder 'rootfs/'
        os.makedirs(os.path.join(self.rootfs, "sbin"))
        os.makedirs(os.path.join(self.rootfs, "system", "etc"))
        open(os.path.join(self.rootfs, "sbin", "charger"), "w").close()

    def link(self, rel, target):
        os.symlink(target, os.path.join(self.rootfs, rel))

    def target(self, rel):
        return os.readlink(os.path.join(self.rootfs, rel))

    def test_restores_prefixed_absolute(self):
        self.link("charger", self.out + "/sbin/charger")             # hasil tulis-ulang 7-Zip
        ch = fx.restore(self.out, self.rootfs)
        self.assertEqual(ch, [("charger", self.out + "/sbin/charger", "/sbin/charger")])
        self.assertEqual(self.target("charger"), "/sbin/charger")

    def test_leaves_relative_and_foreign_absolute(self):
        self.link("etc", "system/etc")
        self.link("sbin/ueventd", "../init")
        self.link("x", "/system/lib64/libx.so")                      # sudah benar, jangan disentuh
        self.link("y", self.out + "-lain/a")                         # awalan mirip tapi bukan folder keluaran
        self.assertEqual(fx.restore(self.out, self.rootfs), [])
        self.assertEqual(self.target("etc"), "system/etc")
        self.assertEqual(self.target("sbin/ueventd"), "../init")
        self.assertEqual(self.target("x"), "/system/lib64/libx.so")
        self.assertEqual(self.target("y"), self.out + "-lain/a")

    def test_dry_run_changes_nothing(self):
        self.link("charger", self.out + "/sbin/charger")
        self.assertEqual(len(fx.restore(self.out, self.rootfs, dry_run=True)), 1)
        self.assertEqual(self.target("charger"), self.out + "/sbin/charger")

    def test_idempotent(self):
        self.link("charger", self.out + "/sbin/charger")
        fx.restore(self.out, self.rootfs)
        self.assertEqual(fx.restore(self.out, self.rootfs), [])

    def test_leftovers_and_strict_exit(self):
        self.link("bad", "/home/runner/work/x/y")
        self.assertEqual(fx.leftovers(self.rootfs), [("bad", "/home/runner/work/x/y")])
        self.assertEqual(fx.main([self.out, self.rootfs]), 0)
        self.assertEqual(fx.main([self.out, self.rootfs, "--strict"]), 1)

    def test_tsv_written(self):
        self.link("charger", self.out + "/sbin/charger")
        tsv = os.path.join(self.t, "r.tsv")
        fx.main([self.out, self.rootfs, "--tsv", tsv])
        rows = open(tsv).read().splitlines()
        self.assertEqual(rows[0], "path\ttarget_hasil_7z\ttarget_pulih")
        self.assertEqual(rows[1].split("\t")[2], "/sbin/charger")

    def test_does_not_follow_directory_symlinks(self):
        outside = os.path.join(self.t, "outside"); os.makedirs(outside)
        os.symlink(self.out + "/sbin/charger", os.path.join(outside, "z"))
        self.link("loop", outside)                                   # symlink ke folder di luar rootfs
        self.assertEqual(fx.restore(self.out, self.rootfs), [])      # isi 'outside' tidak ikut dipindai


if __name__ == "__main__":
    unittest.main()
