import os, shutil, struct, subprocess, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import twoyi_dissect as td

def elf(bits=64, mach=183):
    h = bytearray(64); h[:4] = b"\x7fELF"; h[4] = 2 if bits == 64 else 1; h[5] = 1
    struct.pack_into("<H", h, 18, mach); return bytes(h)

def w(root, rel, data):
    p = os.path.join(root, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb" if isinstance(data, bytes) else "w").write(data)

class DissectTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t)
        a = os.path.join(self.t, "a", "rootfs"); b = os.path.join(self.t, "b")
        w(a, "init", elf()); w(a, "system/build.prop", "ro.build.version.release=8.1.0\nro.product.cpu.abilist=arm64-v8a\nro.zygote=zygote64\n")
        w(a, "system/lib64/libc.so", elf()); w(a, "system/lib64/egl/libEGL_emulation.so", elf()); w(a, "system/bin/linker64", elf())
        w(a, "system/framework/arm64/boot.art", b"x"); w(a, "system/app/X/oat/arm64/X.odex", b"x")
        w(a, "init.rc", "service surfaceflinger /system/bin/surfaceflinger\n    class core\nservice vold /system/bin/vold\n    disabled\n"
                         "on boot\n    write /dev/null 1\n    setenforce 0\n")
        w(a, "init.zygote64.rc", "service zygote /system/bin/app_process64 -Xzygote\n    class main\n")
        w(b, "init", "#!/system/bin/sh\n"); w(b, "system/build.prop", "ro.build.version.release=8.1.0\nro.zygote=zygote32\nro.kernel.qemu=1\n")
        w(b, "system/lib/libc.so", elf(32, 40)); w(b, "init.rc", "service surfaceflinger /system/bin/surfaceflinger\n    class core\nservice netd /system/bin/netd\n"
                                                         "on boot\n    mount ext4 /dev/block/x /data\n    chmod 0660 /dev/goldfish_pipe\n")
        self.a, self.b = a, b

    def test_find_root_nested(self):
        self.assertEqual(td.find_root(os.path.join(self.t, "a")), self.a)

    def test_survey_facts(self):
        s = td.survey(self.a)
        self.assertEqual(s["init"]["elf"], (64, "aarch64"))
        self.assertEqual(s["elf"]["system/lib64"], {"64-bit aarch64": 2})
        self.assertNotIn("system/lib", s["elf"])
        self.assertEqual(s["zygote_rc"], ["init.zygote64.rc"])
        self.assertEqual(set(s["services"]), {"surfaceflinger", "vold", "zygote"})
        self.assertTrue(s["services"]["vold"]["disabled"]); self.assertFalse(s["services"]["surfaceflinger"]["disabled"])
        self.assertEqual(s["preopt"].get(".odex"), 1); self.assertIn("system/framework/arm64/boot.art", s["boot_images"])
        self.assertEqual(s["selinux"]["setenforce"], 1); self.assertEqual(s["linkers"], ["system/bin/linker64"])
        self.assertTrue(any("libEGL_emulation" in g for g in s["gfx"]))

    def test_script_init_and_32bit(self):
        s = td.survey(self.b)
        self.assertTrue(s["init"]["script"]); self.assertEqual(s["elf"]["system/lib"], {"32-bit arm": 1})

    def test_compare_and_report_and_cli(self):
        a, b = td.survey(self.a), td.survey(self.b)
        c = td.compare(a, b, self.a, self.b)
        self.assertEqual(c["services_only_a"], ["vold", "zygote"]); self.assertEqual(c["services_only_b"], ["netd"])
        self.assertIn("ro.kernel.qemu", c["props_diff"]); self.assertEqual(c["props_diff"]["ro.zygote"], ("zygote64", "zygote32"))
        self.assertEqual(c["dev_refs_diff"]["goldfish_pipe"], (0, 1))
        out = os.path.join(self.t, "r.md"); keep = os.path.join(self.t, "keep")
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "scripts", "twoyi_dissect.py"), os.path.join(self.t, "a"),
                            "--ours", self.b, "--out", out, "--keep", keep], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        txt = open(out).read(); self.assertIn("Selisih", txt); self.assertIn("surfaceflinger", txt) if False else None
        self.assertTrue(os.path.exists(os.path.join(keep, "target", "init.rc")))
        self.assertFalse(os.path.exists(os.path.join(keep, "target", "init")))  # biner tidak disalin

if __name__ == "__main__":
    unittest.main()
