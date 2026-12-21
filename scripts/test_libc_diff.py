import os, shutil, subprocess, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import twoyi_libc_diff as D

HAVE = shutil.which("gcc") and shutil.which("readelf")

@unittest.skipUnless(HAVE, "butuh gcc + readelf")
class LibcDiffTest(unittest.TestCase):
    def build(self, d, name, src):
        c = os.path.join(d, name + ".c"); open(c, "w").write(src)
        o = os.path.join(d, name + ".so")
        subprocess.run(["gcc", "-shared", "-fPIC", "-O0", "-o", o, c], check=True)
        return o

    def test_detects_added_changed_and_strings(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d)
        stock = self.build(d, "stock", 'int execve_x(const char*p){return p!=0;}\nint keep(void){return 1;}\n')
        patched = self.build(d, "patched", 'const char*T="TYLOADER=/data/data/io.twoyi/loader64";\n'
                             'int execve_x(const char*p){volatile int a=0;a+=1;a+=2;a+=3;return p!=0&&a;}\n'
                             'int keep(void){return 1;}\nint ty_translate(const char*p){return p[0];}\n')
        r = D.diff(patched, stock)
        self.assertIn("ty_translate", [n for n, _ in r["only_a"]])
        self.assertIn("execve_x", [n for n, _, _ in r["changed"]])
        self.assertTrue(any("TYLOADER" in s for s in r["str_only_a"]))
        md = D.render(r, patched, stock)
        self.assertIn("ty_translate", md); self.assertIn("TYLOADER", md)

if __name__ == "__main__":
    unittest.main()
