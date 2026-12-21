import json, os, shutil, subprocess, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import make_pack_report as mr

class ReportTest(unittest.TestCase):
    def test_statuses_and_cli(self):
        t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, t)
        plan = [{"api": "27", "name": "8.1 Oreo", "abi": "arm64-v8a"}, {"api": "26", "name": "8.0 Oreo", "abi": "armeabi-v7a"},
                {"api": "15", "name": "4.0.3", "abi": "armeabi-v7a"}, {"api": "30", "name": "11 R", "abi": "armeabi-v7a"},
                {"api": "19", "name": "4.4", "abi": "armeabi-v7a"}]
        json.dump(plan, open(os.path.join(t, "plan.json"), "w"))
        a = os.path.join(t, "all")
        d = os.path.join(a, "pack-api27-arm64-v8a"); os.makedirs(d)
        json.dump({"size": 300 * 2**20, "has_init": True, "complete": True, "partitions": [{"name": "system", "fs": "ext4"}], "skipped": []},
                  open(os.path.join(d, "android-api27-arm64-v8a.json"), "w"))
        open(os.path.join(d, "tarball.tar.zst"), "w").write("big")
        d = os.path.join(a, "pack-api26-armeabi-v7a"); os.makedirs(d)
        open(os.path.join(d, "log.txt"), "w").write("## android-api26\nTidak ada image resmi untuk API 26 armeabi-v7a\n")
        d = os.path.join(a, "pack-api15-armeabi-v7a"); os.makedirs(d)
        json.dump({"size": 70 * 2**20, "has_init": False, "complete": False, "partitions": [], "skipped": ["x"]},
                  open(os.path.join(d, "android-api15-armeabi-v7a.json"), "w"))
        d = os.path.join(a, "pack-api19-armeabi-v7a"); os.makedirs(d)
        open(os.path.join(d, "log.txt"), "w").write("a\nb\nGAGAL: partisi system tidak berhasil dibongkar: ['x']\n")
        rows = {r["api"]: r for r in mr.collect(a, plan)}
        self.assertEqual(rows["27"]["status"], "OK"); self.assertEqual(rows["15"]["status"], "OK tidak lengkap")
        self.assertEqual(rows["26"]["status"], "TIDAK TERSEDIA"); self.assertIn("Tidak ada image", rows["26"]["note"])
        self.assertEqual(rows["30"]["status"], "TIDAK ADA HASIL"); self.assertIn("GAGAL", rows["19"]["note"])
        out = os.path.join(t, "out")
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "scripts", "make_pack_report.py"), a, os.path.join(t, "plan.json"), out],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        s = open(os.path.join(out, "SUMMARY.md")).read()
        self.assertIn("OK lengkap: **1**", s); self.assertIn("gagal: **2**", s); self.assertIn("tidak tersedia di Google: **1**", s)
        self.assertFalse(os.path.exists(os.path.join(out, "pack-api27-arm64-v8a", "tarball.tar.zst")))

if __name__ == "__main__":
    unittest.main()
