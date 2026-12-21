import json, os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import gen_matrix

class MatrixTest(unittest.TestCase):
    def setUp(self):
        self.cfg = gen_matrix.load(os.path.join(ROOT, "config", "roms.json"))

    def test_config_valid(self):
        self.assertEqual(gen_matrix.validate(self.cfg), [])

    def test_total(self):
        self.assertEqual(len(gen_matrix.build(self.cfg)), 31)

    def test_android4_only_32bit(self):
        for x in gen_matrix.build(self.cfg):
            if int(x["api"]) < 21: self.assertEqual(x["bits"], 32, x)

    def test_arm_only(self):
        for x in gen_matrix.build(self.cfg):
            self.assertIn(x["abi"], ("armeabi-v7a", "arm64-v8a"), x)

    def test_android13_to_15_present_arm64(self):
        for api in (33, 34, 35):
            got = gen_matrix.build(self.cfg, str(api))
            self.assertEqual([x["abi"] for x in got], ["arm64-v8a"], api)

    def test_android12_only_64bit(self):
        for x in gen_matrix.build(self.cfg):
            if int(x["api"]) >= 31: self.assertEqual(x["bits"], 64, x)

    def test_android5_to_11_has_both(self):
        for api in range(21, 31):
            bits = {x["bits"] for x in gen_matrix.build(self.cfg, str(api))} if api in {r["api"] for r in self.cfg["roms"]} else {32, 64}
            self.assertEqual(bits, {32, 64}, api)

    def test_filter(self):
        self.assertEqual({x["api"] for x in gen_matrix.build(self.cfg, "19,27")}, {"19", "27"})

    def test_filter_tolerant_separators(self):
        self.assertEqual({x["api"] for x in gen_matrix.build(self.cfg, " 19, 27 ;30")}, {"19", "27", "30"})

    def test_all_aliases(self):
        for w in ("all", "ALL", "", None, "semua", "*"):
            self.assertEqual(len(gen_matrix.build(self.cfg, w)), 31, w)

    def test_typo_is_reported(self):
        # kasus log nyata: APIS="al" (salah ketik dari "all") dulu hanya jadi "Matriks kosong"
        self.assertEqual(gen_matrix.unknown_apis(self.cfg, "al"), ["al"])
        self.assertEqual(gen_matrix.unknown_apis(self.cfg, "27,999"), ["999"])
        self.assertEqual(gen_matrix.unknown_apis(self.cfg, "all"), [])

    def test_violation_detected(self):
        bad = json.loads(json.dumps(self.cfg))
        bad["roms"][-1]["abis"].append("x86")      # API 35 + x86 (32-bit dan dilarang)
        bad["roms"][0]["abis"].append("arm64-v8a")  # 4.0 + 64-bit
        bad["roms"][1]["abis"].append("x86_64")     # API 15: x86 dilarang + 64-bit di bawah API 21
        self.assertEqual(len(gen_matrix.validate(bad)), 5)

if __name__ == "__main__":
    unittest.main()
