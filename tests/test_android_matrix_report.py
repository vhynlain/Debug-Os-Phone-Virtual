import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

S = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "android_matrix_report.py"


def run(*a):
    return subprocess.run([sys.executable, str(S), *a], capture_output=True, text=True)


class MatrixTest(unittest.TestCase):
    def test_plan(self):
        r = run("plan", "27, 29", "28,34")
        self.assertEqual(r.returncode, 0, r.stderr)
        m = json.loads(r.stdout.splitlines()[0].split("=", 1)[1])
        self.assertEqual(len(m["include"]), 4)
        self.assertEqual(m["include"][0], {"api": 27, "tsdk": 28})
        self.assertEqual(json.loads(r.stdout.splitlines()[1].split("=", 1)[1]), [28, 34])

    def test_plan_limits(self):
        self.assertNotEqual(run("plan", "", "28").returncode, 0)
        self.assertNotEqual(run("plan", ",".join(str(i) for i in range(21, 42)), "27,28,34").returncode, 0)

    def _mk(self, root, name, meta, kv=None):
        d = pathlib.Path(root, name)
        d.mkdir()
        (d / "meta.json").write_text(json.dumps(meta))
        if kv is not None:
            (d / "result.json").write_text(json.dumps(kv))

    def test_report(self):
        with tempfile.TemporaryDirectory() as t:
            self._mk(t, "matrix-29-28", {"api": "29", "target_sdk": "28", "release": "10", "status": "ok"},
                     {"exec.datadir": "EACCES", "sbx.exec_linker": "OK", "sbx.seccomp": "2",
                      "selinux_domain": "u:r:untrusted_app_27:s0"})
            self._mk(t, "matrix-21-27", {"api": "21", "target_sdk": "27", "release": "5.0", "status": "ok"},
                     {"exec.datadir": "OK"})
            self._mk(t, "matrix-30-34", {"api": "30", "target_sdk": "34", "release": "11", "status": "app-crash"})
            out = pathlib.Path(t, "M.md")
            r = run("report", t, str(out))
            self.assertEqual(r.returncode, 0, r.stderr)
            txt = out.read_text()
            lines = [l for l in txt.splitlines() if l.startswith("| 2") or l.startswith("| 3")]
            self.assertEqual([l.split("|")[1].strip() for l in lines], ["21", "29", "30"])  # urut API
            self.assertIn("lewat linker: BOLEH", txt)
            self.assertIn("exec langsung dari folder data: BOLEH", txt)
            self.assertIn("tidak ada data (app-crash)", txt)

    def test_report_empty(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(run("report", t).returncode, 0)


if __name__ == "__main__":
    unittest.main()
