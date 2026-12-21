import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import google_catalog, make_report, probe_rom

NEW = b'''<sys:repository xmlns:sys="http://schemas.android.com/sdk/android/repo/sys-img2/03">
<remotePackage path="system-images;android-30;google_apis;arm64-v8a"><archives><archive><complete>
<size>123456789</size><checksum type="sha1">abc123</checksum><url>arm64-v8a-30_r12.zip</url></complete></archive></archives></remotePackage>
<remotePackage path="platforms;android-30"><archives/></remotePackage></sys:repository>'''
OLD = b'''<sdk:sdk-sys-img xmlns:sdk="http://schemas.android.com/sdk/android/sys-img/5"><sdk:system-image>
<sdk:api-level>19</sdk:api-level><sdk:abi>armeabi-v7a</sdk:abi><sdk:tag-id>default</sdk:tag-id>
<sdk:archives><sdk:archive><sdk:size>99999</sdk:size><sdk:checksum type="sha1">def456</sdk:checksum>
<sdk:url>sysimg_armv7a-19_r05.zip</sdk:url></sdk:archive></sdk:archives></sdk:system-image></sdk:sdk-sys-img>'''

class CatalogTest(unittest.TestCase):
    def test_new_format(self):
        r = google_catalog.parse_xml(NEW, "https://x/y/")
        self.assertEqual(len(r), 1)
        self.assertEqual((r[0]["api"], r[0]["tag"], r[0]["abi"]), ("30", "google_apis", "arm64-v8a"))
        self.assertEqual(r[0]["url"], "https://x/y/arm64-v8a-30_r12.zip")

    def test_old_format(self):
        r = google_catalog.parse_xml(OLD, "https://x/y/")
        self.assertEqual((r[0]["api"], r[0]["abi"], r[0]["tag"], r[0]["sha1"]), ("19", "armeabi-v7a", "default", "def456"))

    def test_pick_prefers_default_tag(self):
        imgs = [{"api": "30", "abi": "x86", "tag": "google_apis", "size": 1}, {"api": "30", "abi": "x86", "tag": "default", "size": 9}]
        self.assertEqual(probe_rom.pick_image(imgs, "30", "x86")[0]["tag"], "default")
        self.assertEqual(probe_rom.pick_image(imgs, "31", "x86"), [])

class ReportTest(unittest.TestCase):
    def test_render(self):
        rows = [{"api": "31", "abi": "arm64-v8a", "name": "12 S", "bits": "64", "image_found": "tidak", "boot": "SKIP"}]
        md = make_report.render(rows)
        self.assertIn("TIDAK ADA", md)
        self.assertIn("API 31 arm64-v8a", md)

if __name__ == "__main__":
    unittest.main()
