import tempfile
import unittest
from pathlib import Path
from veux_vintf import check_args, first_api_level, root_for, PARTITIONS


class VintfTests(unittest.TestCase):
    def test_candidate_uses_base_vendor_and_odm(self):
        self.assertEqual(PARTITIONS["vendor"], "base")
        self.assertEqual(PARTITIONS["odm"], "base")
        self.assertEqual(PARTITIONS["system"], "donor")
        roots = {p: Path("/mnt") / p for p in PARTITIONS}
        args = check_args("/tools/checkvintf", roots, 31)
        self.assertIn("/vendor:/mnt/vendor", args)
        self.assertIn("ro.product.first_api_level=31", args)
        self.assertNotIn("--kernel", args)

    def test_system_as_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / "system/etc").mkdir(parents=True)
            self.assertEqual(root_for(p, "system"), p / "system")
            (p / "etc").mkdir()
            self.assertEqual(root_for(p, "system"), p)

    def test_api_from_real_vendor_properties(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.assertIsNone(first_api_level(p))
            (p / "build.prop").write_text("ro.product.first_api_level=31\n")
            self.assertEqual(first_api_level(p), 31)
