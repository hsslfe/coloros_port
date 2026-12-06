import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from veux_stage import image_size, select_parts, layout, extract

class StageTests(unittest.TestCase):
    def test_donor_firmware_excluded(self):
        self.assertEqual(select_parts("donor", ["system", "my_product", "boot", "vendor", "modem", "odm", "dtbo"]), ["my_product", "system"])

    def test_base_allowlist(self):
        self.assertEqual(select_parts("base", ["boot", "vendor", "abl", "modem", "dtbo"]), ["boot", "dtbo", "vendor"])

    def test_sparse_expanded_size(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "image"
            p.write_bytes(struct.pack("<I4H4I", 0xED26FF3A, 1, 0, 28, 12, 4096, 128, 1, 0))
            self.assertEqual(image_size(p), 524288)

    def test_capacity_screen(self):
        result = layout({"vendor": 1, "odm": 1},
                        {"system": 9_000_000_000, "system_ext": 1, "product": 1,
                         "my_product": 1_000_000_000})
        self.assertFalse(result["core_over_tree_limit"])
        self.assertTrue(result["all_candidates_over_tree_limit"])

    def test_zip_extraction_allowlist(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "input.zip"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("images/system.img", b"test")
                z.writestr("images/boot.img", b"donor boot")
            out = Path(d) / "out"
            self.assertEqual(extract(p, {"type": "images"}, ["system"], out, None), {"system": 4})
            self.assertFalse((out / "boot.img").exists())

    def test_ambiguous_archive_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "input.zip"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("a/system.img", b"one")
                z.writestr("b/system.img", b"two")
            with self.assertRaises(ValueError):
                extract(p, {"type": "images"}, ["system"], Path(d) / "out", None)

if __name__ == "__main__":
    unittest.main()
