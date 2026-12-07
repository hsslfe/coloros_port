import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from veux_vintf import check_args, first_api_level, root_for, apex_args, classify, PARTITIONS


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

    def test_apex_mapping_and_tool_classification(self):
        roots = {p: Path("/mnt") / p for p in PARTITIONS}
        args = check_args("/tools/checkvintf", roots, 30, Path("/tmp/apex"))
        self.assertIn("/apex:/tmp/apex", args)
        proc = SimpleNamespace(returncode=70, stdout="", stderr="Unrecognized manifest.version 9.0")
        self.assertEqual(classify(proc), "tool_error")
        self.assertEqual(classify(SimpleNamespace(returncode=1, stdout="INCOMPATIBLE\n", stderr="")), "incompatible")
        self.assertEqual(classify(SimpleNamespace(returncode=0, stdout="COMPATIBLE\n", stderr="")), "pass")
        self.assertEqual(classify(SimpleNamespace(returncode=0, stdout="", stderr="")), "check_error")

    def test_apex_host_uses_all_supported_partitions(self):
        roots = {p: Path("/mnt") / p for p in PARTITIONS}
        help_text = "--tool_path --apex_path " + " ".join("--" + p + "_path" for p in PARTITIONS)
        args = apex_args(Path("/tools/bin/apexd_host"), roots, Path("/tmp/apex"), help_text)
        self.assertIn("--odm_path", args)
        self.assertIn("/mnt/vendor", args)
        self.assertIn("/tools", args)


class OemMatrixTests(unittest.TestCase):
    def test_source_preserved_and_duplicate_removed(self):
        import xml.etree.ElementTree as ET
        from veux_vintf import stock_oem_matrix
        hal = '<hal format="hidl" optional="false"><name>vendor.test</name><version>1.0</version><interface><name>ITest</name><instance>default</instance></interface></hal>'
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "matrix.xml"
            p.write_text('<compatibility-matrix version="5.0" type="framework">' + hal + hal + '<hal><name>android.hardware.memtrack</name></hal></compatibility-matrix>')
            result = ET.fromstring(stock_oem_matrix(p, frozenset({"vendor.test"})))
            self.assertEqual(len(result.findall("hal")), 1)
            self.assertEqual(result.find("hal").get("optional"), "false")
            self.assertEqual(result.findtext("hal/version"), "1.0")
            self.assertEqual(result.findtext("hal/interface/instance"), "default")
            with self.assertRaises(ValueError):
                stock_oem_matrix(p, frozenset({"vendor.missing"}))
            with self.assertRaises(ValueError):
                stock_oem_matrix(p, frozenset({"android.hardware.memtrack"}))

    def test_platform_level_rejected(self):
        from veux_vintf import stock_oem_matrix
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "matrix.xml"
            p.write_text('<compatibility-matrix type="framework" level="5"/>')
            with self.assertRaises(ValueError):
                stock_oem_matrix(p, frozenset())
