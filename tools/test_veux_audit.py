import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from veux_audit import inspect_tree

class AuditTests(unittest.TestCase):
    def test_vintf_and_mount_reference(self):
        with tempfile.TemporaryDirectory() as d:
            r = Path(d)
            (r/"etc/vintf").mkdir(parents=True)
            (r/"etc/vintf/manifest.xml").write_text('<manifest target-level="5"><hal format="aidl"><name>android.hardware.foo</name><version>1</version></hal></manifest>')
            (r/"init.rc").write_text("import /my_product/etc/init/foo.rc\n")
            data = inspect_tree(r, "base", "vendor")
            self.assertEqual(data["vintf"][0]["hals"][0]["name"], "android.hardware.foo")
            self.assertEqual(len(data["init_partition_references"]), 1)

    def test_exact_debloat_and_privileged_exclusion(self):
        with tempfile.TemporaryDirectory() as d:
            r = Path(d)
            for name in ("app/Facebook", "priv-app/Facebook", "app/Other"):
                p = r/name
                p.mkdir(parents=True)
                (p/"base.apk").write_bytes(b"test")
            def fake(*args):
                from types import SimpleNamespace
                pkg = "com.facebook.katana" if "Facebook" in args[-1] else "com.facebook.katana.extra"
                return SimpleNamespace(stdout=f"package: name='{pkg}'\n")
            with patch("veux_audit.command", side_effect=fake):
                data = inspect_tree(r, "donor", "my_stock", "/usr/bin/aapt")
            self.assertEqual([x["path"] for x in data["apk_candidates"]], ["app/Facebook/base.apk"])
            self.assertEqual(data["apk_count"], 3)
