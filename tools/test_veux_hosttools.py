import hashlib
import json
import os
import sys
from unittest.mock import patch
import tempfile
import unittest
from pathlib import Path
import zipfile

from veux_hosttools import REQUIRED, acquire, main, unpack, valid_url


class HostToolsTests(unittest.TestCase):
    def test_verified_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "tools.zip"
            with zipfile.ZipFile(archive, "w") as z:
                for name in REQUIRED:
                    z.writestr(name, b"fixture, never executed")
            pin = hashlib.sha256(archive.read_bytes()).hexdigest()
            result = acquire(archive, root / "out", pin, "")
            self.assertEqual(result["source"], "verified_cached_archive")
            self.assertTrue((root / "out/bin/checkvintf").is_file())

    def test_untrusted_zip_never_extracted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "tools.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("../escape", b"unsafe")
            pin = hashlib.sha256(archive.read_bytes()).hexdigest()
            for bad in (pin, "0" * 64):
                with self.assertRaises(ValueError):
                    unpack(archive, root / "out", bad)
                self.assertFalse((root / "out").exists())
                self.assertFalse((root / "escape").exists())

    def test_url_rejects_credentials_and_cleartext(self):
        self.assertTrue(valid_url("https://example.com/otatools.zip"))
        self.assertFalse(valid_url("http://example.com/otatools.zip"))
        self.assertFalse(valid_url("https://name:password@example.com/otatools.zip"))

    def test_missing_apex_dependency_rejected(self):
        for missing in ("bin/debugfs_static", "bin/fsck.erofs"):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = root / "tools.zip"
                with zipfile.ZipFile(archive, "w") as z:
                    for name in REQUIRED - {missing}:
                        z.writestr(name, b"fixture")
                pin = hashlib.sha256(archive.read_bytes()).hexdigest()
                with self.assertRaisesRegex(ValueError, missing):
                    unpack(archive, root / "out", pin)
                self.assertFalse((root / "out").exists())

    def test_unconfigured_is_a_failed_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "report.json"
            outputs = root / "outputs.txt"
            with patch.dict(os.environ, {"GITHUB_OUTPUT": str(outputs)}, clear=True):
                with patch.object(sys, "argv", ["hosttools", str(root / "tools.zip"),
                                                str(root / "out"), str(report)]):
                    self.assertEqual(main(), 1)
            self.assertEqual(json.loads(report.read_text())["status"], "not_configured")
            self.assertEqual(outputs.read_text(), "available=false\n")
            self.assertFalse((root / "out").exists())

    def test_configured_verified_cache_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "tools.zip"
            report = root / "report.json"
            outputs = root / "outputs.txt"
            with zipfile.ZipFile(archive, "w") as z:
                for name in REQUIRED:
                    z.writestr(name, b"fixture, never executed")
            pin = hashlib.sha256(archive.read_bytes()).hexdigest()
            with patch.dict(os.environ, {"GITHUB_OUTPUT": str(outputs),
                                         "VEUX_OTATOOLS_SHA256": pin}, clear=True):
                with patch.object(sys, "argv", ["hosttools", str(archive),
                                                str(root / "out"), str(report)]):
                    self.assertEqual(main(), 0)
            self.assertEqual(json.loads(report.read_text())["status"], "acquired")
            self.assertEqual(outputs.read_text(), "available=true\n")
