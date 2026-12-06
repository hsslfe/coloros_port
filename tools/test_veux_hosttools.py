import hashlib
import tempfile
import unittest
from pathlib import Path
import zipfile

from veux_hosttools import REQUIRED, acquire, unpack, valid_url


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
