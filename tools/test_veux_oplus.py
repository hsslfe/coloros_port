import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from veux_oplus import is_gate, page_gates, select_catalog_gates, transfer_gate

GATE = "https://component-ota-cn.allawntech.com/downloadCheck?x=1"
DIRECT = "https://gauss-cdn.allawnfs.com/a.zip?Expires=123"
PIN = {"model": "PJT110", "version": "PJT110_16.0.5.1300(CN01)",
       "reported_md5": "abc", "size_bytes": 10}


class RenewableDonorTests(unittest.TestCase):
    def test_catalog_does_not_select_other_release(self):
        row = {"model": "PJT110", "region": "CN", "md5": "abc",
               "size": 10, "source_url": GATE}
        self.assertEqual(select_catalog_gates({"releases": [row]}, PIN), [GATE])
        for change in ({"model": "PJT111"}, {"region": "IN"}, {"md5": "bad"},
                       {"size": 11}, {"source_url": "https://evil.example/downloadCheck"}):
            self.assertEqual(select_catalog_gates([dict(row, **change)], PIN), [])

    def test_missing_md5_requires_exact_version_and_size(self):
        row = {"model": "PJT110", "region": "CN", "version": PIN["version"],
               "size": 10, "source_url": GATE}
        self.assertEqual(select_catalog_gates([row], PIN), [GATE])
        self.assertEqual(select_catalog_gates([dict(row, version="other")], PIN), [])

    def test_public_release_page(self):
        html = PIN["version"] + ' <a href="' + GATE + '&amp;mode=1">Official</a>'
        self.assertEqual(page_gates(html, PIN), [GATE + "&mode=1"])
        self.assertEqual(page_gates(html.replace(PIN["version"], "different release"), PIN), [])
        self.assertEqual(page_gates(PIN["version"] + " https://evil.example/downloadCheck", PIN), [])

    def test_gate_rejects_untrusted_urls(self):
        self.assertTrue(is_gate(GATE))
        for url in ("http://component-ota-cn.allawntech.com/downloadCheck",
                    "https://allawntech.com.evil.example/downloadCheck",
                    "https://user@component-ota-cn.allawntech.com/downloadCheck",
                    DIRECT):
            self.assertFalse(is_gate(url))

    def test_refresh_preserves_partial_and_checks_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            partial = Path(tmp) / "donor.partial"
            calls = []
            def curl(args, **kwargs):
                calls.append((args, kwargs))
                if len(calls) == 1:
                    partial.write_bytes(b"12345")
                    return SimpleNamespace(returncode=22)
                self.assertIn("--continue-at", args)
                self.assertNotIn(DIRECT, args)
                partial.write_bytes(b"1234567890")
                return SimpleNamespace(returncode=0)
            with patch("veux_oplus.resolve_gate", return_value=DIRECT) as resolver, \
                 patch("veux_oplus.subprocess.run", side_effect=curl), \
                 patch("veux_oplus.time.sleep"):
                self.assertTrue(transfer_gate(GATE, partial, 10))
                self.assertEqual(resolver.call_count, 2)
            self.assertEqual(partial.stat().st_size, 10)


if __name__ == "__main__":
    unittest.main()
