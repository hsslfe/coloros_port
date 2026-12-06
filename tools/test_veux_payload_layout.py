import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from veux_payload_layout import parse_manifest, read_ota, candidate_groups, varint


def enc(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def u(field, value):
    return enc(field << 3) + enc(value)


def b(field, value):
    return enc((field << 3) | 2) + enc(len(value)) + value


def make_manifest(limit=16384, operation=0):
    parts = ("system", "system_ext", "product")
    data = b"".join(b(13, b(1, p.encode()) + b(7, u(1, 4096) + b(2, b"x" * 32)) + b(8, u(1, operation)))
                    for p in parts)
    group = b(1, b"stock") + u(2, limit) + b"".join(b(3, p.encode()) for p in parts)
    return u(3, 4096) + data + b(15, b(1, group) + u(2, 1))


class PayloadLayoutTests(unittest.TestCase):
    def test_group_members_and_capacity(self):
        manifest = parse_manifest(make_manifest())
        self.assertEqual(manifest["groups"][0]["limit_bytes"], 16384)
        self.assertTrue(manifest["snapshot_enabled"])
        self.assertEqual(manifest["partitions"]["product"]["bytes"], 4096)
        donor = {"system": 4096, "system_ext": 4096, "product": 4096, "my_product": 4096}
        screen = candidate_groups(manifest, manifest, {}, donor)
        self.assertTrue(screen["fits_declared_group_sizes"])
        self.assertEqual(screen["groups"][0]["headroom_bytes"], 0)
        self.assertFalse(screen["physical_super_geometry_verified"])
        donor["my_product"] += 4096
        self.assertFalse(candidate_groups(manifest, manifest, {}, donor)["fits_declared_group_sizes"])

    def test_parse_zip_header(self):
        manifest = make_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ota.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("payload.bin", struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0) + manifest)
            self.assertEqual(read_ota(path)["groups"][0]["name"], "stock")

    def test_reject_bad_metadata(self):
        bad = parse_manifest(make_manifest(4096))
        self.assertFalse(bad["groups"][0]["declared_sizes_fit"])
        with self.assertRaises(ValueError):
            candidate_groups(bad, bad, {}, {"system": 4096, "product": 4096, "system_ext": 4096})
        with self.assertRaises(ValueError):
            varint(b"\x80" * 10, 0)

    def test_newer_minor_version_and_partial_metadata(self):
        p = parse_manifest(make_manifest() + u(12, 9) + u(16, 1))
        self.assertEqual(p["minor_version"], 9)
        self.assertTrue(p["partial_update"])
        self.assertTrue(p["partitions"]["system"]["self_contained_operations"])
        with self.assertRaises(ValueError):
            candidate_groups(p, p, {}, {"system": 4096, "system_ext": 4096, "product": 4096})

    def test_source_copy_is_not_independent(self):
        p = parse_manifest(make_manifest(operation=4) + u(12, 9))
        self.assertFalse(p["partitions"]["system"]["self_contained_operations"])
