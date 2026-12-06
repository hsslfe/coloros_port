import os
from pathlib import Path
import tempfile
import unittest
from veux_rebuild_vendor import apply, digest, file_metadata, NAMES


class RebuildVendorTests(unittest.TestCase):
    def test_in_place_metadata_and_hashes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'etc').mkdir()
            patches = root / 'patches'
            patches.mkdir()
            records = {}
            before = {}
            for name in NAMES:
                p = root / 'etc' / name
                p.write_bytes(b'original')
                p.chmod(0o640)
                os.setxattr(p, 'user.test', b'label')
                before[name] = file_metadata(p)
                c = patches / ('vendor-' + name + '.candidate')
                c.write_bytes(b'longer replacement')
                records['vendor-' + name] = {'source_sha256': digest(p), 'candidate_sha256': digest(c)}
            self.assertEqual(apply(root, patches, records), before)
            for name in NAMES:
                self.assertEqual(file_metadata(root / 'etc' / name), before[name])
                self.assertEqual((root / 'etc' / name).read_bytes(), b'longer replacement')
            with self.assertRaises(ValueError):
                apply(root, patches, records)

    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'real'
            p.write_bytes(b'original')
            link = Path(d) / 'link'
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                file_metadata(link)
