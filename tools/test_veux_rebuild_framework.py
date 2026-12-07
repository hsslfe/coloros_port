import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from veux_rebuild_framework import (apply_matrices, checked_file, compare, group_budget,
                                    inventory, OEM, LEGACY, RESERVE)


def layout():
    sizes = {'vendor': 100, 'system': 200, 'product': 20, 'system_ext': 30, 'other': 470}
    limit = sum(sizes.values()) + 2 * RESERVE
    return {'status': 'verified', 'extracted_image_hashes_verified': True,
            'ota_group_screen': {'fits_declared_group_sizes': True, 'groups': [
                {'partition_bytes': sizes, 'candidate_bytes': sum(sizes.values()),
                 'headroom_bytes': 2 * RESERVE, 'limit_bytes': limit}]}}


class FrameworkTests(unittest.TestCase):
    def test_budget_charges_expanded_vendor(self):
        vendor = {'status': 'verified_filesystem_candidate', 'original_bytes': 100, 'bytes': 100 + RESERVE}
        budget, other, limit = group_budget(layout(), vendor)
        self.assertEqual(budget, 250)
        self.assertEqual(limit - other - budget, RESERVE)

    def test_budget_rejects_bad_accounting(self):
        d = layout()
        d['ota_group_screen']['groups'][0]['headroom_bytes'] += 1
        with self.assertRaises(ValueError):
            group_budget(d, {'status': 'verified_filesystem_candidate', 'original_bytes': 100, 'bytes': 100})

    def test_inventory_detects_changed_bytes_and_xattrs(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'a'
            p.write_bytes(b'old')
            os.setxattr(p, 'user.test', b'one')
            before = inventory(Path(tmp))
            p.write_bytes(b'new')
            with self.assertRaisesRegex(ValueError, 'sha256'):
                compare(before, inventory(Path(tmp)))
            p.write_bytes(b'old')
            os.utime(p, ns=(before['a']['mtime_ns'], before['a']['mtime_ns']))
            os.setxattr(p, 'user.test', b'two')
            with self.assertRaisesRegex(ValueError, 'xattrs'):
                compare(before, inventory(Path(tmp)))

    def test_inventory_detects_hardlink_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            (r / 'a').write_bytes(b'hello')
            os.link(r / 'a', r / 'b')
            before = inventory(r)
            self.assertEqual(before['a']['link_group'], before['b']['link_group'])
            (r / 'b').unlink()
            (r / 'b').write_bytes(b'hello')
            os.utime(r, ns=(before['.']['mtime_ns'], before['.']['mtime_ns']))
            with self.assertRaisesRegex(ValueError, 'links'):
                compare(before, inventory(r))

    def test_checked_file_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'real').mkdir()
            (root / 'real/a').write_bytes(b'hello')
            (root / 'alias').symlink_to(root / 'real')
            with self.assertRaises(ValueError):
                checked_file(root, 'alias/a')

    def test_apply_verified_xml_preserves_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, stock, patches = [Path(tmp) / name for name in ('donor', 'stock', 'patches')]
            for r in (root, stock):
                (r / 'etc/vintf').mkdir(parents=True)
            patches.mkdir()
            sha = lambda data: hashlib.sha256(data).hexdigest()
            peer = 'compatibility_matrix.device.xml'
            for r in (root, stock):
                p = r / 'etc/vintf' / peer
                p.write_bytes(b'original')
                p.chmod(0o644)
            recs = []
            for name in LEGACY:
                (stock / 'etc/vintf' / name).write_bytes(b'stock')
                (root / 'etc/vintf' / name).write_bytes(b'donor')
                (patches / ('system-' + name)).write_bytes(b'patched')
                recs.append({'file': name, 'stock_sha256': sha(b'stock'), 'donor_sha256': sha(b'donor'), 'candidate_sha256': sha(b'patched')})
            (patches / ('system-' + OEM)).write_bytes(b'fragment')
            rec = {'partition': 'system', 'file': 'system-' + OEM,
                   'source': 'base/system/etc/vintf/' + peer, 'source_sha256': sha(b'original'),
                   'fragment_sha256': sha(b'fragment'), 'legacy_platform_candidates': recs}
            before = inventory(root)
            # Test actual writes, uid/mode/timestamps and hash checks; mock only the SELinux xattr.
            with patch('veux_rebuild_framework.attrs', return_value={'security.selinux': b'u:object_r:system_file:s0'}), patch('os.setxattr'), patch('veux_rebuild_framework.matrix_label', return_value=({'security.selinux': b'u:object_r:system_file:s0'}, {})):
                out = apply_matrices(root, stock, 'system', rec, patches, [])
            self.assertEqual(out[OEM], sha(b'fragment'))
            after = inventory(root)
            for name in LEGACY:
                key = 'etc/vintf/' + name
                old = dict(before[key], sha256=sha(b'patched'), bytes=len(b'patched'))
                self.assertEqual(after[key], old)
            self.assertEqual(after['etc/vintf']['mtime_ns'], before['etc/vintf']['mtime_ns'])
            self.assertEqual((root / 'etc/vintf' / OEM).read_bytes(), b'fragment')
