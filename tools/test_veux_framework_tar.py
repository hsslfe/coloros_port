import hashlib
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from veux_framework_tar import expected_tree, pax_time, tar_info, write_tar


def meta(mode, **kw):
    return dict(mode=mode, uid=1000, gid=2000, mtime_ns=1700000000123456789,
                xattrs={'security.selinux': b'u:object_r:system_file:s0\x00', 'security.capability': b'\x00\xff\x80\x01'}, **kw)


class FrameworkTarTests(unittest.TestCase):
    def test_nonstandard_symlink_mode_and_binary_xattrs(self):
        e = meta(stat.S_IFLNK | 0o644, target='/system/etc/security/adb_keys')
        info = tar_info('adb_keys', e)
        self.assertTrue(info.issym())
        self.assertEqual(info.mode, 0o644)
        self.assertEqual(info.linkname, e['target'])
        self.assertEqual(info.pax_headers['mtime'], '1700000000.123456789')
        self.assertEqual(info.pax_headers['SCHILY.xattr.security.capability'].encode('utf-8', 'surrogateescape'), e['xattrs']['security.capability'])

    def test_archive_preserves_metadata_and_exact_patch_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'old.xml').write_bytes(b'old')
            original = {'.': meta(stat.S_IFDIR | 0o755),
                        'old.xml': meta(stat.S_IFREG | 0o644, bytes=3, sha256=hashlib.sha256(b'old').hexdigest(), links=1, link_group='old.xml'),
                        'adb_keys': meta(stat.S_IFLNK | 0o644, target='/somewhere')}
            edits = {'old.xml': (b'new', 'old.xml'), 'added.xml': (b'fragment', 'old.xml')}
            expected = expected_tree(original, edits)
            self.assertEqual(expected['adb_keys'], original['adb_keys'])
            self.assertEqual(expected['added.xml']['link_group'], 'added.xml')
            self.assertEqual(expected['old.xml']['sha256'], hashlib.sha256(b'new').hexdigest())
            self.assertEqual(original['old.xml']['sha256'], hashlib.sha256(b'old').hexdigest())
            write_tar(root / 'out.tar', root, expected, edits)
            with tarfile.open(root / 'out.tar', encoding='utf-8', errors='surrogateescape') as a:
                self.assertEqual(a.getmember('adb_keys').mode, 0o644)
                self.assertEqual(a.getmember('old.xml').uid, 1000)
                self.assertEqual(a.getmember('old.xml').pax_headers['SCHILY.xattr.security.capability'].encode('utf-8', 'surrogateescape'), original['old.xml']['xattrs']['security.capability'])
                self.assertEqual(a.extractfile('old.xml').read(), b'new')
                self.assertEqual(a.extractfile('added.xml').read(), b'fragment')
            self.assertEqual((root / 'old.xml').read_bytes(), b'old')

    def test_hardlink_and_special_entry(self):
        e = meta(stat.S_IFREG | 0o640, bytes=3, links=2, link_group='a')
        info = tar_info('b', e)
        self.assertTrue(info.islnk())
        self.assertEqual(info.linkname, 'a')
        self.assertEqual(info.size, 0)
        self.assertTrue(tar_info('fifo', meta(stat.S_IFIFO | 0o600)).isfifo())

    def test_reject_path_escape_and_overwrite(self):
        e = meta(stat.S_IFREG | 0o644, bytes=0, links=1, link_group='a')
        for name in ('../a', '/a', 'a/../b'):
            with self.assertRaises(ValueError):
                tar_info(name, e)
        with self.assertRaises(ValueError):
            expected_tree({'a': e, 'b': e}, {'b': (b'new', 'a')})

    def test_negative_timestamp_exact(self):
        self.assertEqual(pax_time(-1), '-0.000000001')
