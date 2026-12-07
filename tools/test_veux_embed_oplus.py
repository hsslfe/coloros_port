import stat
from pathlib import Path
import unittest
from veux_embed_oplus import (REQUIRED_BIND_SOURCES, bind_plan, embedded_names,
                               embed_tree, embedding_credit, source_file)

PART = 'my_stock'
ROW = '/mnt/vendor/my_stock /my_stock none ro,bind wait,nofail\n'
DIR = {'mode': stat.S_IFDIR | 0o755, 'uid': 0, 'gid': 0, 'xattrs': {'security.selinux': b'root'}}
FILE = {'mode': stat.S_IFREG | 0o644, 'uid': 1000, 'gid': 2000, 'links': 2, 'link_group': 'a', 'xattrs': {'security.selinux': b'file'}}


class EmbedTests(unittest.TestCase):
    def test_real_bind_layout(self):
        sources = [(k, ROW) for k in REQUIRED_BIND_SOURCES]
        rows, issues = bind_plan(sources + [('vendor/etc/fstab.at.qcom', 'my_stock /my_stock ext4 ro wait,logical,first_stage_mount\n')], {PART: 'erofs'}, {PART})
        self.assertFalse(issues)
        self.assertEqual(embedded_names({'status': 'verified_embed_candidate', 'mode': 'system_root_embed', 'rows': rows, 'present_partitions': [PART], 'problems': []}), {PART})

    def test_missing_duplicate_or_conflicting_bind_rejected(self):
        sources = [(k, ROW) for k in REQUIRED_BIND_SOURCES]
        for bad in (sources[:-1], sources + [sources[0]], [(k, v.replace('ro,bind', 'rw,bind')) for k, v in sources]):
            self.assertTrue(bind_plan(bad, {PART: 'erofs'}, {PART})[1])
        self.assertTrue(bind_plan(sources, {PART: 'erofs'}, set())[1])

    def test_embed_preserves_mounted_metadata_and_hardlinks(self):
        original = {'.': DIR, PART: dict(DIR, uid=10), 'system': DIR}
        mounted = {'.': DIR, 'a': FILE, 'b': FILE, 'link': {'mode': stat.S_IFLNK | 0o644, 'target': '/my_stock/a'}}
        result = embed_tree(original, PART, mounted)
        self.assertEqual(result[PART], DIR)
        self.assertEqual(result[PART + '/a']['link_group'], PART + '/a')
        self.assertEqual(result[PART + '/b']['link_group'], PART + '/a')
        self.assertEqual(result[PART + '/link']['target'], '/my_stock/a')
        self.assertEqual(result['system'], DIR)
        self.assertEqual(mounted['a']['link_group'], 'a')
        self.assertEqual(original[PART]['uid'], 10)

    def test_nonempty_unsafe_or_missing_mountpoint_rejected(self):
        for tree in ({'.': DIR}, {PART: FILE}, {PART: DIR, PART + '/existing': FILE}):
            with self.assertRaises(ValueError):
                embed_tree(tree, PART, {'.': DIR})
        with self.assertRaises(ValueError):
            embed_tree({PART: DIR}, PART, {'.': DIR, '../escape': FILE})

    def test_budget_credits_only_verified_embedded_sources(self):
        sizes = {PART: 4096, 'my_product': 8192, 'system': 4096}
        pins = {p: {'bytes': n} for p, n in sizes.items()}
        self.assertEqual(embedding_credit(sizes, {PART, 'my_product'}, pins), 12288)
        for names in ({PART}, {PART, 'my_product', 'system'}):
            with self.assertRaises(ValueError):
                embedding_credit(sizes, names, pins)
        with self.assertRaises(ValueError):
            embedding_credit(sizes, {PART, 'my_product'}, {**pins, PART: {'bytes': 0}})

    def test_regular_file_source_mapping(self):
        self.assertEqual(source_file(Path('/system-root'), PART + '/a', {PART: Path('/stock-root')}), Path('/stock-root/a'))
        self.assertEqual(source_file(Path('/system-root'), 'system/a', {PART: Path('/stock-root')}), Path('/system-root/system/a'))
        with self.assertRaises(ValueError):
            source_file(Path('/system-root'), PART, {PART: Path('/stock-root')})
