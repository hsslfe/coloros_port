import unittest
from veux_oplus_mounts import choose_rows, apply_rows

ROW = 'my_product /my_product erofs ro wait,slotselect,avb=vbmeta_oplus,logical,first_stage_mount\n'
BASE = 'product /product erofs ro wait,slotselect,avb=vbmeta_system,logical,first_stage_mount\n'
DATA = '/dev/block/by-name/userdata /data f2fs rw wait,fileencryption=aes-256-xts\n'


def plan(rows):
    return {'status': 'verified_mount_candidate', 'rows': rows, 'problems': [], 'present_partitions': [r['partition'] for r in rows]}


class OplusMountTests(unittest.TestCase):
    def test_rechain_and_preserve_stock_rows(self):
        rows, issues = choose_rows([('vendor/fstab', ROW)], {'my_product': 'erofs'}, {'my_product'})
        self.assertEqual(issues, [])
        self.assertIn('avb=vbmeta_system', rows[0]['candidate'][4])
        result = apply_rows(BASE + DATA, plan(rows))
        self.assertIn(BASE, result)
        self.assertIn(DATA, result)
        self.assertIn('my_product /my_product erofs ro wait,slotselect,avb=vbmeta_system,logical,first_stage_mount', result)
        self.assertNotIn('vbmeta_oplus', result)

    def test_missing_mountpoint(self):
        rows, issues = choose_rows([('fstab', ROW)], {'my_product': 'erofs'}, set())
        self.assertFalse(rows)
        self.assertEqual(len(issues), 1)

    def test_unknown_flags_or_rw_rejected(self):
        for bad in (ROW.replace(' ro ', ' rw '), ROW.replace('logical', 'logical,formattable'), ROW.replace('first_stage_mount', 'latemount'), ROW.replace('avb=vbmeta_oplus,', '')):
            rows, issues = choose_rows([('fstab', bad)], {'my_product': 'erofs'}, {'my_product'})
            self.assertFalse(rows)
            self.assertTrue(issues)

    def test_ambiguous_source_rows_rejected(self):
        rows, issues = choose_rows([('a', ROW), ('b', ROW.replace('first_stage_mount', 'first_stage_mount,nofail'))], {'my_product': 'erofs'}, {'my_product'})
        self.assertFalse(rows)
        self.assertTrue(issues)

    def test_conflicting_existing_row_rejected(self):
        rows, _ = choose_rows([('a', ROW)], {'my_product': 'erofs'}, {'my_product'})
        with self.assertRaises(ValueError):
            apply_rows(BASE + ROW, plan(rows))
        with self.assertRaises(ValueError):
            apply_rows(BASE.replace('avb=vbmeta_system', 'avb') + DATA, plan(rows))

    def test_incomplete_and_tampered_plan_rejected(self):
        rows, _ = choose_rows([('a', ROW)], {'my_product': 'erofs'}, {'my_product'})
        p = plan(rows)
        p['present_partitions'].append('my_stock')
        with self.assertRaises(ValueError):
            apply_rows(BASE, p)
        rows[0]['candidate'][3] = 'rw'
        with self.assertRaises(ValueError):
            apply_rows(BASE, plan(rows))


if __name__ == '__main__':
    unittest.main()
