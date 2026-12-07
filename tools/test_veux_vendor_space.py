import tempfile
import unittest
from pathlib import Path
from veux_vendor_space import RESERVE_BYTES, ext4_info, prepare_writable, vendor_limit


def fixture(stock=1383407616, headroom=148697088):
    return {'ota_group_screen': {'fits_declared_group_sizes': True, 'groups': [
        {'partition_bytes': {'vendor': stock, 'system': 7433210096},
         'candidate_bytes': stock + 7433210096,
         'limit_bytes': stock + 7433210096 + headroom, 'headroom_bytes': headroom}]},
        'ota_payload_metadata': {'base': {'block_size': 4096}}}


def info(blocks, shared=True):
    return ('Block count: ' + str(blocks) + '\nBlock size: 4096\n'
            'Filesystem features: extents ' + ('shared_blocks' if shared else '') + '\n')


class VendorSpaceTests(unittest.TestCase):
    def test_verified_group_budget(self):
        stock = 1383407616
        limit, headroom = vendor_limit(fixture(), stock)
        self.assertEqual(headroom, 148697088)
        self.assertEqual(limit, stock + (headroom - RESERVE_BYTES) // 4096 * 4096)
        self.assertGreaterEqual(stock + headroom - limit, RESERVE_BYTES)

    def test_inconsistent_group_rejected(self):
        data = fixture()
        data['ota_group_screen']['groups'][0]['candidate_bytes'] += 4096
        with self.assertRaises(ValueError):
            vendor_limit(data, 1383407616)

    def test_no_headroom_does_not_expand(self):
        self.assertEqual(vendor_limit(fixture(headroom=4096), 1383407616)[0], 1383407616)

    def test_expand_then_preflight_then_unshare(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'vendor.img'
            p.write_bytes(b'x' * 8192)
            calls = []
            state = {'resized': False, 'shared': True}
            def run(args, allowed=(0,)):
                calls.append(tuple(str(x) for x in args))
                if args[0] == 'dumpe2fs':
                    return info(4 if state['resized'] else 2, state['shared'])
                if args[0] == 'resize2fs':
                    self.assertEqual(p.stat().st_size, 16384)
                    self.assertEqual(args[-1], '4')
                    state['resized'] = True
                if '-y' in args:
                    self.assertTrue(state['resized'])
                    self.assertEqual(allowed, (0, 1))
                    state['shared'] = False
                return ''
            self.assertEqual(prepare_writable(p, 8192, 16384, run), 16384)
            dry = ('e2fsck', '-f', '-n', '-E', 'unshare_blocks', str(p))
            write = ('e2fsck', '-f', '-y', '-E', 'unshare_blocks', str(p))
            self.assertLess(calls.index(dry), calls.index(write))

    def test_preflight_failure_never_writes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'vendor.img'
            p.write_bytes(b'x' * 8192)
            def run(args, allowed=(0,)):
                self.assertNotIn('-y', args)
                if args[0] == 'dumpe2fs':
                    return info(2)
                if '-E' in args:
                    raise RuntimeError('insufficient blocks')
                return ''
            with self.assertRaisesRegex(RuntimeError, 'insufficient blocks'):
                prepare_writable(p, 8192, 8192, run)

    def test_nonshared_stays_same_size(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'vendor.img'
            p.write_bytes(b'x' * 8192)
            def run(args, allowed=(0,)):
                self.assertIn(args[0], ('dumpe2fs', 'e2fsck'))
                return info(2, False) if args[0] == 'dumpe2fs' else ''
            self.assertEqual(prepare_writable(p, 8192, 16384, run), 8192)

    def test_bad_geometry(self):
        with self.assertRaises(ValueError):
            ext4_info('Block count: 0\nBlock size: 4096\nFilesystem features: extents')
