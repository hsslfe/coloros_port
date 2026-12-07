import gzip
import stat
import struct
import unittest
from veux_rebuild_vendor_boot import NAMES, padded, patch_cpio, parse, rebuild


def entry(name, data=b'', mode=stat.S_IFREG | 0o644, crc=False):
    name = name.encode() + b'\0'
    values = [7, mode, 0, 0, 1, 1700000000, len(data), 0, 0, 0, 0, len(name), sum(data) if crc else 0]
    return padded((b'070702' if crc else b'070701') + b''.join(f'{n:08x}'.encode() for n in values) + name, 4) + padded(data, 4)


def cpio(name=NAMES[0], crc=False):
    return entry(name, b'old', crc=crc) + entry('unchanged', b'stock') + entry('TRAILER!!!', mode=0)


def boot(version, ramdisks, avb=False):
    page = 4096
    header = bytearray(page)
    header[:8] = b'VNDRBOOT'
    struct.pack_into('<II', header, 8, version, page)
    struct.pack_into('<I', header, 24, sum(map(len, ramdisks)))
    struct.pack_into('<II', header, 2096, 2112 if version == 3 else 2128, 8)
    table = b''
    config = b''
    if version == 4:
        offset = 0
        for i, r in enumerate(ramdisks):
            table += struct.pack('<III32s16I', len(r), offset, i + 1, f'fragment{i}'.encode(), *range(16))
            offset += len(r)
        config = b'config=value\n'
        struct.pack_into('<IIII', header, 2112, len(table), len(ramdisks), 108, len(config))
    result = bytes(header) + b''.join(padded(x, page) for x in (b''.join(ramdisks), b'DTB-data', table, config))
    if avb:
        original = len(result)
        vbmeta = b'AVB0' + bytes(252)
        result += vbmeta + bytes(page - len(vbmeta) - 64) + struct.pack('>4sIIQQQ28s', b'AVBf', 1, 0, original, original, len(vbmeta), b'')
    return result + (bytes(page) if not avb else b'')


class VendorBootTests(unittest.TestCase):
    def test_cpio_preserves_unrelated_entries_and_crc(self):
        old = cpio(crc=True)
        patched, names = patch_cpio(old, {NAMES[0]: (b'old', b'longer replacement')})
        self.assertEqual(names, {NAMES[0]})
        self.assertTrue(patched.endswith(entry('unchanged', b'stock') + entry('TRAILER!!!', mode=0)))
        self.assertEqual(patch_cpio(patched, {NAMES[0]: (b'longer replacement', b'old')})[0], old)

    def test_v3_gzip_preserves_dtb_and_drops_stale_avb(self):
        src = boot(3, [gzip.compress(cpio())], avb=True)
        out, report = rebuild(src, {NAMES[0]: (b'old', b'patched')})
        self.assertEqual(parse(out)['dtb'], parse(src)['dtb'])
        self.assertTrue(report['stock_avb_footer_present'])
        self.assertFalse(parse(out)['stock_avb_footer'])
        self.assertFalse(report['flashable'])
        self.assertIn(b'patched', gzip.decompress(parse(out)['fragments'][0][1]))

    def test_v4_keeps_board_ids_bootconfig_and_unedited_fragment(self):
        src = boot(4, [cpio(), cpio('other')])
        out, _ = rebuild(src, {NAMES[0]: (b'old', b'longer')})
        old, new = parse(src), parse(out)
        self.assertEqual(new['bootconfig'], old['bootconfig'])
        self.assertEqual(new['fragments'][0][0][8:], old['fragments'][0][0][8:])
        self.assertEqual(new['fragments'][1][1], old['fragments'][1][1])

    def test_missing_and_wrong_source_rejected(self):
        src = boot(3, [cpio()])
        for edits in ({NAMES[1]: (b'old', b'new')}, {NAMES[0]: (b'wrong', b'new')}):
            with self.assertRaises(ValueError):
                rebuild(src, edits)

    def test_unknown_trailing_data_and_invalid_table_rejected(self):
        with self.assertRaises(ValueError):
            parse(boot(3, [cpio()]) + b'unknown')
        bad = bytearray(boot(4, [cpio()]))
        struct.pack_into('<I', bad, 2120, 99)
        with self.assertRaises(ValueError):
            parse(bad)

    def test_duplicate_target_rejected(self):
        with self.assertRaises(ValueError):
            rebuild(boot(4, [cpio(), cpio()]), {NAMES[0]: (b'old', b'new')})
