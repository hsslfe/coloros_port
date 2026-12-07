import tempfile
import unittest
from pathlib import Path
from veux_super_image import PARTS, layout_args, parse_dump, verify_contents


def fixture(overlap=False):
    lines = ['Metadata max size: 65536 bytes', 'Metadata slot count: 3',
             'Header flags: virtual_ab_device', 'Partition table:']
    for slot in ('a', 'b'):
        for i, name in enumerate(PARTS):
            lines += ['------------------------', f' Name: {name}_{slot}',
                      f' Group: qti_dynamic_partitions_{slot}', ' Attributes: readonly', ' Extents:']
            if slot == 'a':
                start = 2048 + (0 if overlap else i * 8)
                lines += [f' 0 .. 7 linear super {start}']
    return '\n'.join(lines + ['------------------------', 'Super partition layout:',
        'Block device table:', ' Partition name: super', ' First sector: 2048',
        ' Size: 16777216 bytes', ' Flags: none', 'Group table:',
        ' Name: default', ' Maximum size: 0 bytes', ' Flags: none',
        ' Name: qti_dynamic_partitions_a', ' Maximum size: 8388608 bytes', ' Flags: none',
        ' Name: qti_dynamic_partitions_b', ' Maximum size: 8388608 bytes', ' Flags: none', ''])


class SuperImageTests(unittest.TestCase):
    def test_layout_populates_every_a_partition(self):
        with tempfile.TemporaryDirectory() as d:
            images = {name: Path(d) / (name + '.img') for name in PARTS}
            for p in images.values():
                p.write_bytes(b'\0' * 4096)
            args = layout_args(images, Path(d) / 'super.img', 16777216, 8388608)
            self.assertEqual(args.count('--image'), len(PARTS))
            self.assertIn('--sparse', args)
            self.assertTrue(all(f'{p}_b:readonly:0:qti_dynamic_partitions_b' in args for p in PARTS))
            with self.assertRaises(ValueError):
                layout_args(images, Path(d) / 'super.img', 16777216, 4096)

    def test_metadata_and_content_readback(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            images = {name: root / (name + '.img') for name in PARTS}
            raw = root / 'super.raw'
            extents = parse_dump(fixture(), 16777216, 8388608)
            with raw.open('wb') as f:
                f.truncate(16777216)
                for i, (name, p) in enumerate(images.items()):
                    data = bytes([i + 1]) * 4096
                    p.write_bytes(data)
                    f.seek(extents[name + '_a'][0][0] * 512)
                    f.write(data)
            self.assertEqual(set(verify_contents(raw, images, extents)), set(PARTS))
            images['system'].write_bytes(b'x' * 4096)
            with self.assertRaisesRegex(ValueError, 'content mismatch'):
                verify_contents(raw, images, extents)

    def test_bad_metadata_rejected(self):
        for text in (fixture(True), fixture().replace('Metadata slot count: 3', 'Metadata slot count: 2'),
                     fixture().replace('16777216 bytes', '16777215 bytes')):
            with self.assertRaises(ValueError):
                parse_dump(text, 16777216, 8388608)
