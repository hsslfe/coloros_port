import struct
import unittest
from veux_dtb_mounts import check_images, nodes, patch_vendor_trees


def tree(part):
    def word(n):
        return struct.pack('>I', n)
    def pad(v):
        return v + bytes(-len(v) % 4)
    body = b''.join(word(1) + pad(n + b'\0') for n in
                    (b'', b'firmware', b'android', b'fstab', part))
    names = b''
    for key, value in [(b'type', b'ext4\0'), (b'mnt_flags', b'ro,barrier=1,discard\0'),
                       (b'fsmgr_flags', b'wait,logical,avb\0')]:
        body += word(3) + word(len(value)) + word(len(names)) + pad(value)
        names += key + b'\0'
    body += word(2) * 5 + word(9)
    return struct.pack('>10I', 0xd00dfeed, 56 + len(body + names), 56, 56 + len(body),
                       40, 17, 16, 0, len(names), len(body)) + bytes(16) + body + names


class MountTests(unittest.TestCase):
    def test_concatenated(self):
        vendor, odm = tree(b'vendor'), tree(b'odm')
        data = vendor + odm + vendor
        out = patch_vendor_trees(data, {'vendor'})
        self.assertEqual(len(data), len(out))
        self.assertEqual(out[len(vendor):-len(vendor)], odm)
        self.assertEqual(out[:len(vendor)], out[-len(vendor):])
        props = nodes(out)['/firmware/android/fstab/vendor']
        self.assertEqual(props, {'type': b'erofs\0', 'mnt_flags': b'ro\0',
                                 'fsmgr_flags': b'wait,logical,avb\0'})
        check_images({'vendor_boot': out}, {'vendor'})
        with self.assertRaises(ValueError):
            check_images({'dtbo': vendor}, {'vendor'})

    def test_invalid(self):
        with self.assertRaises(ValueError):
            patch_vendor_trees(tree(b'vendor')[:-1], {'vendor'})
