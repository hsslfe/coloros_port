import unittest
from veux_matrix_labels import lookup, matrix_label


class MatrixLabelTests(unittest.TestCase):
    def setUp(self):
        self.contexts = [b'/system(/.*)? u:object_r:system_file:s0\n',
                         b'/product(/.*)? u:object_r:product_file:s0\n',
                         b'/product/etc/vintf/new\\.xml -- u:object_r:xml_file:s0\n']
        self.peer = '/product/etc/vintf/manifest/peer.xml'
        self.target = '/product/etc/vintf/new.xml'
        self.actual = {'security.selinux': b'u:object_r:product_file:s0\0'}

    def test_specific_rule_and_donor_label_not_stock_label(self):
        metadata, report = matrix_label(self.contexts, self.peer, self.target, self.actual,
                                       {'security.selinux': b'u:object_r:system_file:s0\0'})
        self.assertEqual(metadata, {'security.selinux': b'u:object_r:xml_file:s0\0'})
        self.assertEqual(report['stock_label'], 'u:object_r:system_file:s0')
        self.assertEqual(report['target_label'], 'u:object_r:xml_file:s0')

    def test_unrelated_capabilities_not_inherited(self):
        self.actual['security.capability'] = b'capability'
        metadata, _ = matrix_label(self.contexts, self.peer, self.target, self.actual, {})
        self.assertEqual(set(metadata), {'security.selinux'})

    def test_missing_or_wrong_peer_label_rejected(self):
        for attrs in ({}, {'security.selinux': b'u:object_r:wrong:s0\0'}):
            with self.assertRaisesRegex(ValueError, 'peer label mismatch'):
                matrix_label(self.contexts, self.peer, self.target, attrs, {})

    def test_missing_target_rule_rejected(self):
        with self.assertRaisesRegex(ValueError, 'no candidate SELinux context'):
            lookup(self.contexts, '/unmapped/file')

    def test_non_android_label_rejected(self):
        contexts = self.contexts + [b'/product/etc/vintf/bad -- unconfined_u:object_r:bad_t:s0\n']
        with self.assertRaisesRegex(ValueError, 'unexpected Android XML label'):
            matrix_label(contexts, self.peer, '/product/etc/vintf/bad', self.actual, {})
