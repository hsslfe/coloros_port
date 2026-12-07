import tempfile
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET
from veux_legacy_matrix import legacy_matrices, SPECS


class LegacyMatrixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stock, self.donor, self.vendor = [Path(self.tmp.name) / p for p in ('stock', 'donor', 'vendor')]
        for root in (self.stock, self.donor, self.vendor):
            (root / 'etc/vintf').mkdir(parents=True)
        (self.vendor / 'etc/vintf/manifest.xml').write_text('<manifest type="device" target-level="5"/>')
        for level, name, fmt, interface, instance, versions in SPECS:
            self.path(self.stock, level).write_text(
                '<compatibility-matrix type="framework" version="5.0" level="' + level + '">'
                '<hal format="' + fmt + '" optional="true"><name>' + name + '</name>'
                '<version>' + versions[0] + '</version><interface><name>' + interface + '</name>'
                '<instance>' + instance + '</instance></interface></hal>'
                '<hal><name>vendor.unrelated</name></hal></compatibility-matrix>')
            self.path(self.donor, level).write_text(
                '<compatibility-matrix type="framework" version="9.0" level="' + level + '">'
                '<hal format="aidl"><name>android.hardware.other</name></hal>'
                '<sepolicy><kernel-sepolicy-version>30</kernel-sepolicy-version></sepolicy>'
                '</compatibility-matrix>')

    def path(self, root, level):
        return root / 'etc/vintf' / ('compatibility_matrix.' + level + '.xml')

    def test_exact_stock_entries_and_preserve_donor(self):
        original = {p: p.read_bytes() for p in self.donor.rglob('*.xml')}
        result, report = legacy_matrices(self.stock, self.donor, self.vendor)
        for level, name, fmt, interface, instance, versions in SPECS:
            root = ET.fromstring(result['compatibility_matrix.' + level + '.xml'])
            self.assertEqual(root.get('level'), level)
            self.assertEqual(root.get('version'), '9.0')
            self.assertEqual([h.findtext('name') for h in root.findall('hal')], ['android.hardware.other', name])
            self.assertEqual(root.findtext('sepolicy/kernel-sepolicy-version'), '30')
            hal = root.findall('hal')[-1]
            self.assertEqual(hal.get('format'), fmt)
            self.assertEqual(hal.get('optional'), 'true')
            self.assertEqual(hal.findtext('version'), versions[0])
            self.assertEqual(hal.findtext('interface/name'), interface)
            self.assertEqual(hal.findtext('interface/instance'), instance)
        self.assertEqual(len(report), 2)
        self.assertTrue(all(not x['runtime_verified'] for x in report))
        self.assertTrue(all(p.read_bytes() == v for p, v in original.items()))

    def test_wrong_fcm_rejected(self):
        (self.vendor / 'etc/vintf/manifest.xml').write_text('<manifest type="device" target-level="6"/>')
        with self.assertRaises(ValueError):
            legacy_matrices(self.stock, self.donor, self.vendor)

    def test_changed_stock_instance_rejected(self):
        p = self.path(self.stock, '7')
        p.write_text(p.read_text().replace('vibratorfeature', 'default'))
        with self.assertRaises(ValueError):
            legacy_matrices(self.stock, self.donor, self.vendor)

    def test_changed_stock_version_rejected(self):
        p = self.path(self.stock, '5')
        p.write_text(p.read_text().replace('<version>1.0</version>', '<version>2.0</version>'))
        with self.assertRaises(ValueError):
            legacy_matrices(self.stock, self.donor, self.vendor)

    def test_existing_instance_not_duplicated(self):
        p = self.path(self.donor, '7')
        p.write_text(self.path(self.stock, '7').read_text())
        with self.assertRaises(ValueError):
            legacy_matrices(self.stock, self.donor, self.vendor)

    def test_wrong_platform_level_rejected(self):
        p = self.path(self.donor, '7')
        p.write_text(p.read_text().replace('level="7"', 'level="8"'))
        with self.assertRaises(ValueError):
            legacy_matrices(self.stock, self.donor, self.vendor)
