import unittest
from veux_apk_inventory import candidate, package_record


class ApkInventoryTests(unittest.TestCase):
    def test_unlisted_identity_is_retained_for_review(self):
        row = package_record("package: name='com.example.real' versionCode='2'\nuses-library:'lib.example'\n", 'app/Real/base.apk', 42)
        self.assertEqual(row['package'], 'com.example.real')
        self.assertEqual(row['apk_bytes'], 42)
        self.assertEqual(row['uses_libraries'], ['lib.example'])
        self.assertTrue(row['requires_dependency_review'])
        self.assertFalse(candidate(row, ['com.example.other']))

    def test_exact_identity_and_exclusions(self):
        base = "package: name='com.example.app'"
        allowed = ['com.example.app']
        self.assertTrue(candidate(package_record(base, 'app/App/base.apk', 1), allowed))
        self.assertFalse(candidate(package_record(base, 'priv-app/App/base.apk', 1), allowed))
        self.assertFalse(candidate(package_record(base + " split='config.en'", 'app/App/split.apk', 1), allowed))
        self.assertFalse(candidate(package_record(base + " sharedUserId='android.uid.system'", 'app/App/base.apk', 1), allowed))
        self.assertFalse(candidate(package_record("package: name='com.example.app.extra'", 'app/App/base.apk', 1), allowed))

    def test_malformed_badging_fails(self):
        with self.assertRaises(ValueError):
            package_record('not a package', 'app/App/base.apk', 1)
