import unittest
from veux_device_review import review


class DeviceReviewTests(unittest.TestCase):
    def test_missing_mount_and_fcm_are_not_certified(self):
        stage = {"image_sizes": {"donor": {"my_product": 100}},
                 "donor": {"partitions": ["my_product"]}}
        audit = {"partitions": {
            "base/vendor": {"vintf": [{"type": "manifest", "target_level": "5"}]},
            "donor/system": {"vintf": [{"type": "compatibility-matrix", "level": "5",
                                        "path": "matrix.xml", "hals": []}],
                             "init_partition_references": [
                                 {"path": "init.rc", "text": "export ROOT /my_product"},
                                 {"path": "init.rc", "text": "export OTHER /my_company"}]}}}
        r = review(stage, audit)
        self.assertFalse(r["flashable"])
        self.assertEqual(r["target_fcm"], ["5"])
        self.assertEqual(r["matching_donor_matrices"][0]["hal_count"], 0)
        self.assertFalse(r["mount_integration"][0]["listed_in_donor_ota"])
        self.assertTrue(r["mount_integration"][1]["staged_donor_image"])
