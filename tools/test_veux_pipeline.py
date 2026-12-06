import unittest
from veux_download import urls
from veux_plan import plan

class PipelineTests(unittest.TestCase):
    def test_mirror_fallback(self):
        result = urls("donor", {"COLOROS_DONOR_URL": "https://ota.example/a?key=secret",
                                "COLOROS_DONOR_MIRROR_URL": "https://mirror.example/b"})
        self.assertEqual(len(result), 2)
        with self.assertRaises(ValueError):
            urls("donor", {"COLOROS_DONOR_URL": "http://example/a"})
        with self.assertRaises(ValueError):
            urls("donor", {"COLOROS_DONOR_URL": "https://user:pass@example/a"})

    def test_worklist_never_marks_flashable(self):
        stage = {"layout_screen": {"tree_dynamic_group_limit_bytes": 100, "all_candidate_bytes": 90}}
        audit = {"partitions": {
            "base/vendor": {"vintf": [{"type": "manifest", "hals": [{"name": "foo"}]}]},
            "donor/system": {"vintf": [{"type": "compatibility-matrix", "hals": [{"name": "foo"}, {"name": "bar"}]}]},
            "donor/my_stock": {"apk_candidates": [{"package": "test", "apk_bytes": 12}]}}}
        result = plan(stage, audit)
        self.assertFalse(result["flashable"])
        self.assertEqual(result["matrix_names_not_seen_in_base_vendor"], ["bar"])
        self.assertEqual(result["candidate_apk_bytes_not_reclaimed_size"], 12)
        self.assertEqual(result["raw_image_budget_remaining_bytes"], 10)
