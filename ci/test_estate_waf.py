import copy
import unittest

from estate_waf import window


class WindowTest(unittest.TestCase):
    def setUp(self):
        self.day = "2026-11-26"
        sample = {"403": 500}
        self.evidence = {"observed": "2026-11-27T00:13:00Z", "waf": [
            {"day": self.day, "counts": sample, "returned": 500}]}
        self.restore = {
            "at": "2026-11-27T00:12:00Z", "snapshotAt": "2026-11-27T00:08:57Z",
            "claim": "binteca-waf-data", "verifiedAllBlocks": True, "stateJSONReadable": True,
            "uniqueBlocks": 242, "backup": "test", "treeSHA256": "a"*64, "byDay": {
                self.day: {"privateFileAlerts": 5610, "http200": 11, "last500": dict(sample)}}}

    def test_full_day_and_sample(self):
        row, = window(self.evidence, self.restore)
        self.assertEqual(row["Restored"], {"Alerts": 5610, "HTTP200": 11})
        self.assertEqual(row["Sample"], {"Alerts": 500, "HTTP200": 0})
        self.assertNotIn("Restored", window(self.evidence)[0])

    def test_reject_unmatched_or_incomplete_backup(self):
        for patch in [{"snapshotAt": "2026-11-26T22:00:00Z"}, {"verifiedAllBlocks": False},
                      {"claim": "other"}, {"byDay": {}}, {"uniqueBlocks": True}]:
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                window(self.evidence, {**self.restore, **patch})
        for patch in [{"last500": {"301": 500}}, {"http200": 5500}, {"privateFileAlerts": 20}]:
            receipt = copy.deepcopy(self.restore)
            receipt["byDay"][self.day].update(patch)
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                window(self.evidence, receipt)

    def test_missing_and_duplicate_samples(self):
        with self.assertRaises(ValueError):
            window({**self.evidence, "waf": self.evidence["waf"] * 2})
        self.evidence["waf"][0]["counts"] = {"200": True}
        with self.assertRaises(ValueError):
            window(self.evidence)
