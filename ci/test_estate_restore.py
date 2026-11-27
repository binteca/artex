from copy import deepcopy
import json
import unittest
import estate_restore as r


class RestorePolicyTests(unittest.TestCase):
    def setUp(self):
        self.classes = [{"metadata": {"name": n}, "provisioner": "driver.longhorn.io",
                         "parameters": {"fromBackup": "test"}} for n in ("a", "b", "c")]
        self.classes.append({"metadata": {"name": "ordinary"}, "provisioner": "driver.longhorn.io"})
        self.p = {"metadata": {"name": "historical","generation": 1}, "status": {"observedGeneration": 1},
                  "spec": {"failurePolicy": "Fail", "matchConstraints": deepcopy(r.MATCH),
                           "validations": [{"expression": r.RESERVE}],
                           "variables": [{"name": "restricted", "expression": json.dumps(["a","b","ordinary"])},
                                         {"name": "requested","expression": r.REQUESTED},
                                         {"name": "legacy","expression": r.LEGACY}]}}
        self.b = {"metadata": {"name": "preview"}, "spec": {"policyName": "historical","validationActions": ["Warn"]}}

    def test_deny_precedence_and_missing_coverage(self):
        enforced=deepcopy(self.p);enforced["metadata"]["name"]="other"
        enforced["spec"]["variables"][0]["expression"]='["b"]'
        binding={"metadata":{"name":"enforce"},"spec":{"policyName":"other","validationActions":["Audit","Deny"]}}
        self.assertEqual(r.classify(self.classes,[self.p,enforced],[binding,self.b]),
                         {"Deny":["b"],"WarnOnly":["a"],"NoVerifiedBinding":["c"]})

    def test_scoped_or_stale_controls_do_not_prove_coverage(self):
        for change in ("binding", "condition", "stale", "expression", "other action"):
            p,b=deepcopy(self.p),deepcopy(self.b)
            if change=="binding": b["spec"]["matchResources"]={"namespaceSelector":{"matchLabels":{"env":"test"}}}
            elif change=="condition": p["spec"]["matchConditions"]=[{"name":"only-test","expression":"false"}]
            elif change=="stale": p["metadata"]["generation"]=2
            elif change=="expression": p["spec"]["validations"][0]["expression"]="true"
            else: b["spec"]["validationActions"]=["Audit"]
            with self.subTest(change=change):
                self.assertEqual(r.counts(r.classify(self.classes,[p],[b]))["NoVerifiedBinding"],3)

    def test_missing_and_empty_observations(self):
        self.assertIsNone(r.counts(None))
        self.assertIsNone(r.counts({"status":"unavailable"}))
        self.assertEqual(r.counts(r.classify([],[],[]))["Total"],0)
        with self.assertRaises(ValueError):r.counts({"Deny":["x"],"WarnOnly":["x"],"NoVerifiedBinding":[]})
