"""Recognize the estate's recovery-namespace restriction on backup-derived classes."""
import json

REQUESTED = "has(object.spec.storageClassName) ? object.spec.storageClassName : ''"
LEGACY = ("has(object.metadata.annotations) && 'volume.beta.kubernetes.io/storage-class' in object.metadata.annotations"
          " ? object.metadata.annotations['volume.beta.kubernetes.io/storage-class'] : ''")
RESERVE = ("request.namespace == 'tank-restore-20261124' || "
           "(!(variables.requested in variables.restricted) && !(variables.legacy in variables.restricted))")
RULE = {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
        "resources": ["persistentvolumeclaims"], "scope": "Namespaced"}
MATCH = {"matchPolicy": "Equivalent", "namespaceSelector": {}, "objectSelector": {}, "resourceRules": [RULE]}


def restricted_names(policy):
    meta, spec, status = policy["metadata"], policy["spec"], policy.get("status", {})
    if (meta.get("deletionTimestamp") or status.get("observedGeneration") != meta.get("generation")
            or "observedGeneration" not in status or status.get("typeChecking", {}).get("expressionWarnings")
            or set(spec) != {"matchConstraints", "failurePolicy", "variables", "validations"}
            or spec["matchConstraints"] != MATCH or spec["failurePolicy"] != "Fail"):
        return set()
    checks = spec["validations"]
    if len(checks) != 1 or checks[0].get("expression") != RESERVE:
        return set()
    variables = spec["variables"]
    if (len(variables) != 3 or variables[0].get("name") != "restricted"
            or variables[1:] != [{"name": "requested", "expression": REQUESTED},
                                 {"name": "legacy", "expression": LEGACY}]):
        return set()
    try:
        names = json.loads(variables[0]["expression"])
    except (ValueError, TypeError, KeyError):
        return set()
    return set(names) if isinstance(names, list) and all(isinstance(n, str) for n in names) else set()


def classify(classes, policies, bindings):
    names = {c["metadata"]["name"] for c in classes if c["provisioner"] == "driver.longhorn.io"
             and c.get("parameters", {}).get("fromBackup") and not c["metadata"].get("deletionTimestamp")}
    restrictions = {p["metadata"]["name"]: restricted_names(p) for p in policies}
    warned, denied = set(), set()
    for binding in bindings:
        spec = binding["spec"]
        if binding["metadata"].get("deletionTimestamp") or set(spec) != {"policyName", "validationActions"}:
            continue
        covered = names & restrictions.get(spec["policyName"], set())
        if "Deny" in spec["validationActions"]:
            denied.update(covered)
        elif "Warn" in spec["validationActions"]:
            warned.update(covered)
    return {"Deny": sorted(denied), "WarnOnly": sorted(warned - denied),
            "NoVerifiedBinding": sorted(names - warned - denied)}


def counts(observation):
    if observation is None or observation == {"status": "unavailable"}:
        return None
    groups = ("Deny", "WarnOnly", "NoVerifiedBinding")
    if set(observation) != set(groups):
        raise ValueError("Incomplete restore-class observation")
    seen = set()
    for group in groups:
        names = observation[group]
        if not isinstance(names, list) or any(not isinstance(n, str) or not n for n in names):
            raise ValueError("Invalid restore-class names")
        if len(set(names)) != len(names) or seen.intersection(names):
            raise ValueError("Duplicate restore-class classification")
        seen.update(names)
    return {"Total": len(seen), **{k: len(observation[k]) for k in groups}}


def observe(get):
    routes = ("/apis/storage.k8s.io/v1/storageclasses",
              "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
              "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings")
    def read():
        return [get("--raw", path)["items"] for path in routes]
    def versions(lists):
        return [sorted((x["metadata"]["uid"], x["metadata"]["resourceVersion"]) for x in items) for items in lists]
    for _ in range(2):
        items = read()
        if versions(items) == versions(read()):
            return classify(*items)
    return {"status": "unavailable"}
