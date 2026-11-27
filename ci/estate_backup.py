"""Correlate bound claim identities with the estate's Tank nightly job."""
from collections import defaultdict
from datetime import datetime
from urllib.parse import parse_qs, urlsplit

JOB = "tank-nightly"
RECOVERY = "tank-restore-20261124"
TARGET = "s3://longhorn@us-east-1/estate"
LONGHORN = "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/"
BATCH = "/apis/batch/v1/namespaces/longhorn-system/"
CORE = "/api/v1/"


def instant(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timestamp lacks UTC offset")
    return parsed


def scheduled_window(cron, jobs):
    scheduled = cron["status"]["lastScheduleTime"]
    minute = int(instant(scheduled).timestamp()) // 60
    def matches(job):
        meta = job["metadata"]
        return (any(owner["uid"] == cron["metadata"]["uid"] and owner.get("controller")
                    for owner in meta.get("ownerReferences", []))
                and (meta.get("annotations", {}).get("batch.kubernetes.io/cronjob-scheduled-timestamp") == scheduled
                     or meta["name"] == f"{JOB}-{minute}"))
    latest, = [job for job in jobs if matches(job)]
    return scheduled, latest.get("status", {}).get("completionTime") if latest.get("status", {}).get("succeeded") == 1 else None


def backup_record(backup):
    status = backup.get("status", {})
    name = backup["metadata"]["name"]
    volume = status.get("volumeName")
    if (status.get("state") != "Completed" or status.get("progress") != 100
            or status.get("backupTargetName") != "default" or not volume):
        return None
    url = urlsplit(status.get("url", ""))
    if (url.scheme, url.netloc, url.path.rstrip("/"), url.fragment) != ("s3", "longhorn@us-east-1", "/estate", ""):
        return None
    if parse_qs(url.query, keep_blank_values=True) != {"volume": [volume], "backup": [name]}:
        return None
    return volume, status


def mounted_claims(pods):
    by_claim = defaultdict(set)
    for pod in pods:
        meta, spec = pod["metadata"], pod["spec"]
        containers = spec.get("containers", []) + spec.get("initContainers", []) + spec.get("ephemeralContainers", [])
        running = {c["name"] for key in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses")
                   for c in pod.get("status", {}).get(key, []) if "running" in c.get("state", {})}
        for volume in spec.get("volumes", []):
            pvc = volume.get("persistentVolumeClaim")
            if pvc:
                claim = pvc["claimName"]
            elif "ephemeral" in volume:
                claim = meta["name"] + "-" + volume["name"]
            else:
                continue
            for c in containers:
                if c["name"] not in running:
                    continue
                if any(m["name"] == volume["name"] for m in c.get("volumeMounts", []) + c.get("volumeDevices", [])):
                    by_claim[(meta["namespace"], claim)].add(meta["name"])
    return by_claim


def counts(record):
    if record["status"] == "unavailable":
        return None
    if record["status"] != "observed":
        raise ValueError("Unknown Tank backup coverage status")
    rows = record["claims"]
    if any(len({row[key] for row in rows}) != len(rows) for key in ("volume", "volumeUID", "claimUID")):
        raise ValueError("Repeated Longhorn volume handle")
    for row in rows:
        if any(type(row[k]) is not bool for k in ("enrolled", "mounted", "anyBackup", "latestNightly")):
            raise ValueError("Incomplete backup observation")
        if row["latestNightly"] and not row["anyBackup"]:
            raise ValueError("Nightly backup absent from Tank catalog")
    covered = [r for r in rows if r["enrolled"] and r["latestNightly"]]
    if instant(record["completed"]) < instant(record["scheduled"]):
        raise ValueError("Invalid backup job interval")
    return {"ScheduledUTC": record["scheduled"], "CompletedUTC": record["completed"], "Bound": len(rows), "Mounted": sum(r["mounted"] for r in rows),
            "Enrolled": sum(r["enrolled"] for r in rows), "Covered": len(covered),
            "MountedCovered": sum(r["mounted"] for r in covered), "WithoutAnyBackup": sum(not r["anyBackup"] for r in rows)}


def observe(get):
    def read(path):
        return get("--raw", path)
    def items(path):
        result = read(path)
        if result.get("metadata", {}).get("continue"):
            raise ValueError("Incomplete resource list")
        return result["items"]
    target = read(LONGHORN + "backuptargets/default")
    job = read(LONGHORN + "recurringjobs/" + JOB)
    cron = read(BATCH + "cronjobs/" + JOB)
    if (target["spec"]["backupTargetURL"].rstrip("/") != TARGET or not target["status"].get("available")
            or job["spec"]["task"] not in ("backup", "backup-force-create") or job["spec"].get("groups")
            or cron["spec"].get("suspend")):
        raise ValueError("Unverified Tank target or nightly job configuration")
    start, end = scheduled_window(cron, items(BATCH + "jobs"))
    if end is None:
        raise ValueError("Latest scheduled backup has no successful completion")
    pvs = {p["metadata"]["name"]: p for p in items(CORE + "persistentvolumes")}
    volumes = {v["metadata"]["name"]: v for v in items(LONGHORN + "volumes")}
    backups = defaultdict(list)
    for backup in items(LONGHORN + "backups"):
        match = backup_record(backup)
        if match:
            backups[match[0]].append(match[1])
    mounted = mounted_claims(items(CORE + "pods?fieldSelector=status.phase%3DRunning"))
    rows = []
    for pvc in items(CORE + "persistentvolumeclaims"):
        meta = pvc["metadata"]
        ns, claim = meta["namespace"], meta["name"]
        if ns == RECOVERY or pvc.get("status", {}).get("phase") != "Bound":
            continue
        pv = pvs[pvc["spec"]["volumeName"]]
        csi = pv["spec"].get("csi", {})
        if csi.get("driver") != "driver.longhorn.io":
            continue
        ref = pv["spec"]["claimRef"]
        if (ref["namespace"], ref["name"], ref["uid"]) != (ns, claim, meta["uid"]) or pv["status"]["phase"] != "Bound":
            raise ValueError("Binding changed during collection")
        handle = csi["volumeHandle"]
        volume = volumes[handle]["metadata"]
        # Reject evidence belonging to an earlier volume with a reused name.
        records = [b for b in backups[handle] if instant(b["snapshotCreatedAt"]) >= instant(volume["creationTimestamp"])]
        latest = any(instant(start) <= instant(b["backupCreatedAt"]) <= instant(end) and b.get("labels", {}).get("RecurringJob") == JOB for b in records)
        rows.append(dict(namespace=ns, claim=claim, claimUID=meta["uid"], volume=handle, volumeUID=volume["uid"],
                         enrolled=volume.get("labels", {}).get("recurring-job.longhorn.io/" + JOB) == "enabled",
                         mounted=bool(mounted[(ns, claim)]), anyBackup=bool(records), latestNightly=latest))
    record = dict(status="observed", excludedRecoveryNamespace=RECOVERY, scheduled=start, completed=end,
                  claims=sorted(rows, key=lambda r: (r["namespace"], r["claim"])))
    counts(record)
    return record
