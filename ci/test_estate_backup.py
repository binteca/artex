import unittest
from copy import deepcopy
from estate_backup import BATCH, CORE, LONGHORN, TARGET, JOB, RECOVERY, observe, counts


class TankCoverageTest(unittest.TestCase):
    def setUp(self):
        meta = {"namespace": "uat", "name": "data", "uid": "claim-id"}
        ref = {"status": {"phase": "Bound"}, "spec": {"volumeName": "pv"}, "metadata": meta}
        stamp = "2026-11-26T20:00:00Z"
        end = "2026-11-26T20:02:00Z"
        catalog = {"metadata": {"name": "backup-1"}, "status": {"volumeName": "disk", "progress": 100, "state": "Completed",
                   "backupTargetName": "default", "url": TARGET + "?volume=disk&backup=backup-1",
                   "backupCreatedAt": end, "snapshotCreatedAt": stamp, "labels": {"RecurringJob": JOB}}}
        volume = {"metadata": {"uid": "disk-id", "name": "disk", "creationTimestamp": "2026-11-20T10:00:00Z",
                               "labels": {"recurring-job.longhorn.io/" + JOB: "enabled"}}}
        pv = {"metadata": {"name": "pv"}, "spec": {"csi": {"driver": "driver.longhorn.io", "volumeHandle": "disk"}, "claimRef": deepcopy(meta)}, "status": {"phase": "Bound"}}
        recovery = deepcopy(ref)
        recovery["metadata"]["namespace"] = RECOVERY
        pod = {"metadata": {"namespace": "uat", "name": "pod"}, "status": {"containerStatuses": [{"name": "app", "state": {"running": {}}}]},
               "spec": {"volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "data"}}],
                        "containers": [{"name": "app", "volumeDevices": [{"name": "data", "devicePath": "/dev/disk"}]}]}}
        self.data = {
            LONGHORN+"backuptargets/default": {"spec": {"backupTargetURL": TARGET}, "status": {"available": True}},
            LONGHORN+"recurringjobs/"+JOB: {"spec": {"task": "backup-force-create"}},
            BATCH+"cronjobs/"+JOB: {"metadata": {"uid": "cron-uid"}, "spec": {}, "status": {"lastScheduleTime": stamp}},
            BATCH+"jobs": {"items": [{"metadata": {"name": "job", "annotations": {"batch.kubernetes.io/cronjob-scheduled-timestamp": stamp},
                           "ownerReferences": [{"uid": "cron-uid", "controller": True}]}, "status": {"succeeded": 1, "completionTime": end}}]},
            CORE+"persistentvolumes": {"items": [pv]}, CORE+"persistentvolumeclaims": {"items": [ref, recovery]},
            CORE+"pods?fieldSelector=status.phase%3DRunning": {"items": [pod]}, LONGHORN+"volumes": {"items": [volume]},
            LONGHORN+"backups": {"items": [catalog]}}
        self.backup = catalog["status"]

    def result(self):
        def get(flag,path):
            self.assertEqual(flag,"--raw")
            return self.data[path]
        return counts(observe(get))

    def test_binding_and_device(self):
        r = self.result()
        self.assertEqual([r[k] for k in ("Bound","Mounted","Enrolled","Covered","MountedCovered","WithoutAnyBackup")], [1,1,1,1,1,0])
        self.data[CORE+"persistentvolumes"]["items"][0]["spec"]["claimRef"]["uid"]="prior"
        with self.assertRaises(ValueError):
            self.result()

    def test_wrong_source(self):
        for key,value in (("url", TARGET+"?volume=other&backup=backup-1"),("backupTargetName","other"),
                          ("snapshotCreatedAt","2026-10-26T12:00:00Z"),("progress",99)):
            with self.subTest(key=key):
                o = self.backup[key]
                self.backup[key] = value
                self.assertEqual(self.result()["WithoutAnyBackup"],1)
                self.backup[key] = o

    def test_older_or_manual_backup(self):
        self.backup["labels"] = {}
        self.assertEqual(self.result()["Covered"],0)
        self.assertEqual(self.result()["WithoutAnyBackup"],0)
        self.backup["labels"] = {"RecurringJob": JOB}
        self.backup["backupCreatedAt"] = "2026-11-26T19:59:00Z"
        self.assertEqual(self.result()["Covered"],0)

    def test_partial_reads_and_unfinished_run(self):
        self.data[CORE+"persistentvolumes"]["metadata"]={"continue":"next"}
        with self.assertRaises(ValueError):
            self.result()
        del self.data[CORE+"persistentvolumes"]["metadata"]
        self.data[BATCH+"jobs"]["items"][0]["status"] = {"active":1}
        with self.assertRaises(ValueError):
            self.result()
        self.assertIsNone(counts({"status":"unavailable"}))
