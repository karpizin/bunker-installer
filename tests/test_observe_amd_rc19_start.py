import json
from pathlib import Path
import runpy
import tempfile
import unittest


OBSERVE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "observe-amd-rc19-start.py"))
SHA = "a" * 64
CID = "b" * 64


class TestObserveAMDStart(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.runtime = self.root / "amd-rc19-full-test"
        self.runtime.mkdir(mode=0o700)
        self.identity = {"run_id": self.runtime.name, "scope": "full", "manifest_sha256": SHA}
        self.entry = {"id": "module-memory", "kind": "oci", "container": "secret-owner-token-memory"}
        self.activation = {"identity": self.identity, "phase": "stopped"}
        self.journal = {"identity": self.identity, "token": "secret-owner-token", "entries": [self.entry]}
        self.write_records()
        containers = self.runtime / "oci/vfs-containers"
        userdata = containers / CID / "userdata"
        userdata.mkdir(parents=True)
        (containers / "containers.json").write_text(json.dumps([{"id": CID, "names": [self.entry["container"]]}]))
        (userdata / "ctr.log").write_text("PRIVATE-APPLICATION-LOG")
        run = self.runtime / "oci-run/vfs-containers" / CID / "userdata"
        run.mkdir(parents=True)
        (run / "conmon.pid").write_text("456\n")
        (run / "pidfile").write_text("457\n")
        (self.runtime / "logs").mkdir()
        (self.runtime / "logs/module-memory.log").touch()

    def write_records(self):
        (self.runtime / "activation.json").write_text(json.dumps(self.activation))
        (self.runtime / "driver-state.json").write_text(json.dumps(self.journal))

    def test_retired_run_exposes_metadata_only_and_never_uses_stale_pids(self):
        report = OBSERVE["snapshot"](self.runtime, SHA)
        row = report["entries"][0]
        self.assertEqual(row["launch_log"]["bytes"], 0)
        self.assertEqual(row["application_log"]["bytes"], len("PRIVATE-APPLICATION-LOG"))
        self.assertNotIn("conmon", row)
        serialized = json.dumps(report)
        for secret in ("secret-owner-token", "PRIVATE-APPLICATION-LOG", CID):
            self.assertNotIn(secret, serialized)

    def test_live_keeper_and_identity_are_required(self):
        self.activation["phase"] = "starting"
        self.write_records()
        with self.assertRaisesRegex(ValueError, "exact namespace keeper"):
            OBSERVE["snapshot"](self.runtime, SHA)
        with self.assertRaisesRegex(ValueError, "wrong activation identity"):
            OBSERVE["snapshot"](self.runtime, "c" * 64)

    def test_unrelated_reused_pid_does_not_expose_process_details(self):
        process = self.root / "proc/456"
        process.mkdir(parents=True)
        (process / "status").write_text("PPid: 1\n")
        (process / "cmdline").write_bytes(b"not-the-owned-container\0secret-argument")
        (process / "comm").write_text("private-process\n")
        (process / "wchan").write_text("private-wait\n")
        self.assertEqual(OBSERVE["process_metadata"](456, self.root / "proc", owner_id=CID),
                         {"pid": 456, "owner_confirmed": False})

    def test_owned_conmon_reports_safe_wait_channel_not_arguments(self):
        process = self.root / "proc/456"
        process.mkdir(parents=True)
        (process / "status").write_text("PPid: 1\n")
        (process / "cmdline").write_bytes(b"conmon\0" + CID.encode() + b"\0secret-argument")
        (process / "comm").write_text("conmon\n")
        (process / "wchan").write_text("poll_schedule_timeout\n")
        self.assertEqual(OBSERVE["process_metadata"](456, self.root / "proc", owner_id=CID),
                         {"pid": 456, "owner_confirmed": True, "comm": "conmon", "wchan": "poll_schedule_timeout"})
