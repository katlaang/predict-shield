"""Offline regression checks for the read-only issue #188 audit."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from audit_mechanism_history import LAB, audit, load_runs


def command(directory, *args):
    return subprocess.run(["git", "-C", str(directory), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


class ForensicAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        command(self.repo, "init", "-b", "master")
        command(self.repo, "config", "user.email", "test@example.invalid")
        command(self.repo, "config", "user.name", "Test")
        lab = self.repo / LAB
        lab.mkdir(parents=True)
        files = {}
        for name in ("pilot.py", "prereg_gate.py"):
            data = b"original\n"
            (lab / name).write_bytes(data)
            files[name] = hashlib.sha256(data).hexdigest()
        (lab / "PREREGISTRATION.lock.json").write_text(
            json.dumps({"files": files, "lock_sha256": "historical", "locked_at": "historical"}))
        command(self.repo, "add", ".")
        command(self.repo, "commit", "-m", "historical lock")
        self.first = command(self.repo, "rev-parse", "HEAD")

    def test_old_checkout_never_claims_full_registration(self):
        result = audit(self.repo, [{"run_id": 101, "checkout_sha": self.first}])
        self.assertEqual("MISSING_EXECUTED_FILES", result["runs"][0]["classification"])
        self.assertIsNone(result["runs"][0]["matches_original_lock"]["outcome_report.py"])
        self.assertFalse(result["issue188_resolved"])

    def test_detects_modified_pilot_bytes(self):
        lab = self.repo / LAB
        (lab / "outcome_report.py").write_text("new report\n")
        (lab / "pilot.py").write_text("changed pilot\n")
        command(self.repo, "add", ".")
        command(self.repo, "commit", "-m", "post-lock revision")
        second = command(self.repo, "rev-parse", "HEAD")
        row = audit(self.repo, [{"run_id": 102, "checkout_sha": second}])["runs"][0]
        self.assertEqual("FILE_DRIFT_FROM_ORIGINAL_LOCK", row["classification"])
        self.assertFalse(row["matches_original_lock"]["pilot.py"])
        self.assertIsNone(row["matches_original_lock"]["outcome_report.py"])

    def test_rejects_unsupported_run_mapping(self):
        file = self.repo / "runs.json"
        file.write_text('[{"run_id":101,"checkout_sha":"master"}]')
        with self.assertRaises(ValueError):
            load_runs(file)

    def test_rejects_duplicate_run_ids(self):
        file = self.repo / "runs.json"
        file.write_text(json.dumps([{"run_id": 5, "checkout_sha": self.first}] * 2))
        with self.assertRaises(ValueError):
            load_runs(file)


if __name__ == "__main__":
    unittest.main()
