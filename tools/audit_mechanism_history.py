"""Read-only retrospective source-byte comparison for issue #188.

Run only in a local Git clone with full history. The run manifest is
investigator-supplied; matching bytes DO NOT establish a valid preregistration.
This tool neither executes historical source nor changes any artifact.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

LAB = "experiment-b/mechanism-lab/"
FILES = ("pilot.py", "prereg_gate.py", "outcome_report.py")
SHA = re.compile(r"^[a-f0-9]{40}$")


def git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout


def blob(repo: Path, commit: str, path: str) -> bytes | None:
    if not SHA.fullmatch(commit):
        raise ValueError("Commit must be a full 40-character SHA")
    try:
        return git(repo, "show", f"{commit}:{path}")
    except subprocess.CalledProcessError:
        return None


def digest(value: bytes | None) -> str | None:
    return hashlib.sha256(value).hexdigest() if value is not None else None


def load_runs(path: Path) -> list[dict]:
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError("Runs manifest must be a JSON array")
    seen = set()
    for record in records:
        if (not isinstance(record, dict) or
            not isinstance(record.get("run_id"), int) or record["run_id"] <= 0):
            raise ValueError("Each run must have a positive integer run_id")
        if record["run_id"] in seen:
            raise ValueError("Duplicate run_id")
        seen.add(record["run_id"])
        if (not isinstance(record.get("checkout_sha"), str) or
            not SHA.fullmatch(record["checkout_sha"])):
            raise ValueError("Each run requires a 40-character checkout_sha")
    return records


def audit(repo: Path, runs: list[dict], lock_ref: str = "master") -> dict:
    lock_commit = git(repo, "rev-parse", "--verify", f"{lock_ref}^{{commit}}").decode().strip()
    lock_bytes = blob(repo, lock_commit, LAB + "PREREGISTRATION.lock.json")
    if lock_bytes is None:
        raise ValueError("Historical lock absent at reference")
    lock = json.loads(lock_bytes)
    reference = lock.get("files", {})
    inspected = []
    for run in runs:
        sha = run["checkout_sha"]
        git(repo, "cat-file", "-e", f"{sha}^{{commit}}")
        observed = {f: digest(blob(repo, sha, LAB + f)) for f in FILES}
        expected = {f: reference.get(f) for f in FILES}
        matches = {f: (observed[f] == expected[f]) if expected[f] and observed[f]
                   else None for f in FILES}
        absent = [f for f in FILES if observed[f] is None]
        drift = [f for f in FILES if matches[f] is False]
        classification = ("MISSING_EXECUTED_FILES" if absent else
                          "FILE_DRIFT_FROM_ORIGINAL_LOCK" if drift else
                          "PARTIAL_FILE_MATCH_ONLY")
        inspected.append({
            "run_id": run["run_id"], "checkout_sha_supplied": sha,
            "source": "UNVERIFIED_INVESTIGATOR_MANIFEST",
            "file_sha256": observed, "original_lock_expected": expected,
            "matches_original_lock": matches, "classification": classification,
            "unverified": ["actual_ci_checkout_sha", "deviation_timing",
                           "plan_fingerprint", "which_results_were_viewed_before_change"]
        })
    return {
        "audit_scope": "RETROSPECTIVE_FILE_BYTES_ONLY",
        "lock_ref_commit": lock_commit,
        "original_lock_sha256_declared": lock.get("lock_sha256"),
        "original_locked_at_declared": lock.get("locked_at"),
        "runs": inspected, "runs_supplied": len(runs),
        "issue188_resolved": False,
        "limitations": [
            "Run-to-checkout mappings are investigator supplied and not independently verified.",
            "Original lock excludes outcome_report.py; null match is unknown, not clean.",
            "Combined preregistration hash and generated plan fingerprint not reconstructed.",
            "Commit timestamps alone cannot prove when results were inspected.",
            "This audit never authorizes scoring or modifies historical artifacts."
        ]
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--runs", type=Path, required=True)
    p.add_argument("--lock-ref", default="master")
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    report = audit(a.repo, load_runs(a.runs), a.lock_ref)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Read-only audit: {report['runs_supplied']} run mappings; issue #188 remains open")


if __name__ == "__main__":
    main()
