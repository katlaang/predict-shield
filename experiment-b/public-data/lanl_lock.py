"""Registration lock for the LANL study: create LANL_LOCK.json, or verify that no locked file changed.

LANL_STAGE and LANL_RUNS.json are outside the lock; they only name the next stage and its input runs.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LOCKED = [
    "experiment-b/public-data/PROTOCOL_PUBLIC_CONTEXT_LANL_DARPA_2026_12_13.md",
    "experiment-b/public-data/OFFICIAL_LANL_SHA256.txt",
    "experiment-b/public-data/FEATURES_SHA256.txt",
    "experiment-b/public-data/lanl_features.py",
    "experiment-b/public-data/lanl_eval.py",
    "experiment-b/public-data/lanl_lock.py",
    ".github/workflows/lanl-study.yml",
]


def digest(rel):
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def main():
    path = HERE / "LANL_LOCK.json"
    if sys.argv[1] == "create":
        files = {r: digest(r) for r in LOCKED}
        combined = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
        path.write_text(json.dumps({"status": "LOCKED", "files": files, "lock_sha256": combined,
                                    "locked_at": datetime.now(timezone.utc).isoformat()}, indent=1) + "\n")
        print(combined)
    else:
        lock = json.loads(path.read_text())
        bad = [r for r, h in lock["files"].items() if digest(r) != h]
        combined = hashlib.sha256(json.dumps(lock["files"], sort_keys=True).encode()).hexdigest()
        if bad or combined != lock["lock_sha256"] or set(lock["files"]) != set(LOCKED):
            sys.exit(f"LOCK VIOLATION: {bad or 'lock file inconsistent'}")
        print("PASS: locked files match", lock["lock_sha256"])


if __name__ == "__main__":
    main()
