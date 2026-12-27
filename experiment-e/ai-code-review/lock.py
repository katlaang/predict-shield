"""Registration lock for experiment E.

  python lock.py create   writes LOCK.json with the SHA-256 of every locked file
  python lock.py verify   fails if any locked file differs from LOCK.json

STAGE and RUNS.json are deliberately outside the lock: they only say which stage runs next and
which earlier runs hold its inputs. Any change to a locked file after registration fails the gate;
there is no deviation path for the scored test.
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
    "experiment-e/ai-code-review/PROTOCOL.md",
    "experiment-e/ai-code-review/protocol.json",
    "experiment-e/ai-code-review/common.py",
    "experiment-e/ai-code-review/oracle.py",
    "experiment-e/ai-code-review/static_tools.py",
    "experiment-e/ai-code-review/reviewer.py",
    "experiment-e/ai-code-review/evaluate.py",
    "experiment-e/ai-code-review/make_names.py",
    "experiment-e/ai-code-review/lock.py",
    ".github/workflows/ai-code-review.yml",
]


def digest(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def main():
    mode = sys.argv[1]
    path = HERE / "LOCK.json"
    if mode == "create":
        files = {rel: digest(rel) for rel in LOCKED}
        combined = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
        path.write_text(json.dumps({"status": "LOCKED", "files": files, "lock_sha256": combined,
                                    "locked_at": datetime.now(timezone.utc).isoformat()}, indent=1) + "\n")
        print(combined)
    elif mode == "verify":
        lock = json.loads(path.read_text())
        bad = [rel for rel, h in lock["files"].items() if digest(rel) != h]
        combined = hashlib.sha256(json.dumps(lock["files"], sort_keys=True).encode()).hexdigest()
        if bad or combined != lock["lock_sha256"] or set(lock["files"]) != set(LOCKED):
            print("LOCK VIOLATION:", bad or "lock file inconsistent")
            sys.exit(1)
        print("PASS: all locked files match", lock["lock_sha256"])
    else:
        sys.exit("usage: lock.py create|verify")


if __name__ == "__main__":
    main()
