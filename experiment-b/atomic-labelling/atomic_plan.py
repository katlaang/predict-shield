"""Freeze which atomics a run will execute, before it executes any of them.

The plan pins each atomic by technique id, GUID and the SHA-256 of its YAML
definition. It does not copy the technique commands into this repository: the
commands stay in the Atomic Red Team checkout, and the digest is what binds a
label to the exact test that produced it. If the checkout changes, the digest
stops matching and the runner refuses.

Selection happens here and nowhere else, so a run cannot quietly widen its own
scope. Atomics requiring elevation, or offering no cleanup command, are
excluded unless explicitly allowed, because an emulation host that cannot be
returned to a known state produces labels for the next run that are wrong.

Usage:
    python atomic_plan.py --atomics /path/to/atomic-red-team/atomics \\
        --platform linux --technique T1053 --technique T1059 \\
        --out plan.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - dependency reported, not worked around
    yaml = None

SCHEMA_VERSION = "atomic-plan/1.0"
PLATFORMS = ("linux", "macos", "windows")


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_technique(path: Path) -> dict:
    if yaml is None:
        raise SystemExit("PyYAML is required to read atomic definitions: "
                         "pip install pyyaml")
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def discover(atomics_dir: Path) -> list[Path]:
    if not atomics_dir.is_dir():
        raise SystemExit(f"Not a directory: {atomics_dir}. Clone "
                         "https://github.com/redcanaryco/atomic-red-team and point "
                         "--atomics at its 'atomics' folder.")
    return sorted(p for p in atomics_dir.glob("T*/T*.yaml") if p.is_file())


def eligible(atomic: dict, platform: str, *, allow_elevation: bool,
             allow_no_cleanup: bool) -> tuple[bool, str]:
    if platform not in [p.lower() for p in atomic.get("supported_platforms", [])]:
        return False, "platform not supported"
    executor = atomic.get("executor") or {}
    if executor.get("elevation_required") and not allow_elevation:
        return False, "requires elevation"
    if not str(executor.get("cleanup_command") or "").strip() and not allow_no_cleanup:
        return False, "no cleanup command"
    if atomic.get("input_arguments"):
        defaults = [name for name, spec in atomic["input_arguments"].items()
                    if (spec or {}).get("default") in (None, "")]
        if defaults:
            return False, f"input arguments without defaults: {sorted(defaults)}"
    return True, ""


def build_plan(atomics_dir: Path, platform: str, techniques: list[str], *,
               allow_elevation: bool = False, allow_no_cleanup: bool = False,
               limit_per_technique: int | None = None) -> dict:
    platform = platform.lower()
    if platform not in PLATFORMS:
        raise SystemExit(f"--platform must be one of {PLATFORMS}")
    wanted = {t.upper() for t in techniques}
    selected, excluded = [], []
    for path in discover(atomics_dir):
        tech_id = path.stem.upper()
        if wanted and tech_id not in wanted:
            continue
        doc = load_technique(path)
        sha = file_sha256(path)
        kept = 0
        for index, atomic in enumerate(doc.get("atomic_tests") or []):
            ok, reason = eligible(atomic, platform,
                                  allow_elevation=allow_elevation,
                                  allow_no_cleanup=allow_no_cleanup)
            entry = {"technique_id": tech_id,
                     "atomic_guid": atomic.get("auto_generated_guid", ""),
                     "test_index": index,
                     "name": atomic.get("name", ""),
                     "executor": (atomic.get("executor") or {}).get("name", ""),
                     "atomic_sha256": sha,
                     "definition": str(path.relative_to(atomics_dir))}
            if not ok:
                excluded.append(entry | {"reason": reason})
                continue
            if limit_per_technique is not None and kept >= limit_per_technique:
                excluded.append(entry | {"reason": "over per-technique limit"})
                continue
            selected.append(entry)
            kept += 1

    missing = sorted(wanted - {e["technique_id"] for e in selected + excluded})
    body = {"schema": SCHEMA_VERSION, "platform": platform,
            "requested_techniques": sorted(wanted), "techniques_not_found": missing,
            "allow_elevation": allow_elevation, "allow_no_cleanup": allow_no_cleanup,
            "limit_per_technique": limit_per_technique,
            "selected": selected, "excluded": excluded}
    body["plan_id"] = "plan-" + hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    return body


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--atomics", type=Path, required=True,
                    help="Path to the 'atomics' folder of an atomic-red-team checkout")
    ap.add_argument("--platform", required=True, choices=PLATFORMS)
    ap.add_argument("--technique", action="append", default=[],
                    help="Technique id such as T1059; repeatable. Omit for all.")
    ap.add_argument("--allow-elevation", action="store_true")
    ap.add_argument("--allow-no-cleanup", action="store_true")
    ap.add_argument("--limit-per-technique", type=int)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()

    plan = build_plan(a.atomics, a.platform, a.technique,
                      allow_elevation=a.allow_elevation,
                      allow_no_cleanup=a.allow_no_cleanup,
                      limit_per_technique=a.limit_per_technique)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    print(f"{plan['plan_id']}: {len(plan['selected'])} atomics selected, "
          f"{len(plan['excluded'])} excluded, "
          f"{len(set(e['technique_id'] for e in plan['selected']))} techniques")
    if plan["techniques_not_found"]:
        print(f"  requested but not present: {plan['techniques_not_found']}")
    for reason in sorted({e["reason"] for e in plan["excluded"]}):
        count = sum(1 for e in plan["excluded"] if e["reason"] == reason)
        print(f"  excluded, {reason}: {count}")


if __name__ == "__main__":
    main()
