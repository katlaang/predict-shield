"""Instrument a frozen plan: time each atomic, record ground truth, run cleanup.

This wraps Red Canary's own `Invoke-AtomicTest` rather than reimplementing an
execution engine. The harness decides nothing about what a technique does; it
records when it started, when it stopped, on which host, and whether cleanup
succeeded. Everything this repository needs from adversary emulation is in that
record, and none of it requires technique commands to live here.

Safety, because this is the one component that changes a machine's state:

* `--plan-only` is the default and executes nothing.
* Execution needs `--execute` *and* a marker file written by hand on the host,
  so a plan cannot run anywhere nobody intended it to.
* The plan's digests are re-checked against the checkout before anything runs.
* Cleanup runs for every executed atomic and its exit status is recorded, so a
  host left dirty is visible rather than silently poisoning the next run.

Run this only on a disposable host you own. Atomics create files, spawn
processes and change configuration by design.

Usage:
    python atomic_runner.py --plan plan.json --atomics /path/to/atomics
    python atomic_runner.py --plan plan.json --atomics /path/to/atomics \\
        --execute --marker /var/tmp/DISPOSABLE_EMULATION_HOST --out labels.jsonl
"""
from __future__ import annotations

import argparse
import json
import platform as platform_mod
import shutil
import socket
import subprocess
import time
from pathlib import Path

from atomic_labels import AtomicLabel, utc_now, write_labels
from atomic_plan import file_sha256

MARKER_CONTENT = "disposable emulation host"
INVOKE = "Invoke-AtomicTest"


def check_plan(plan: dict, atomics_dir: Path) -> list[str]:
    """Every selected atomic must still hash to what the plan recorded."""
    problems = []
    for entry in plan["selected"]:
        path = atomics_dir / entry["definition"]
        if not path.is_file():
            problems.append(f"{entry['technique_id']}: definition missing, {path}")
            continue
        actual = file_sha256(path)
        if actual != entry["atomic_sha256"]:
            problems.append(f"{entry['technique_id']}: definition changed since the "
                            f"plan was frozen, {actual[:12]} against "
                            f"{entry['atomic_sha256'][:12]}")
    return problems


def check_host(plan: dict, marker: Path | None) -> list[str]:
    problems = []
    if plan["platform"] != platform_mod.system().lower():
        problems.append(f"plan targets {plan['platform']}, this host is "
                        f"{platform_mod.system().lower()}")
    if marker is None:
        problems.append("--marker is required with --execute")
    elif not marker.is_file():
        problems.append(f"marker file absent: {marker}. Create it by hand on a "
                        f"disposable host containing the text "
                        f"'{MARKER_CONTENT}' to confirm this machine may be "
                        f"changed.")
    elif MARKER_CONTENT not in marker.read_text():
        problems.append(f"marker file {marker} does not contain '{MARKER_CONTENT}'")
    if shutil.which("pwsh") is None:
        problems.append("pwsh not found. Invoke-AtomicRedTeam is the execution "
                        "engine this harness wraps; install PowerShell and "
                        "Invoke-AtomicRedTeam on the emulation host.")
    return problems


def invoke(entry: dict, atomics_dir: Path, mode: str, timeout_s: int) -> tuple[int, str]:
    """Call Invoke-AtomicTest for one atomic in test or cleanup mode."""
    flag = {"test": "", "cleanup": "-Cleanup"}[mode]
    script = (f"Invoke-AtomicTest {entry['technique_id']} "
              f"-TestNumbers {entry['test_index'] + 1} "
              f"-PathToAtomicsFolder '{atomics_dir}' {flag} -Confirm:$false")
    try:
        done = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
                              capture_output=True, text=True, timeout=timeout_s)
        return done.returncode, (done.stderr or done.stdout or "")[-2000:]
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout_s}s"
    except OSError as exc:
        return 125, str(exc)


def run(plan: dict, atomics_dir: Path, *, execute: bool, marker: Path | None,
        host: str, settle_s: float, timeout_s: int) -> list[AtomicLabel]:
    labels: list[AtomicLabel] = []
    for entry in plan["selected"]:
        started = utc_now()
        t0 = time.monotonic()
        status: int | None = None
        error: str | None = None
        cleanup_status: int | None = None
        if execute:
            status, output = invoke(entry, atomics_dir, "test", timeout_s)
            if status != 0:
                error = output
            # A zero exit means Invoke-AtomicTest ran the command, not that the
            # technique achieved anything observable. effect_verified stays None
            # for that reason; a post-condition check per atomic is what would
            # populate it.
            # Settle before closing the window: telemetry pipelines lag the
            # behaviour that produced them, and a window that shuts too early
            # drops the events a detector would have fired on.
            time.sleep(settle_s)
        ended = utc_now()
        duration = time.monotonic() - t0
        if execute:
            cleanup_status, cleanup_output = invoke(entry, atomics_dir, "cleanup",
                                                    timeout_s)
            if cleanup_status != 0:
                error = ((error or "") + " | cleanup: " + cleanup_output).strip(" |")
        labels.append(AtomicLabel(
            plan_id=plan["plan_id"], technique_id=entry["technique_id"],
            atomic_guid=entry["atomic_guid"], name=entry["name"], host=host,
            executor=entry["executor"], atomic_sha256=entry["atomic_sha256"],
            started_utc=started, ended_utc=ended, duration_s=round(duration, 3),
            exit_status=status, executed=execute, cleanup_attempted=execute,
            cleanup_exit_status=cleanup_status, error=error,
            notes={"test_index": entry["test_index"], "settle_s": settle_s}))
        print(f"  {entry['technique_id']}[{entry['test_index']}] "
              f"{'executed' if execute else 'planned'} "
              f"status={status} cleanup={cleanup_status} {entry['name'][:48]}",
              flush=True)
    return labels


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--atomics", type=Path, required=True)
    ap.add_argument("--execute", action="store_true",
                    help="Actually run the atomics. Disposable hosts only.")
    ap.add_argument("--marker", type=Path,
                    help="Marker file confirming this host may be changed")
    ap.add_argument("--host", default=socket.gethostname())
    ap.add_argument("--settle-s", type=float, default=5.0,
                    help="Seconds to wait after each atomic before closing its window")
    ap.add_argument("--timeout-s", type=int, default=300)
    ap.add_argument("--out", type=Path, default=Path("labels.jsonl"))
    a = ap.parse_args()

    plan = json.loads(a.plan.read_text())
    problems = check_plan(plan, a.atomics)
    if a.execute:
        problems += check_host(plan, a.marker)
    if problems:
        for p in problems:
            print(f"refusing: {p}")
        raise SystemExit(1)

    print(f"{plan['plan_id']}: {len(plan['selected'])} atomics, "
          f"{'EXECUTING' if a.execute else 'plan only, nothing will run'}")
    labels = run(plan, a.atomics, execute=a.execute, marker=a.marker, host=a.host,
                 settle_s=a.settle_s, timeout_s=a.timeout_s)
    write_labels(a.out, labels)
    dirty = [l for l in labels if l.cleanup_attempted and l.cleanup_exit_status]
    print(f"wrote {len(labels)} labels to {a.out}")
    if dirty:
        print(f"WARNING: cleanup failed for {len(dirty)}; this host is not in a "
              f"known state and should be rebuilt before the next run:")
        for l in dirty:
            print(f"  {l.technique_id}[{l.notes['test_index']}] {l.label_id}")


if __name__ == "__main__":
    main()
