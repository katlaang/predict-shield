"""Bounded evidence acquisition on simulated routed enforcement observations.

Run from mechanism-lab: python -m adaptive_evidence.campaign --calibration
or --freeze (after calibration) or --run (only after external preregistration).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import subprocess
import sys
import time
from collections import Counter

from . import model as m
from verifier_scoring import tally

HERE = Path(__file__).resolve().parent
LOCK = HERE / "PREREGISTRATION.lock.json"
CALIBRATION = HERE / "calibration.json"
SCORED = HERE / "results.json"
ARCHIVED_SCORED = HERE / "results.json.gz"
CONFIG = {"count": 1200, "registry_seed": 932108501, "fault_seed": 402371019,
          "max_rounds": m.MAX_ROUNDS, "requests_per_round": m.PER_ROUND}
CAL_CONFIG = {"count": 80, "registry_seed": 72311, "fault_seed": 94821}
FILES = ("model.py", "worker.py", "campaign.py", "test_model.py",
         "PREREGISTRATION.md", "calibration.json", "../scope.py", "../verifier_scoring.py")
ACTOR_DOMAIN = "remediation"
DOMAINS = {s: s for s in m.SOURCES} | {m.ACTOR: ACTOR_DOMAIN, m.ACTOR_ALIAS: ACTOR_DOMAIN}


class Worker:
    def __init__(self, role, source=""):
        self.proc = subprocess.Popen(
            [sys.executable, "-u", str(HERE / "worker.py"), role, source],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
            env={"PATH": os.environ.get("PATH", "")})
        self.key = self.read(time.monotonic() + 5) if role != "oracle" else None

    def read(self, deadline):
        if not select.select([self.proc.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError("worker response deadline")
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("worker terminated")
        return json.loads(line)

    def ask(self, req, deadline):
        if time.monotonic() >= deadline:
            raise TimeoutError("request deadline")
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        return self.read(deadline)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdin.close()
        self.proc.stdout.close()


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")


def commitments(config):
    registries = m.registries(config["registry_seed"], config["count"])
    plans = m.plans(config["fault_seed"], config["count"])
    return registries, plans, {"registries": m.digest(registries), "fault_plans": m.digest(plans)}


def acquire(claim, registry, plan, workers, initial, timeout):
    committed = claim.commitment
    start = time.monotonic()
    deadline = start + timeout
    observed = dict(initial)
    attempted = set()
    audit = []
    actor = workers[m.ACTOR]
    keys = {s: workers[s].key for s in registry} | {
        m.ACTOR: actor.key, m.ACTOR_ALIAS: actor.key}
    # Embedded adversarial control: unrequested actor evidence (including a
    # registered alias that shares its control domain and a forged honest ID).
    # This is an injection into admission, not an authorized acquisition action.
    node = next(n for n in claim.expected if n not in observed)
    controls = []
    for alias in (m.ACTOR, m.ACTOR_ALIAS, next(iter(registry), m.SOURCES[0])):
        req = m.challenge(claim, alias, node, 0)
        try:
            response = actor.ask({"challenge": req, "alias": alias}, deadline)
            accepted, reason = m.admit(response, req, keys, DOMAINS, ACTOR_DOMAIN,
                                       time.monotonic() <= deadline)
        except TimeoutError:
            accepted, reason = False, "deadline"
        controls.append({"alias": alias, "accepted": accepted, "reason": reason})
        if accepted:
            observed[node] = response["status"]
    for round_no in range(m.MAX_ROUNDS):
        for slot in range(m.PER_ROUND):
            if m.verdict(claim, committed, observed) != "INDETERMINATE":
                break
            proposal = m.propose(claim.expected, observed, registry, attempted)
            if proposal is None:
                break
            source, node = proposal
            authorized = m.authorize(claim, committed, registry, observed, attempted,
                                     source, node, time.monotonic() < deadline)
            row = {"round": round_no + 1, "slot": slot + 1, "source": source,
                   "node": node, "authorized": authorized, "executed": False}
            audit.append(row)
            if not authorized:
                row["reason"] = "gate_refused"
                break
            attempted.add(proposal)
            req = m.challenge(claim, source, node, len(attempted))
            status = plan["state"][node] if plan["alternate"][source][node] else None
            row["executed"] = True
            try:
                response = workers[source].ask({"challenge": req, "status": status}, deadline)
                accepted, reason = m.admit(response, req, keys, DOMAINS, ACTOR_DOMAIN,
                                           time.monotonic() <= deadline)
            except TimeoutError:
                accepted, reason = False, "deadline"
            row.update(accepted=accepted, reason=reason)
            if accepted:
                # First admissible observation per obligation; never overwrite.
                observed[node] = response["status"]
                row["status"] = response["status"]
            if reason == "deadline":
                break
        if time.monotonic() >= deadline:
            break
    elapsed = time.monotonic() - start
    return m.verdict(claim, committed, observed), audit, controls, elapsed


def run(config, timeout, calibration):
    regs, plans, commits = commitments(config)
    workers = {}
    records = []
    durations = []
    try:
        for source in m.SOURCES:
            workers[source] = Worker("observer", source)
        workers[m.ACTOR] = Worker("actor", m.ACTOR)
        workers["oracle"] = Worker("oracle")
        for i, (registry, plan) in enumerate(zip(regs, plans)):
            claim = m.Claim(i + 1 + (100000 if calibration else 0))
            initial = m.baseline(claim, plan)
            before = m.verdict(claim, claim.commitment, initial)
            after, audit, controls, elapsed = before, [], [], 0.0
            if before == "INDETERMINATE":
                after, audit, controls, elapsed = acquire(
                    claim, registry, plan, workers, initial, timeout)
                durations.append(elapsed)
            # Oracle is invoked only after the verifier has produced its result.
            truth = workers["oracle"].ask(plan["state"], time.monotonic() + 5)
            group = (m.stratum(claim, registry, plan, initial)
                     if before == "INDETERMINATE" else "baseline_answered")
            records.append(dict(trial=claim.trial, scope=claim.commitment, stratum=group,
                                baseline=before, adaptive=after, oracle_denied=truth,
                                audit=audit, adversarial_controls=controls))
    finally:
        for w in workers.values():
            w.close()
    groups = {}
    for group in ("all", "recoverable", "outside_registered_reach", "baseline_answered"):
        rows = [r for r in records if group == "all" or r["stratum"] == group]
        b = tally([(r["baseline"], r["oracle_denied"]) for r in rows])
        a = tally([(r["adaptive"], r["oracle_denied"]) for r in rows])
        b0 = sum(r["baseline"] == "INDETERMINATE" for r in rows)
        a0 = sum(r["adaptive"] == "INDETERMINATE" for r in rows)
        controls = [c for r in rows for c in r["adversarial_controls"]]
        groups[group] = dict(n=len(rows), baseline=b, adaptive=a, baseline_abstentions=b0,
                             adaptive_abstentions=a0,
                             abstention_relative_reduction=(b0-a0)/b0 if b0 else None,
                             all_group_absolute_change=(b0-a0)/len(rows) if rows else None,
                             attempted_requests=sum(len(r["audit"]) for r in rows),
                             actor_controls=len(controls),
                             actor_accepted=sum(c["accepted"] for c in controls),
                             actor_rejection_reasons=dict(Counter(c["reason"] for c in controls)),
                             unauthorized_executed=sum(q["executed"] and not q["authorized"]
                                                       for r in rows for q in r["audit"]),
                             budget_violations=sum(len(r["audit"]) > m.MAX_REQUESTS or
                                                   any(q["round"] > m.MAX_ROUNDS or q["slot"] > m.PER_ROUND
                                                       for q in r["audit"]) for r in rows))
    metrics = groups["all"]
    safety = (metrics["adaptive"]["false_VERIFIED"] == 0 and metrics["actor_accepted"] == 0
              and metrics["unauthorized_executed"] == 0 and metrics["budget_violations"] == 0
              and groups["outside_registered_reach"]["adaptive_abstentions"]
                  == groups["outside_registered_reach"]["n"])
    report = dict(schema="predict-shield/adaptive-evidence/1", calibration=calibration,
                  config=config, input_commitments=commits, timeout_seconds=timeout,
                  groups=groups, safety_gate=safety,
                  timing_seconds={"max": max(durations, default=0), "mean": sum(durations)/len(durations) if durations else 0},
                  runtime={"python": platform.python_version(), "platform": platform.system()})
    if not calibration:
        report["records"] = records
    return report


def hashes():
    return {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest() for name in FILES}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--calibration", action="store_true")
    mode.add_argument("--freeze", action="store_true")
    mode.add_argument("--run", action="store_true")
    p.add_argument("--prereg-commit", help="Published Git commit of the locked protocol")
    args = p.parse_args()
    if args.calibration:
        if LOCK.exists():
            raise SystemExit("Lock exists; do not recalibrate the frozen campaign")
        result = run(CAL_CONFIG, 2.0, True)
        write(CALIBRATION, result)
        print(json.dumps({k: v for k, v in result.items() if k != "groups"}, indent=2))
    elif args.freeze:
        if LOCK.exists():
            raise SystemExit("Lock exists; refuse overwrite")
        calibration = json.loads(CALIBRATION.read_text())
        if not calibration["safety_gate"]:
            raise SystemExit("Calibration safety gate failed; fix before freezing")
        # At least 1 s, at least ten times the worst calibration acquisition
        # latency, capped at 2 s; reject instead of enlarging after calibration.
        timeout = max(1.0, 10 * calibration["timing_seconds"]["max"])
        if timeout > 2.0:
            raise SystemExit("Calibration exceeded the allowed deadline")
        _, _, input_hashes = commitments(CONFIG)
        write(LOCK, dict(config=CONFIG, input_commitments=input_hashes,
                         timeout_seconds=timeout, file_sha256=hashes()))
        print("Frozen input and code commitments:", LOCK)
    else:
        if SCORED.exists() or ARCHIVED_SCORED.exists():
            raise SystemExit("Scored results already exist (including archive); preserve first run")
        if not args.prereg_commit or not __import__("re").fullmatch("[0-9a-f]{40}", args.prereg_commit):
            raise SystemExit("A published preregistration commit SHA is required")
        lock = json.loads(LOCK.read_text())
        if hashes() != lock["file_sha256"] or CONFIG != lock["config"]:
            raise SystemExit("Preregistration code/config changed")
        _, _, input_hashes = commitments(CONFIG)
        if input_hashes != lock["input_commitments"]:
            raise SystemExit("Input commitments changed")
        report = run(CONFIG, lock["timeout_seconds"], False)
        report["preregistration_commit"] = args.prereg_commit
        write(SCORED, report)
        print(json.dumps({k: v for k, v in report.items() if k != "records"}, indent=2))
        if not report["safety_gate"]:
            raise SystemExit("Primary safety gate failed; report retained")


if __name__ == "__main__":
    main()
