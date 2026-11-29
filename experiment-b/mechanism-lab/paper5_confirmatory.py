"""Prospective Paper 5 verifier comparison in the disposable four-JVM mechanism lab.

The original 1,200-trial preregistration is never altered.
All four policies are fixed before this new campaign is executed.
The new direct-node verifier uses separate active HTTP probes, never the oracle API.
"""
import argparse
import hashlib
import json
import os
from collections import Counter
from pathlib import Path

from plan import create_plan
from pilot import ENFORCERS, request, run_case, wait_ready, oracle_snapshot
from verifier_scoring import dual_verdict, telemetry_reading

POLICIES = ("gateway_only", "scope_aware", "scope_plus_telemetry", "all_node_direct")


def registered_plan():
    configurations, trials = create_plan(version="v3.1", seed=20261121)
    selected, counts = [], Counter()
    for config in configurations:
        group = (config["fault_mode"], config["gateway_includes_hidden"])
        if counts[group] < 2:
            selected.append(config)
            counts[group] += 1
    wanted = {(fault, visible) for fault in ("loss", "consumer_paused", "delay")
              for visible in (True, False)}
    if set(counts) != wanted or len(selected) != 12:
        raise ValueError("Registered six-stratum selection cannot be satisfied")
    chosen = {x["configuration_id"] for x in selected}
    runs = [t for t in trials if t["configuration_id"] in chosen and t["repeat"] < 2]
    if len(runs) != 96:
        raise ValueError("Expected 12 configurations x 2 repeats x 4 actions")
    protocol = {
        "schema": "paper5/direct-verification-experiment/1",
        "design": "first two configs in each fault x routing stratum; first two paired repeats; four actions",
        "configurations": selected, "trials": runs,
        "policies": list(POLICIES), "labels": "fresh independent oracle snapshot",
        "source": "new physically executed action replays; do not mix with original campaign",
        "limitations": "single-host topology; direct verifier and oracle probe same nodes non-atomically"
    }
    encoded = json.dumps(protocol, sort_keys=True, separators=(",", ":")).encode()
    return protocol, hashlib.sha256(encoded).hexdigest()


def gateway_only(probes):
    codes = [p.get("http_status") for p in probes]
    if not codes or any(c not in (200, 403) for c in codes):
        return "INDETERMINATE"
    return "NOT VERIFIED" if 200 in codes else "VERIFIED"


def direct_verifier():
    """Independent active measurement; no oracle client, token, or oracle state."""
    status, _, _ = request("authority", "/healthz")
    observations = []
    for name in ENFORCERS:
        for i in range(2):
            code, response, latency = request(name, "/protected")
            observations.append({"node": name, "probe": i, "http_status": code,
                                 "response": response, "latency_ms": latency})
    if status != 200:
        return "INDETERMINATE", observations
    per_node = [[p["http_status"] for p in observations if p["node"] == node]
                for node in ENFORCERS]
    if any(len(s) != 2 or any(v not in (200, 403) for v in s)
           or s[0] != s[1] for s in per_node):
        return "INDETERMINATE", observations
    return ("NOT VERIFIED" if any(s[0] == 200 for s in per_node)
            else "VERIFIED"), observations


def summarize(rows):
    result = {}
    for policy in POLICIES:
        c = Counter()
        for row in rows:
            v = row["verdicts"][policy]
            truth = row["oracle_denied"]
            c["trials"] += 1
            if v == "INDETERMINATE":
                c["abstain"] += 1
            else:
                c["determinate"] += 1
                if v == "VERIFIED" and not truth:
                    c["false_verified"] += 1
                if v == "NOT VERIFIED" and truth:
                    c["false_not_verified"] += 1
        result[policy] = dict(c)
        result[policy]["coverage"] = c["determinate"] / len(rows)
    return result


def run(out):
    credentials = [os.environ.get(n) for n in
                   ("LAB_CONTROL_TOKEN", "LAB_ORACLE_TOKEN", "LAB_INTERNAL_TOKEN")]
    if not all(credentials) or len(set(credentials)) != 3:
        raise RuntimeError("Three distinct disposable lab tokens required")
    protocol, digest = registered_plan()
    out.mkdir(parents=True, exist_ok=True)
    lock = out / "protocol.sha256"
    if lock.exists() and lock.read_text().strip() != digest:
        raise RuntimeError("Protocol hash mismatch")
    if not lock.exists():
        lock.write_text(digest + "\n")
    if not (out / "protocol.json").exists():
        (out / "protocol.json").write_text(json.dumps(protocol, indent=2) + "\n")
    wait_ready()
    configs = {c["configuration_id"]: c for c in protocol["configurations"]}
    for trial in protocol["trials"]:
        path = out / (trial["run_id"] + ".json")
        if path.exists():
            raise RuntimeError("Refusing to overwrite already observed run " + trial["run_id"])
        cfg = configs[trial["configuration_id"]]
        observed = run_case(
            trial["action_id"], credentials[0], credentials[1],
            ttl_ms=cfg["cache_ttl_ms"], rps=cfg["requested_rps"],
            fault_mode=cfg["fault_mode"], fault_target=cfg["fault_target"],
            delay_ms=cfg["event_delay_ms"],
            duration_seconds=cfg["measurement_seconds"],
            gateway_includes_hidden=cfg["gateway_includes_hidden"],
            routing_profile=cfg["routing_profile"],
            complexity_stratum=cfg["complexity_stratum"],
            node_service_latency_ms=tuple(cfg["node_service_latency_ms"]))
        after = observed["after"]
        direct, probes = direct_verifier()
        # Fresh evaluation label is collected AFTER the independent direct probe;
        # no oracle state flows into any of the four policies.
        oracle = oracle_snapshot(credentials[1])
        if not isinstance(oracle.get("all_revoked_access_denied"), bool):
            raise RuntimeError("Missing independent oracle ground truth")
        scope = after["verifier_scope"]["status"]
        dual = dual_verdict(scope, telemetry_reading(after.get("operator_telemetry")))[0]
        row = {
            "run_id": trial["run_id"], "configuration_id": trial["configuration_id"],
            "repeat": trial["repeat"], "action": trial["action_id"],
            "fault_mode": cfg["fault_mode"], "gateway_includes_hidden": cfg["gateway_includes_hidden"],
            "protocol_sha256": digest, "oracle_denied": oracle["all_revoked_access_denied"],
            "verdicts": {
                "gateway_only": gateway_only(after["verifier_gateway_probes"]),
                "scope_aware": scope,
                "scope_plus_telemetry": "INDETERMINATE" if dual == "ABSTAIN" else dual,
                "all_node_direct": direct,
            },
            "gateway_probes": after["verifier_gateway_probes"],
            "direct_probes": probes, "oracle_snapshot": oracle,
            "limitations": "post-action verifier and oracle snapshots are sequential, not atomic",
        }
        with path.open("x") as fp:
            json.dump(row, fp, sort_keys=True, indent=2)
    rows = [json.loads((out / (t["run_id"] + ".json")).read_text())
            for t in protocol["trials"]]
    report = {"schema": "paper5/confirmatory-result/1", "protocol_sha256": digest,
              "physical_trials": len(rows), "comparisons": summarize(rows)}
    (out / "summary.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--execute-lab", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.execute_lab:
        parser.error("Physical trial execution requires --execute-lab")
    print(json.dumps(run(args.output), indent=2))
