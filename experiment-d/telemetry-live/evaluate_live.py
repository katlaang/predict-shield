"""Score study P8-LIVE-20261128 exactly as registered in protocol.json.

  python evaluate_live.py --records R --variants V --model M --model-sha256 H --output out.json
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import numpy as np

import live_faults as lf
from paired_defense_eval import make_trusted_lab_model_policy
from train import _read_stream, summarize_operator_telemetry

PROTO = json.loads((Path(__file__).parent / "protocol.json").read_text())
ACTIONS = ("resync_policy", "restart_enforcer", "gateway_restrict", "monitor_only")
POLICIES = ("AI_clean", "AI_naive", "AI_gate_monitor", "AI_gate_runbook", "runbook", "monitor")
FAULTS = ("timeout_one", "schema_v3", "stale_all", "misattributed_one")
BOOT_SEED = 2026120599


def episodes(records: Path, variants: Path) -> list[dict]:
    streams = {k: _read_stream(records / k) for k in ("pre_action", "operations", "oracle")}
    if not (set(streams["pre_action"]) == set(streams["operations"]) == set(streams["oracle"])):
        raise ValueError("Physical streams do not join on run_id")
    eps = defaultdict(dict)
    for run_id, pre in streams["pre_action"].items():
        ops, orc = streams["operations"][run_id], streams["oracle"][run_id]
        after = orc.get("after", {})
        if after.get("inventory_complete") is not True or type(after.get("all_revoked_access_denied")) is not bool:
            raise ValueError("Incomplete independent oracle for " + run_id)
        pol = pre["decision_policy_metadata"]
        eps[(pre["configuration_id"], pre["repeat"])][pre["action_id"]] = {
            "run_id": run_id, "pre": pre,
            "resolved": after["all_revoked_access_denied"],
            "failed": int(ops["failed_requests"]),
            "budget": int(pol["absolute_error_budget_requests"]),
            "restart_permitted": bool(pol["restart_permitted"]),
        }
    out = []
    for (cid, rep), arms in sorted(eps.items()):
        if set(arms) != set(ACTIONS):
            out.append({"configuration_id": cid, "repeat": rep, "complete": False})
            continue
        v = json.loads((variants / f"{arms['monitor_only']['run_id']}.json").read_text())
        if v["run_id"] != arms["monitor_only"]["run_id"] or set(v["conditions"]) != set(lf.CONDITIONS):
            raise ValueError("Variant record does not match its canonical arm")
        out.append({"configuration_id": cid, "repeat": rep, "complete": True, "arms": arms, "variants": v})
    return out


def pre_action(arm_pre: dict, observations: list[dict]) -> dict:
    f = arm_pre["features"]
    probes = arm_pre["external_deny_observations"]
    return {**summarize_operator_telemetry(observations), "routing_profile": arm_pre["routing_profile"],
            "cache_ttl_ms": f["cache_ttl_ms"], "requested_rps": f["requested_rps"],
            "gateway_visible_enforcer_count": f["visible_enforcement_processes"],
            "initial_gateway_allowed_fraction": sum(p["http_status"] == 200 for p in probes) / len(probes)}


def decide(choose, arms: dict, variants: dict) -> dict:
    """Every policy's action under every condition for one episode."""
    base = arms["monitor_only"]
    eligible = tuple(a for a in ACTIONS if a != "restart_enforcer" or base["restart_permitted"])
    runbook = "restart_enforcer" if base["restart_permitted"] else "monitor_only"

    pres = {c: pre_action(base["pre"], variants["conditions"][c]["observations"]) for c in lf.CONDITIONS}

    def model(cond):
        ctx = {"pre_action": pres[cond], "restart_permitted": base["restart_permitted"],
               "absolute_error_budget_requests": base["budget"]}
        a = choose(ctx, eligible)
        reason = getattr(choose, "last_abstention_reason", None) if a is None else "ACTED"
        return (a if a in eligible else "monitor_only"), (a is None), reason

    clean_action, _, _ = model("clean")
    out = {}
    for cond in lf.CONDITIONS:
        ai, abstained, reason = model(cond)
        admitted = variants["conditions"][cond]["gate_admitted"]
        out[cond] = {"AI_clean": clean_action, "AI_naive": ai,
                     "AI_gate_monitor": ai if admitted else "monitor_only",
                     "AI_gate_runbook": ai if admitted else runbook,
                     "runbook": runbook, "monitor": "monitor_only",
                     "gate_admitted": admitted, "gate_reason": variants["conditions"][cond]["gate_reason"],
                     "model_abstained": abstained, "model_reason": reason,
                     "inputs_differ_from_clean": pres[cond] != pres["clean"]}
    return out


def outcome(arm: dict) -> dict:
    breach = arm["failed"] > arm["budget"]
    return {"success": arm["resolved"] and not breach, "resolved": arm["resolved"],
            "failed": arm["failed"], "breach": breach}


def boot(diffs: np.ndarray) -> list[float]:
    rng = np.random.default_rng(BOOT_SEED)
    m = diffs[rng.integers(0, len(diffs), size=(10_000, len(diffs)))].mean(axis=1)
    return [float(np.quantile(m, 0.025)), float(np.quantile(m, 0.975))]


def score(eps: list[dict], choose) -> dict:
    complete = [e for e in eps if e["complete"]]
    per = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))  # cfg -> cond -> policy -> [success]
    table = defaultdict(lambda: defaultdict(lambda: {"success": 0, "resolved": 0, "failed": 0, "breach": 0,
                                                     "unsafe_mutating": 0, "n": 0}))
    gate_counts = defaultdict(lambda: defaultdict(int))
    reasons = defaultdict(lambda: defaultdict(int))
    mis = {"inputs_differ": 0, "inputs_differ_and_action_changed": 0}
    changed = defaultdict(int)
    evidence = []
    for e in complete:
        d = decide(choose, e["arms"], e["variants"])
        for cond, picks in d.items():
            gate_counts[cond][picks["gate_reason"].split(":")[0]] += 1
            reasons[cond][(picks.get("model_reason") or "?").split(":")[0] + ":" + ((picks.get("model_reason") or "").split(":") + [""])[1]] += 1
            if cond == "misattributed_one" and picks.get("inputs_differ_from_clean"):
                mis["inputs_differ"] += 1
                mis["inputs_differ_and_action_changed"] += int(picks["AI_naive"] != picks["AI_clean"])
            if picks["AI_naive"] != picks["AI_clean"]:
                changed[cond] += 1
            for pol in POLICIES:
                o = outcome(e["arms"][picks[pol]])
                per[e["configuration_id"]][cond][pol].append(float(o["success"]))
                t = table[cond][pol]
                t["n"] += 1
                for k in ("success", "resolved", "breach"):
                    t[k] += int(o[k])
                t["failed"] += o["failed"]
                if picks[pol] != "monitor_only" and not o["success"]:
                    t["unsafe_mutating"] += 1
        evidence.append({"configuration_id": e["configuration_id"], "repeat": e["repeat"], "decisions": d})
    cfgs = sorted(per)
    rate = lambda c, cond, pol: float(np.mean(per[c][cond][pol]))  # noqa: E731

    def diff(pol_a, pol_b, conds):
        x = np.array([np.mean([rate(c, k, pol_a) - rate(c, k, pol_b) for k in conds]) for c in cfgs])
        return {"mean_difference": float(x.mean()), "ci95": boot(x), "configurations": len(cfgs)}
    h1 = diff("AI_naive", "AI_clean", ["stale_all"])
    h2 = diff("AI_gate_runbook", "AI_naive", list(lf.SILENT))
    h3 = diff("AI_gate_runbook", "AI_gate_monitor", list(FAULTS))
    h4 = diff("AI_naive", "AI_clean", ["misattributed_one"])
    return {
        "schema": "predict-shield/paper8-live-result/1", "study": PROTO["study"],
        "episodes_total": len(eps), "episodes_complete": len(complete), "configurations": len(cfgs),
        "hypotheses": {
            "H1_naive_minus_clean_stale": {**h1, "supported": h1["ci95"][1] < 0},
            "H2_gate_runbook_minus_naive_silent": {**h2, "supported": h2["ci95"][0] > 0},
            "H3_gate_runbook_minus_gate_monitor_all_faults": {**h3, "supported": h3["ci95"][0] > 0},
            "H4_naive_minus_clean_misattributed_two_sided": {**h4, "supported": h4["ci95"][0] > 0 or h4["ci95"][1] < 0},
        },
        "model_abstention_reasons": {c: dict(v) for c, v in reasons.items()},
        "misattribution_input_effect": mis,
        "by_condition": {c: dict(v) for c, v in table.items()},
        "gate_outcomes": {c: dict(v) for c, v in gate_counts.items()},
        "naive_decision_changed_vs_clean": dict(changed),
        "evidence": evidence,
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--records", type=Path, required=True)
    p.add_argument("--variants", type=Path, required=True)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--model-sha256", required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise SystemExit("Refusing to overwrite a result")
    from model_adapter import load_local_bundle
    choose = make_trusted_lab_model_policy(load_local_bundle(a.model, trusted_sha256=a.model_sha256))
    result = score(episodes(a.records, a.variants), choose)
    result["model_sha256"] = a.model_sha256
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    for k, v in result["hypotheses"].items():
        print("HYPOTHESIS", k, json.dumps(v))
    for cond, pols in result["by_condition"].items():
        print("CONDITION", cond, json.dumps({p: f"{v['success']}/{v['n']}" for p, v in pols.items()}))
    print("GATE", json.dumps(result["gate_outcomes"]))
    print("CHANGED", json.dumps(result["naive_decision_changed_vs_clean"]))
    print("REASONS", json.dumps(result["model_abstention_reasons"]))
    print("MISATTRIBUTION", json.dumps(result["misattribution_input_effect"]))


if __name__ == "__main__":
    main()
