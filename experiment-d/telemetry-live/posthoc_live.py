"""Post-hoc, read-only analyses of both Paper 8 studies. Not registered; changes no result.

1. Tolerant gate: admit a collection with at most one missing node if every present node is
   valid, distinct and fresh. Scored with monitor and runbook fallbacks.
2. Budget-aware fallback: after a gate rejection, restart only if authorized AND the selector's
   own disruption model, given only non-telemetry inputs (telemetry features set to the midpoint of
   their training range), predicts failed requests plus the calibrated radius within the allowance;
   otherwise monitor.
3. Hindsight ceiling: episodes in which at least one authorized action succeeded.
4. Breakdown by fault class (persistent / self-healing) and restart authorization.
5. Decision transitions of the ungated selector, clean -> each fault.

  python posthoc_live.py --records R --variants V --model M --model-sha256 H --plan-seed S --output out.json
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

import evaluate_live as ev
import live_faults as lf
from model_adapter import load_local_bundle
from paired_defense_eval import make_trusted_lab_model_policy
from plan import create_plan
from train import ACTIONS as TRAIN_ACTIONS, to_features

POLICIES = ("AI_clean", "AI_naive", "AI_gate_monitor", "AI_gate_runbook", "AI_tolerant_monitor",
            "AI_tolerant_runbook", "AI_gate_budgetaware", "runbook", "monitor")


def tolerant_gate(cond: dict, window) -> bool:
    raw = cond["raw"]
    present = [r for r in raw if lf.validate(r["node"], r["http_status"], r["payload"])]
    if len(raw) != 4 or len(present) < 3:
        return False
    if len({r["payload"]["instance"] for r in present}) != len(present):
        return False
    start, end = window if window else (cond["request_start_epoch_ms"], cond["request_end_epoch_ms"])
    return all(type(r["payload"].get("observed_at_epoch_ms")) is int
               and start - lf.SKEW_MS <= r["payload"]["observed_at_epoch_ms"] <= end + lf.SKEW_MS for r in present)


def budget_aware(bundle: dict, pre: dict, budget: int, restart_permitted: bool) -> str:
    if not restart_permitted:
        return "monitor_only"
    bounds = bundle["numeric_feature_bounds"]
    neutral = dict(pre)
    for k, (lo, hi) in bounds.items():
        if k.startswith("operator_"):
            neutral[k] = (lo + hi) / 2
    vec = [to_features({"pre_action": neutral, "action": "restart_enforcer"})]
    failures = max(0.0, float(bundle["models"]["label_absolute_failed_requests"].predict(vec)[0]))
    radius = bundle["radii"]["label_absolute_failed_requests"]
    return "restart_enforcer" if failures + radius <= budget else "monitor_only"


REJECTING = ("timeout_one", "schema_v3", "stale_all")


def intervals(per: dict) -> dict:
    """Descriptive, exploratory: configuration-level means with the registered bootstrap (same seed)."""
    import numpy as np
    cfgs = sorted(per)

    def rate(c, cond, pol, m):
        return float(np.mean(per[c][cond][pol][m]))

    def level(cond, pol, m):
        x = np.array([rate(c, cond, pol, m) for c in cfgs])
        return {"mean": float(x.mean()), "ci95": ev.boot(x)}

    def diff(pa, pb, conds, m="success"):
        x = np.array([np.mean([rate(c, k, pa, m) - rate(c, k, pb, m) for k in conds]) for c in cfgs])
        return {"mean_difference": float(x.mean()), "ci95": ev.boot(x), "configurations": len(cfgs)}
    out = {"note": "post hoc, exploratory, descriptive; configuration bootstrap, seed %d" % ev.BOOT_SEED,
           "decision_change_rate": {k: level(k, "_decision", "changed") for k in lf.CONDITIONS if k != "clean"},
           "naive_minus_clean_success": {k: diff("AI_naive", "AI_clean", [k]) for k in lf.CONDITIONS if k != "clean"},
           "contrasts": {
               "tolerant_monitor_minus_gate_monitor_timeout": diff("AI_tolerant_monitor", "AI_gate_monitor", ["timeout_one"]),
               "tolerant_monitor_minus_gate_monitor_clean": diff("AI_tolerant_monitor", "AI_gate_monitor", ["clean"]),
               "budgetaware_minus_gate_monitor_rejecting": diff("AI_gate_budgetaware", "AI_gate_monitor", list(REJECTING)),
               "budgetaware_minus_gate_runbook_rejecting": diff("AI_gate_budgetaware", "AI_gate_runbook", list(REJECTING)),
               "budgetaware_minus_gate_runbook_rejecting_breach": diff("AI_gate_budgetaware", "AI_gate_runbook", list(REJECTING), "breach"),
               "ai_clean_minus_runbook_clean": diff("AI_clean", "runbook", ["clean"]),
               "ai_clean_minus_runbook_clean_breach": diff("AI_clean", "runbook", ["clean"], "breach"),
           }}
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--records", type=Path, required=True)
    p.add_argument("--variants", type=Path, required=True)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--model-sha256", required=True)
    p.add_argument("--plan-seed", type=int, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--intervals", type=Path, default=None, help="also write configuration-clustered descriptive intervals")
    a = p.parse_args()
    bundle = load_local_bundle(a.model, trusted_sha256=a.model_sha256)
    choose = make_trusted_lab_model_policy(bundle)
    configs = {c["configuration_id"]: c for c in create_plan(seed=a.plan_seed, version="v3.1")[0]}
    eps = [e for e in ev.episodes(a.records, a.variants) if e["complete"]]
    succ = defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: {"success": 0, "breach": 0, "failed": 0, "n": 0})))
    strata = defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: {"success": 0, "n": 0})))
    transitions = defaultdict(Counter)
    ceiling = Counter()
    per = defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: defaultdict(list))))  # cfg->cond->pol->metric->[x]
    for e in eps:
        arms = e["arms"]
        cfg = configs[e["configuration_id"]]
        cls = cfg["control_class"]
        auth = "restart_authorized" if arms["monitor_only"]["restart_permitted"] else "restart_not_authorized"
        eligible = [x for x in ev.ACTIONS if x != "restart_enforcer" or arms["monitor_only"]["restart_permitted"]]
        any_ok = any(ev.outcome(arms[x])["success"] for x in eligible)
        ceiling["episodes"] += 1
        ceiling["some_authorized_action_succeeds"] += int(any_ok)
        ceiling[f"{cls}:episodes"] += 1
        ceiling[f"{cls}:some_authorized_action_succeeds"] += int(any_ok)
        d = ev.decide(choose, arms, e["variants"])
        window = (e["variants"].get("snapshot") or {}).get("window")
        base = arms["monitor_only"]
        runbook = "restart_enforcer" if base["restart_permitted"] else "monitor_only"
        for cond in lf.CONDITIONS:
            picks = dict(d[cond])
            tol = tolerant_gate(e["variants"]["conditions"][cond], window)
            picks["AI_tolerant_monitor"] = picks["AI_naive"] if tol else "monitor_only"
            picks["AI_tolerant_runbook"] = picks["AI_naive"] if tol else runbook
            pre = ev.pre_action(base["pre"], e["variants"]["conditions"][cond]["observations"])
            picks["AI_gate_budgetaware"] = (picks["AI_naive"] if picks["gate_admitted"]
                                           else budget_aware(bundle, pre, base["budget"], base["restart_permitted"]))
            transitions[cond][f"{picks['AI_clean']}->{picks['AI_naive']}"] += 1
            per[e["configuration_id"]][cond]["_decision"]["changed"].append(float(picks["AI_naive"] != picks["AI_clean"]))
            for pol in POLICIES:
                o = ev.outcome(arms[picks[pol]])
                t = succ[cond][pol]["all"]
                t["n"] += 1; t["success"] += int(o["success"]); t["breach"] += int(o["breach"]); t["failed"] += o["failed"]
                for m in ("success", "breach"):
                    per[e["configuration_id"]][cond][pol][m].append(float(o[m]))
                for key in (cls, auth):
                    s = strata[cond][pol][key]
                    s["n"] += 1; s["success"] += int(o["success"])
            succ[cond]["_tolerant_gate_admitted"]["all"]["n"] += 1
            succ[cond]["_tolerant_gate_admitted"]["all"]["success"] += int(tol)
    out = {"note": "post hoc, read-only, not registered", "episodes": len(eps),
           "outcomes": {c: {p: v["all"] for p, v in d.items()} for c, d in succ.items()},
           "strata": {c: {p: dict(v) for p, v in d.items()} for c, d in strata.items()},
           "transitions": {c: dict(v) for c, v in transitions.items()},
           "hindsight_ceiling": dict(ceiling)}
    if a.intervals:
        a.intervals.write_text(json.dumps(intervals(per), indent=1, sort_keys=True) + "\n")
        print("INTERVALS", a.intervals.read_text())
        return
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    for c, d in out["outcomes"].items():
        print("OUT", c, json.dumps({p: (v["success"], v["breach"], v["failed"]) for p, v in d.items()}))
    print("CEILING", json.dumps(out["hindsight_ceiling"]))
    for c, d in out["transitions"].items():
        print("TRANS", c, json.dumps(d))
    for c in ("clean", "stale_all"):
        print("STRATA", c, json.dumps({p: {k: f"{v['success']}/{v['n']}" for k, v in s.items()} for p, s in out["strata"][c].items()}))


if __name__ == "__main__":
    main()
