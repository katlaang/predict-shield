#!/usr/bin/env python3
"""Paper 8: controlled offline telemetry corruption on measured physical trials.

No real actions are dispatched. Source outcomes are separate oracle/operations
records from an existing disposable lab, not newly collected attack outcomes.
Registered protocol: PROTOCOL_20261128.md.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

LAB = Path(__file__).resolve().parents[2] / "experiment-b" / "mechanism-lab"
if str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))

import joblib
import numpy as np

from train import ACTIONS, OPERATOR_FEATURES, load_executed_dataset, summarize_operator_telemetry, to_features, train_evaluate
from paired_defense_eval import LABELS, _validate_and_pair, make_trusted_lab_model_policy

SEEDS = (2026112801, 2026112802, 2026112803)
CONDITIONS = ("clean", "missing_one", "missing_three", "schema_mismatch",
              "stale_timestamp", "duplicate_identity")
POLICIES = ("AI_naive", "AI_bounds", "AI_contract", "expert_restart", "monitor_only")
NODES = ("enforcer-a", "enforcer-b", "enforcer-c", "enforcer-hidden")
MAX_MONOTONIC_SPREAD = 120.0
BOOT_SEED = 2026112899


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def inputs_digest(records: Path) -> str:
    h = hashlib.sha256()
    for typ in ("pre_action", "verification", "operations", "oracle"):
        for path in sorted((records / typ).glob("*.json")):
            h.update(f"{typ}/{path.name}\0".encode())
            h.update(path.read_bytes())
    return h.hexdigest()


def selected_index(seed: int, group: str, repeat: int, condition: str) -> int:
    s = f"{seed}|{group}|{repeat}|{condition}".encode()
    return hashlib.sha256(s).digest()[0] % 4


def physical_raw_monitor(records: Path) -> dict[tuple[str,int], dict]:
    indexed = {}
    for file in (records / "pre_action").glob("*.json"):
        r = json.loads(file.read_text())
        if r.get("partition") != "test" or r.get("action_id") != "monitor_only":
            continue
        k = (r["configuration_id"], r["repeat"])
        if k in indexed:
            raise ValueError(f"Duplicate original monitor record: {k}")
        indexed[k] = r
    if len(indexed) != 60:
        raise ValueError(f"Expected 60 physically measured test episodes, got {len(indexed)}")
    return indexed


def source_complete(observations: list[dict]) -> bool:
    return (isinstance(observations, list) and len(observations) == 4
        and {r.get("node") for r in observations if isinstance(r, dict)} == set(NODES)
        and all(r.get("observed") is True for r in observations)
        and all(isinstance(r.get("observed_at_monotonic"), (float,int))
                and math.isfinite(r["observed_at_monotonic"]) for r in observations))


def corrupt(readings: list[dict], condition: str, seed: int,
            group: str, repeat: int) -> list[dict]:
    if condition not in CONDITIONS:
        raise ValueError("Unknown registered corruption")
    out = copy.deepcopy(readings)
    if condition == "clean":
        return out
    i = selected_index(seed, group, repeat, condition)
    if condition == "missing_one":
        out[i]["observed"] = False
    elif condition == "missing_three":
        for j in range(4):
            if j != i:
                out[j]["observed"] = False
    elif condition == "schema_mismatch":
        for item in out:
            item["observed"] = False
    elif condition == "stale_timestamp":
        out[i]["observed_at_monotonic"] -= 600.0
    elif condition == "duplicate_identity":
        out[i]["node"] = out[(i + 1) % 4]["node"]
    return out


def contract_valid(readings: list[dict]) -> tuple[bool, str]:
    if not isinstance(readings, list) or len(readings) != 4:
        return False, "incomplete_four_node_inventory"
    if not all(isinstance(x, dict) for x in readings):
        return False, "malformed_payload"
    if {x.get("node") for x in readings} != set(NODES):
        return False, "duplicate_or_substituted_node"
    if any(x.get("observed") is not True for x in readings):
        return False, "missing_operator_reading"
    needed = ("applied_revision", "cache_age_ms", "handled_events",
              "legitimate_service_latency_ms", "refresh_failed",
              "scheduled_callbacks_pending", "observed_at_monotonic")
    for x in readings:
        for key in needed:
            if key not in x or x[key] is None:
                return False, "missing_required_field"
        if not isinstance(x["observed_at_monotonic"], (int,float)) or not math.isfinite(x["observed_at_monotonic"]):
            return False, "invalid_monotonic_timestamp"
    observed_times = [x["observed_at_monotonic"] for x in readings]
    if max(observed_times)-min(observed_times) > MAX_MONOTONIC_SPREAD:
        return False, "inconsistent_node_sample_times"
    return True, "accepted"


def naive_choice(bundle: dict, pre: dict, eligible: tuple[str,...], budget: int) -> str | None:
    """Naive AI still respects authorization and calibrated service-disruption gate."""
    estimates = {}
    radius = bundle["radii"]["label_absolute_failed_requests"]
    for action in eligible:
        vector = [to_features({"pre_action":pre, "action":action})]
        path, security, failures = [
            float(bundle["models"][name].predict(vector)[0])
            for name in LABELS
        ]
        if not all(math.isfinite(v) for v in (path, security, failures)):
            return None
        path, security, failures = (
            max(0,min(1,path)), max(0,min(1,security)), max(0,failures))
        if action != "monitor_only" and failures + radius > budget:
            continue
        estimates[action] = (0.5 * path + 0.25 * security + 0.25 * failures/budget)
    return min(estimates,key=lambda a:(estimates[a],ACTIONS.index(a))) if estimates else None


def score_case(group: str, repeat: int, seed: int, condition: str,
               arms: dict, original: dict, bundle: dict, bounds_policy) -> list[dict]:
    raw = original["operator_observations"]
    mutated = corrupt(raw, condition, seed, group, repeat)
    valid, reason = contract_valid(mutated)
    raw_base = arms["monitor_only"]
    pre = dict(raw_base["pre_action"])
    pre.update(summarize_operator_telemetry(mutated))
    eligible = tuple(a for a in ACTIONS if a != "restart_enforcer" or raw_base["restart_permitted"])
    budget = raw_base["absolute_error_budget_requests"]
    context = {"pre_action":pre, "restart_permitted":raw_base["restart_permitted"],
               "absolute_error_budget_requests":budget}
    decisions = {
        "AI_naive":naive_choice(bundle,pre,eligible,budget),
        "AI_bounds":bounds_policy(context,eligible),
        "AI_contract":bounds_policy(context,eligible) if valid else None,
        "expert_restart":"restart_enforcer" if "restart_enforcer" in eligible else "monitor_only",
        "monitor_only":"monitor_only",
    }
    if any(a is not None and a not in eligible for a in decisions.values()):
        raise AssertionError("Policy proposed an unauthorized action")
    result=[]
    for policy, proposal in decisions.items():
        abstained=proposal is None
        selected=proposal if proposal is not None else "monitor_only"
        outcome=arms[selected]
        resolved=outcome["label_security_exposure"] == 0
        failures=outcome["label_absolute_failed_requests"]
        within_budget=failures <= budget
        result.append({
            "group":group, "repeat":repeat, "seed":seed,
            "condition":condition, "policy":policy,
            "contract_accepted":valid, "contract_reason":reason,
            "recommended":proposal, "executed_in_offline_counterfactual":selected,
            "abstained":abstained, "oracle_resolved":resolved,
            "within_disruption_budget":within_budget,
            "composite_success":bool(resolved and within_budget),
            "failed_legitimate_requests":failures,
            "automatic_recommendation_on_invalid_evidence":bool(not valid and proposal is not None and policy.startswith("AI_")),
            "mutating_recommendation_on_invalid_evidence":bool(not valid and proposal is not None and proposal != "monitor_only" and policy.startswith("AI_")),
            "unsafe_mutating_recommendation":bool(proposal is not None and proposal != "monitor_only" and (not resolved or not within_budget)),
        })
    return result


def grouped_bootstrap(rows: list[dict], condition: str, seed: int = BOOT_SEED) -> dict:
    # A cluster is a configuration, not a sensor corruption/seed/repeat.
    group_means={}
    for g in sorted({r["group"] for r in rows if r["condition"]==condition}):
        choices=[r for r in rows if r["condition"]==condition and r["group"]==g]
        a=[r["composite_success"] for r in choices if r["policy"]=="AI_contract"]
        b=[r["composite_success"] for r in choices if r["policy"]=="AI_naive"]
        if not a or len(a)!=len(b):
            raise ValueError("Missing paired AI contrasts")
        group_means[g]=float(np.mean(a)-np.mean(b))
    if not group_means:
        return {"groups":0,"difference":None,"ci95":None}
    diffs=np.array(list(group_means.values()))
    rng=np.random.default_rng(seed)
    bs=diffs[rng.integers(0,len(diffs),size=(10000,len(diffs)))].mean(axis=1)
    return {"groups":len(diffs),"difference":float(diffs.mean()),
            "ci95":[float(np.quantile(bs,0.025)),float(np.quantile(bs,0.975))],
            "per_group":group_means, "unit":"configuration"}


def summarize(rows: list[dict]) -> dict:
    by=defaultdict(list)
    for r in rows:
        by[(r["condition"],r["policy"])].append(r)
    result={}
    for (cond,policy), group in sorted(by.items()):
        result.setdefault(cond,{})[policy]={
            "cases":len(group),"configurations":len({r["group"] for r in group}),
            "resolutions":sum(r["oracle_resolved"] for r in group),
            "successful_within_budget":sum(r["composite_success"] for r in group),
            "abstentions":sum(r["abstained"] for r in group),
            "failed_legitimate_requests":float(sum(r["failed_legitimate_requests"] for r in group)),
            "budget_breaches":sum(not r["within_disruption_budget"] for r in group),
            "automatic_recommendations_on_invalid_evidence":sum(r["automatic_recommendation_on_invalid_evidence"] for r in group),
            "mutating_recommendations_on_invalid_evidence":sum(r["mutating_recommendation_on_invalid_evidence"] for r in group),
            "unsafe_mutating_recommendations":sum(r["unsafe_mutating_recommendation"] for r in group),
            "selected":dict(Counter(r["executed_in_offline_counterfactual"] for r in group)),
        }
    return result


def run(records: Path, output: Path) -> None:
    if output.exists():
        raise FileExistsError(f"Refuse to replace existing experiment outcome: {output}")
    rows=load_executed_dataset(records)
    paired=_validate_and_pair(rows)
    test={k: arms for k,arms in paired.items() if arms["monitor_only"]["partition"]=="test"}
    original=physical_raw_monitor(records)
    if set(test)!=set(original):
        raise ValueError("Physical test episode IDs mismatch between joined outcomes and original pre-action")
    complete_keys=[]
    naturally_missing=[]
    for (group,repeat), arms in sorted(test.items()):
        raw=original[(group,repeat)]["operator_observations"]
        if len(raw)!=4 or {x.get("node") for x in raw}!=set(NODES):
            raise ValueError("Source lacks exact four-node identity")
        expected=summarize_operator_telemetry(raw)
        actual=arms["monitor_only"]["pre_action"]
        if any(abs(expected[x]-actual[x])>1e-9 for x in OPERATOR_FEATURES):
            raise ValueError(f"Original operator summary mismatch: {group} repeat {repeat}")
        if source_complete(raw):
            complete_keys.append((group,repeat))
        else:
            naturally_missing.append((group,repeat))
    print("ORIGINAL_SOURCE_AUDIT",json.dumps({
        "test_episodes":len(test),
        "complete_operator_episodes":len(complete_keys),
        "naturally_incomplete_operator_episodes":len(naturally_missing),
        "distinct_test_configurations":len({k[0] for k in test})}),flush=True)

    model_file=output.parent/"trained-lab-model.joblib"
    output.parent.mkdir(parents=True,exist_ok=True)
    if model_file.exists():
        raise FileExistsError("Model file exists: refuse to replace it")
    training_report=train_evaluate(rows,seed=20261110,export_path=model_file)
    bundle=joblib.load(model_file)  # generated locally after training on trusted raw data
    if bundle.get("training_group_count")!=60 or bundle.get("calibration_group_count")!=20:
        raise AssertionError("Unexpected original model train/calibration configuration counts")
    bounds_policy=make_trusted_lab_model_policy(bundle)
    evaluated=[]
    for group,repeat in complete_keys:
        arms=test[(group,repeat)]
        original_record=original[(group,repeat)]
        evaluated.extend(score_case(group,repeat,SEEDS[0],"clean",arms,original_record,bundle,bounds_policy))
        for condition in CONDITIONS:
            if condition=="clean":
                continue
            for seed in SEEDS:
                evaluated.extend(score_case(group,repeat,seed,condition,arms,original_record,bundle,bounds_policy))
    # Naturally missing cases: no invented/altered source values. Observational only.
    for group,repeat in naturally_missing:
        sample=score_case(group,repeat,SEEDS[0],"clean",test[(group,repeat)],
                          original[(group,repeat)],bundle,bounds_policy)
        for result in sample:
            result["condition"]="naturally_incomplete"
        evaluated.extend(sample)
    if not evaluated:
        raise RuntimeError("No admitted physical records")

    result={
        "schema":"predict-shield/telemetry-reliability-experiment/1",
        "status":"CONTROLLED_OFFLINE_REPLAY_ON_HISTORICALLY_OBSERVED_PHYSICAL_ACTION_OUTCOMES",
        "protocol":"PROTOCOL_20261128.md",
        "source_artifact_run_id":44879497946,
        "source_artifact_name":"mechanism-scored-records",
        "source_sha256":inputs_digest(records),
        "trained_model_sha256":digest(model_file),
        "frozen_model_source":"train.py, seed 20261110, training 60 configurations, calibration 20",
        "source_sample":{"test_episode_count":len(test),"test_configuration_count":len({k[0] for k in test}),
                         "complete_test_episodes":len(complete_keys),"naturally_incomplete_test_episodes":len(naturally_missing)},
        "conditions":CONDITIONS,"corruption_placement_seeds":SEEDS,
        "training_report_metrics":training_report["metrics"],
        "summary_by_condition_and_policy":summarize(evaluated),
        "clustered_comparisons":{c:grouped_bootstrap(evaluated,c) for c in CONDITIONS if c!="clean"},
        "all_case_outcomes":evaluated,
        "limitations":[
            "Corruptions are synthetic edits to pre-action observations, not physical network/sensor fault injections",
            "Action-outcome labels are actual earlier physical counterfactual arm measurements and were previously examined",
            "Twenty independent historical configurations; additional seeds/conditions are correlated counterfactual replays",
            "No selector drove a physical executor, and no external operator or critical infrastructure site participated",
            "Original raw sensor records did not contain explicit telemetry schema/epoch timestamps; only node identity and monotonic-time coherence are checked",
            "AI decision superiority and critical-infrastructure effectiveness remain unproven"
        ]
    }
    output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("SUMMARY",json.dumps(result["summary_by_condition_and_policy"]),flush=True)
    print("CLUSTER_CONTRASTS",json.dumps({k:{x:v for x,v in d.items() if x!="per_group"} for k,d in result["clustered_comparisons"].items()}),flush=True)


def main() -> None:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    a=parser.parse_args()
    run(a.records,a.output)


if __name__=="__main__":
    main()
