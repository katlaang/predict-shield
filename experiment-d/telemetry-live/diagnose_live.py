"""Post-hoc, read-only: why did the frozen model abstain under each condition?

Re-runs the registered decision on the saved variants and records the model's own
abstention reason and the feature values involved. Changes no result.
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


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--records", type=Path, required=True)
    p.add_argument("--variants", type=Path, required=True)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--model-sha256", required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    bundle = load_local_bundle(a.model, trusted_sha256=a.model_sha256)
    choose = make_trusted_lab_model_policy(bundle)
    bounds = bundle["numeric_feature_bounds"]
    reasons = defaultdict(Counter)
    values = defaultdict(lambda: defaultdict(list))
    for e in ev.episodes(a.records, a.variants):
        if not e["complete"]:
            continue
        base = e["arms"]["monitor_only"]
        eligible = tuple(x for x in ev.ACTIONS if x != "restart_enforcer" or base["restart_permitted"])
        for cond in lf.CONDITIONS:
            pre = ev.pre_action(base["pre"], e["variants"]["conditions"][cond]["observations"])
            got = choose({"pre_action": pre, "restart_permitted": base["restart_permitted"],
                          "absolute_error_budget_requests": base["budget"]}, eligible)
            reasons[cond][getattr(choose, "last_abstention_reason", None) if got is None else "ACTED"] += 1
            for k, v in pre.items():
                if k != "routing_profile":
                    values[cond][k].append(v)
    summary = {c: {k: [min(v), max(v)] for k, v in d.items()} for c, d in values.items()}
    out = {"note": "post hoc diagnostic; not registered", "abstention_reasons": {c: dict(v) for c, v in reasons.items()},
           "feature_ranges_by_condition": summary, "training_bounds": {k: list(v) for k, v in bounds.items()}}
    a.output.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print("REASONS", json.dumps(out["abstention_reasons"]))
    for k, b in bounds.items():
        print("FEATURE", k, "train", b, {c: summary[c].get(k) for c in summary})


if __name__ == "__main__":
    main()
