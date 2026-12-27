"""Retrospective graph exposure calibration for the Stage 6C port fixture."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from statistics import mean

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PORT = ROOT / "experiment-b" / "port-selector"
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(PORT))

from predict_shield.dependency_graph import build_dependency_graph, reachable_service_dependents
import selector as port  # Existing retrospective study

SERVICES = ("cranes", "tanks")
TARGET_SERVICE = {"plc": "tanks", "cranes": "cranes"}


def fixture_graph():
    """Explicit two-service fixture assumption, not discovered plant topology."""
    return build_dependency_graph({
        "schema": "predict-shield/asset-discovery-report/1",
        "assets": [
            {"asset_id": "fixture-" + s, "image_id": "fixture-image-" + s,
             "container_id": s, "service": s} for s in SERVICES
        ],
        "reconciliation": {"matched": list(SERVICES)},
    }, service_dependencies=[])


def exposed_services(graph, roots):
    """Include each explicitly affected service and its declared dependents."""
    if not roots or len(set(roots)) != len(roots):
        raise ValueError("Nonempty unique action roots required")
    exposed = set(roots)
    for root in roots:
        closure = reachable_service_dependents(graph, root)
        exposed.update(closure["declared_service_dependents"])
    return exposed


def exposure(graph, target, action, service):
    if target not in TARGET_SERVICE or action not in port.ACTIONS or service not in SERVICES:
        raise ValueError("Unknown target, action or service")
    roots = (TARGET_SERVICE[target],) if action == "scoped" else SERVICES
    return float(service in exposed_services(graph, roots))


def records(observations, graph):
    # Reuse the original study's validation and configuration grouping.
    port.examples(observations)
    grouped = defaultdict(list)
    for row in observations:
        for action in port.ACTIONS:
            x = exposure(graph, row["supplied_target"], action, row["service"])
            loss = max(0.0, 1 - row["actions"][action]["output"] / row["control_output"])
            grouped[(row["configuration_id"], action, row["supplied_target"], x)].append(loss)
    return [{"id": cid, "action": action, "target": target,
             "exposure": x, "loss": mean(losses)}
            for (cid, action, target, x), losses in sorted(grouped.items())]


def fit_exposure(rows, train_ids, calibration_ids):
    """Fit cell means on training groups and correct residuals on calibration groups."""
    if set(train_ids) & set(calibration_ids):
        raise ValueError("Overlapping splits")
    train = [r for r in rows if r["id"] in train_ids]
    cal = [r for r in rows if r["id"] in calibration_ids]
    if not train or not cal:
        raise ValueError("Training and calibration groups required")
    means = {x: mean(r["loss"] for r in train if r["exposure"] == x)
             for x in {r["exposure"] for r in train}}
    if any(r["exposure"] not in means for r in cal):
        raise ValueError("Unsupported calibration exposure")
    offsets = {x: mean(r["loss"] - means[x] for r in cal if r["exposure"] == x)
               for x in {r["exposure"] for r in cal}}

    def predict(x):
        if x not in offsets:
            raise ValueError("Unsupported exposure")
        return min(1.0, max(0.0, means[x] + offsets[x]))
    return predict, {"training_means": means, "calibration_offsets": offsets}


def errors(rows, predict):
    diffs = [predict(r["exposure"]) - r["loss"] for r in rows]
    if not diffs:
        raise ValueError("Empty evaluation")
    return {"mae": mean(abs(d) for d in diffs), "mse": mean(d*d for d in diffs),
            "mean_signed_error": mean(diffs), "configuration_action_rows": len(diffs)}


def run(observations):
    graph = fixture_graph()
    original = port.examples(observations)
    splits = port.split_groups(original)
    rows = records(observations, graph)
    predict, coefficients = fit_exposure(rows, splits["train"], splits["calibration"])
    test = [r for r in rows if r["id"] in splits["test"]]
    risk_model = port.calibrate(port.fit(original, splits["train"]),
                                original, splits["calibration"])
    lookup = {(r["id"], r["action"]): r for r in original}
    by_action = {}
    for action in port.ACTIONS:
        train = [r for r in rows if r["id"] in splits["train"] and r["action"] == action]
        cal = [r for r in rows if r["id"] in splits["calibration"] and r["action"] == action]
        initial = mean(r["loss"] for r in train)
        by_action[action] = initial + mean(r["loss"] - initial for r in cal)
    policies = {}
    # Same clean-outcome model for all ranking policies. Its failure probability
    # is a simulator proxy, not the production residual security risk.
    for name, weight in (("lexicographic", None), ("weighted_0.5", 0.5),
                         ("weighted_1", 1.0), ("weighted_2", 2.0)):
        selected = []
        for cid in sorted(splits["test"]):
            target = lookup[cid, "scoped"]["target"]
            scores = []
            for action in port.ACTIONS:
                clean, _ = risk_model.predict([port.features(target, action)])[0]
                # The other service is fixed by the supplied target in this
                # two-service fixture. Never read a test outcome to score it.
                other = next(s for s in SERVICES if s != TARGET_SERVICE[target])
                loss = predict(exposure(graph, target, action, other))
                scores.append((1-clean, loss, action))
            best = min(scores) if weight is None else min(
                scores, key=lambda t: (t[0] + weight*t[1], t[2]))
            action = best[2]
            actual = lookup[cid, action]
            selected.append({"configuration_id": cid, "action": action,
                             "clean": actual["clean"], "loss": actual["loss"]})
        policies[name] = {"mean_clean": mean(r["clean"] for r in selected),
                          "mean_loss": mean(r["loss"] for r in selected),
                          "selected": selected}
    for action in port.ACTIONS:
        subset = [r for r in original if r["id"] in splits["test"] and r["action"] == action]
        policies["fixed_" + action] = {"mean_clean": mean(r["clean"] for r in subset),
                                      "mean_loss": mean(r["loss"] for r in subset)}
    return {
        "status": "EXPLORATORY_RETROSPECTIVE",
        "observations_canonical_sha256": hashlib.sha256(
            json.dumps(observations, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "graph_sha256": graph["sha256"],
        "split_configurations": {k: sorted(v) for k, v in splits.items()},
        "calibration": coefficients,
        "test_disruption_errors": {
            "raw_binary_exposure": errors(test, lambda x: x),
            "calibrated_exposure": errors(test, predict),
            "zero_prediction": errors(test, lambda x: 0.0),
            "action_only": errors_by_action(test, by_action),
        },
        "test_policies": policies,
        "limitations": [
            "Two-service assumed topology and action scope, not observed dependency discovery.",
            "Graph exposure and action identity are perfectly confounded in this fixture.",
            "Only untampered service throughput loss is measured, not all-service disruption.",
            "No conversion to production failed-request budgets or policy authorization.",
            "Previously inspected test configurations; no independent confirmation.",
            "Weights are illustrative, not a validated operator exchange rate.",
        ],
    }


def errors_by_action(rows, estimates):
    diffs = [estimates[r["action"]] - r["loss"] for r in rows]
    if not diffs:
        raise ValueError("Empty evaluation")
    return {"mae": mean(abs(d) for d in diffs), "mse": mean(d*d for d in diffs),
            "mean_signed_error": mean(diffs), "configuration_action_rows": len(diffs)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = run(json.loads((PORT / "observations.json").read_text()))
    output = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(output)
    else:
        print(output, end="")
