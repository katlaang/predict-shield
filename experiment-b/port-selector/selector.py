"""Offline research selector for Stage 6C. No dispatch or authorization API."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean

from sklearn.ensemble import RandomForestRegressor

ACTIONS = ("scoped", "unscoped")


def examples(observations):
    """One example per configuration and action, averaging matched repeats."""
    grouped = defaultdict(list)
    seen = set()
    for row in observations:
        key = (row["configuration_id"], row["repeat"])
        if key in seen:
            raise ValueError("Duplicate configuration/repeat")
        seen.add(key)
        if row["supplied_target"] not in ("plc", "cranes"):
            raise ValueError("Unknown supplied target")
        expected_service = "cranes" if row["supplied_target"] == "plc" else "tanks"
        if row["service"] != expected_service:
            raise ValueError("Service mismatch")
        control = row["control_output"]
        if not math.isfinite(control) or control <= 0:
            raise ValueError("Positive matched control required")
        for action in ACTIONS:
            result = row["actions"][action]
            if not math.isfinite(result["output"]) or result["output"] < 0:
                raise ValueError("Invalid output")
            if type(result["clean"]) is not bool:
                raise ValueError("Clean must be a boolean")
            grouped[key[0], action].append((
                row["supplied_target"], row["cargo_level"],
                float(result["clean"]), max(0.0, 1 - result["output"] / control)))
    result = []
    for (cid, action), values in sorted(grouped.items()):
        if len({(v[0], v[1]) for v in values}) != 1:
            raise ValueError("Inconsistent configuration metadata")
        result.append({"id": cid, "action": action, "target": values[0][0],
                       "stratum": (values[0][0], values[0][1]),
                       "clean": mean(v[2] for v in values),
                       "loss": mean(v[3] for v in values)})
    return result


def split_groups(rows):
    """Fixed, stratified 2/1/1 split of four configurations per stratum."""
    strata = defaultdict(set)
    for row in rows:
        strata[row["stratum"]].add(row["id"])
    splits = {"train": set(), "calibration": set(), "test": set()}
    for ids in strata.values():
        if len(ids) != 4:
            raise ValueError("Expected four configurations per stratum")
        ordered = sorted(ids, key=lambda x: hashlib.sha256(
            ("port-selector-v1:" + x).encode()).hexdigest())
        splits["train"].update(ordered[:2])
        splits["calibration"].add(ordered[2])
        splits["test"].add(ordered[3])
    return splits


def features(target, action):
    """Only the fixture-supplied target and proposed action enter the model."""
    if target not in ("plc", "cranes") or action not in ACTIONS:
        raise ValueError("Unsupported target or action")
    return [float(target == "cranes"), float(action == "scoped")]


def fit(rows, train_ids):
    training = [r for r in rows if r["id"] in train_ids]
    if not training:
        raise ValueError("No training examples")
    model = RandomForestRegressor(n_estimators=200, min_samples_leaf=2,
                                  random_state=603, n_jobs=1)
    model.fit([features(r["target"], r["action"]) for r in training],
              [[r["clean"], r["loss"]] for r in training])
    return model


class CalibratedModel:
    """Action-specific mean residual correction fitted on calibration groups only."""

    def __init__(self, model, offsets):
        self.model = model
        self.offsets = offsets

    def predict(self, xs):
        result = self.model.predict(xs)
        return [[min(1.0, max(0.0, float(p[0]) + self.offsets[x[1]][0])),
                 max(0.0, float(p[1]) + self.offsets[x[1]][1])]
                for x, p in zip(xs, result)]


def calibrate(model, rows, calibration_ids):
    subset = [r for r in rows if r["id"] in calibration_ids]
    offsets = {}
    for action in ACTIONS:
        group = [r for r in subset if r["action"] == action]
        if not group:
            raise ValueError("Missing calibration action")
        predictions = model.predict([features(r["target"], action) for r in group])
        offsets[float(action == "scoped")] = [
            mean(r[key] - float(p[i]) for r, p in zip(group, predictions))
            for i, key in enumerate(("clean", "loss"))]
    return CalibratedModel(model, offsets)


def choose(model, target, permitted, *, loss_weight=1.0):
    """Rank externally permitted actions. The caller owns all policy gates."""
    if not math.isfinite(loss_weight) or loss_weight < 0:
        raise ValueError("Invalid loss weight")
    if len(set(permitted)) != len(permitted) or any(a not in ACTIONS for a in permitted):
        raise ValueError("Invalid permitted actions")
    scores = []
    for action in permitted:
        clean, loss = model.predict([features(target, action)])[0]
        scores.append((float(1 - clean + loss_weight * loss), action))
    return min(scores)[1] if scores else None


def evaluate(rows, model, splits):
    report = {"split_configurations": {k: sorted(v) for k, v in splits.items()},
              "diagnostic_mae": {}, "test_policies": {}}
    for split in ("calibration", "test"):
        subset = [r for r in rows if r["id"] in splits[split]]
        predicted = model.predict([features(r["target"], r["action"]) for r in subset])
        report["diagnostic_mae"][split] = {
            key: mean(abs(float(p[i]) - r[key]) for p, r in zip(predicted, subset))
            for i, key in enumerate(("clean", "loss"))}
    lookup = {(r["id"], r["action"]): r for r in rows}
    for policy in ("learned", "fixed_scoped", "fixed_unscoped"):
        selected = []
        for cid in sorted(splits["test"]):
            target = lookup[cid, "scoped"]["target"]
            action = (choose(model, target, ACTIONS) if policy == "learned"
                      else policy.removeprefix("fixed_"))
            row = lookup[cid, action]
            selected.append({"id": cid, "action": action,
                             "clean": row["clean"], "loss": row["loss"]})
        report["test_policies"][policy] = {
            "configurations": selected, "mean_clean": mean(r["clean"] for r in selected),
            "mean_loss": mean(r["loss"] for r in selected)}
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--observations", type=Path, default=Path(__file__).with_name("observations.json"))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    rows = examples(json.loads(args.observations.read_text()))
    splits = split_groups(rows)
    raw_model = fit(rows, splits["train"])
    model = calibrate(raw_model, rows, splits["calibration"])
    report = evaluate(rows, model, splits)
    report["uncalibrated_diagnostic_mae"] = evaluate(rows, raw_model, splits)["diagnostic_mae"]
    report["calibration_method"] = "Per-action mean residual correction on calibration groups"
    report["status"] = "EXPLORATORY_RETROSPECTIVE"
    report["loss_weight"] = 1.0
    report["observations_sha256"] = hashlib.sha256(args.observations.read_bytes()).hexdigest()
    import sklearn
    report["sklearn_version"] = sklearn.__version__
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(encoded)
    else:
        print(encoded, end="")


if __name__ == "__main__":
    main()
