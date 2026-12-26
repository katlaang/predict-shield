"""Read-only causal CDM18 provenance ranking experiment. No action execution."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from itertools import groupby, islice
from pathlib import Path
from uuid import UUID

SCHEMA = "predict-shield/provenance-temporal/1"
MAX_LINE = 2_000_000
TYPES = ("EVENT_READ", "EVENT_WRITE", "EVENT_OPEN", "EVENT_CLOSE", "EVENT_EXECUTE",
         "EVENT_FORK", "EVENT_CLONE", "EVENT_CONNECT", "EVENT_ACCEPT", "EVENT_SENDTO",
         "EVENT_RECVFROM", "EVENT_CREATE_OBJECT", "EVENT_UNLINK", "EVENT_RENAME")
LOCAL_NAMES = ("log_size", "size_missing") + TYPES + ("other_event_type",)
GRAPH_NAMES = ("new_subject_object_pair", "log_prior_pair_count", "log_subject_outdegree",
               "log_subject_indegree", "log_object_indegree", "log_object_outdegree",
               "log_reverse_two_hop_bridges", "subject_has_incoming_and_object_outgoing",
               "log_subject_event_type_count", "new_subject_event_type")
NS = 1_000_000_000


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def checked_uuid(value):
    if isinstance(value, dict) and len(value) == 1:
        key = next(iter(value))
        if key not in ("UUID", "com.bbn.tc.schema.avro.cdm18.UUID"):
            raise ValueError("invalid UUID union")
        value = value[key]
    if not isinstance(value, str):
        raise ValueError("missing UUID")
    return str(UUID(value))


@dataclass(frozen=True)
class Event:
    id: str
    time: int
    host: str
    subject: str
    object: str
    kind: str
    size: int | None


def parse_cdm(record):
    """Accept CDM18 Event records with a subject and first predicate object.
    Other record types and events without those endpoints are not scored.
    """
    if not isinstance(record, dict) or str(record.get("CDMVersion")) != "18":
        raise ValueError("CDMVersion 18 required")
    datum = record.get("datum")
    if not isinstance(datum, dict) or len(datum) != 1:
        raise ValueError("invalid CDM datum")
    key, e = next(iter(datum.items()))
    if key != "com.bbn.tc.schema.avro.cdm18.Event":
        return None
    if not isinstance(e, dict):
        raise ValueError("invalid Event")
    if e.get("subject") is None or e.get("predicateObject") is None:
        return None
    t = e.get("timestampNanos")
    if type(t) is not int or t < 0:
        raise ValueError("invalid timestampNanos")
    size = e.get("size")
    if isinstance(size, dict):
        size = size.get("long")
    if size is not None and (type(size) is not int or size < 0):
        raise ValueError("invalid size")
    kind = e.get("type")
    if not isinstance(kind, str) or not kind.startswith("EVENT_") or len(kind) > 64:
        raise ValueError("invalid event type")
    return Event(checked_uuid(e.get("uuid")), t, checked_uuid(e.get("hostId")),
                 checked_uuid(e["subject"]), checked_uuid(e["predicateObject"]), kind, size)


def load_events(path, expected_sha256, cap):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or sha256(path) != expected_sha256:
        raise ValueError("source file or SHA-256 mismatch")
    if not 1 <= cap <= 1_000_000:
        raise ValueError("invalid event cap")
    events, ids, skipped = [], set(), 0
    with path.open(encoding="utf-8") as f:
        while line := f.readline(MAX_LINE + 1):
            if len(line) > MAX_LINE:
                raise ValueError("oversize input record")
            if not line.strip():
                continue
            e = parse_cdm(json.loads(line))
            if e is None:
                skipped += 1
                continue
            if e.id in ids:
                raise ValueError("duplicate event UUID")
            ids.add(e.id)
            events.append(e)
            if len(events) > cap:
                raise ValueError("event cap exceeded; supply a preselected cohort")
    if not events:
        raise ValueError("no eligible events")
    return sorted(events, key=lambda e: (e.time, e.id)), skipped


class WindowGraph:
    """Bounded past interactions. Host-scoped IDs, not proven causal paths."""
    def __init__(self, window_ns, max_edges):
        if window_ns <= 0 or max_edges < 1:
            raise ValueError("positive window and edge cap required")
        self.window = window_ns
        self.cap = max_edges
        self.events = deque()
        self.out = defaultdict(Counter)
        self.inc = defaultdict(Counter)
        self.kinds = defaultdict(Counter)
        self.pairs = Counter()
        self.refs = defaultdict(deque)

    def change(self, e, sign):
        a, b = (e.host, e.subject), (e.host, e.object)
        for counts, key, value in ((self.out, a, b), (self.inc, b, a),
                                   (self.kinds, a, e.kind)):
            counts[key][value] += sign
            if counts[key][value] == 0:
                del counts[key][value]
            if not counts[key]:
                del counts[key]
        self.pairs[(a, b)] += sign
        if not self.pairs[(a, b)]:
            del self.pairs[(a, b)]
        for node in {a, b}:
            if sign == 1:
                self.refs[node].append(e.id)
            else:
                assert self.refs[node].popleft() == e.id
                if not self.refs[node]:
                    del self.refs[node]

    def advance(self, time):
        while self.events and self.events[0].time < time - self.window:
            self.change(self.events.popleft(), -1)

    def features(self, e):
        a, b = (e.host, e.subject), (e.host, e.object)
        local = [math.log1p(e.size or 0), float(e.size is None)]
        local += [float(e.kind == kind) for kind in TYPES]
        local += [float(e.kind not in TYPES)]
        incoming, outgoing = self.inc.get(a, {}), self.out.get(b, {})
        bridges = len(set(incoming).intersection(outgoing))
        graph = [float((a, b) not in self.pairs),
                 math.log1p(self.pairs.get((a, b), 0)),
                 math.log1p(len(self.out.get(a, {}))), math.log1p(len(incoming)),
                 math.log1p(len(self.inc.get(b, {}))), math.log1p(len(outgoing)),
                 math.log1p(bridges), float(bool(incoming) and bool(outgoing)),
                 math.log1p(len(self.kinds.get(a, {}))),
                 float(e.kind not in self.kinds.get(a, {}))]
        refs = list(dict.fromkeys(list(islice(reversed(self.refs.get(a, ())), 3)) +
                                  list(islice(reversed(self.refs.get(b, ())), 3))))[:5]
        return local, graph, refs

    def add(self, e):
        if len(self.events) >= self.cap:
            raise ValueError("active graph cap exceeded; reduce cohort or register a larger cap")
        self.events.append(e)
        self.change(e, 1)


def extract(events, window_ns, max_edges):
    graph = WindowGraph(window_ns, max_edges)
    features = []
    # Equal timestamps are evaluated together, so none sees its peers.
    for t, group in groupby(events, key=lambda e: e.time):
        batch = list(group)
        graph.advance(t)
        for e in batch:
            local, context, refs = graph.features(e)
            features.append((e, local, context, refs))
        for e in batch:
            graph.add(e)
    return features


def rule_score(local, context):
    # Fixed contextual baseline using the same past-only evidence as the model.
    return (3 * context[0] + 2 * context[7] + context[9]
            + min(context[6], 3) + float(local[1] == 0) * min(local[0] / 10, 1))


def read_labels(path, expected_sha256, event_ids):
    if Path(path).is_symlink() or sha256(path) != expected_sha256:
        raise ValueError("label SHA-256 mismatch")
    labels = {}
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if len(line) > MAX_LINE:
                raise ValueError("oversize label")
            if not line.strip():
                continue
            r = json.loads(line)
            eid = checked_uuid(r.get("event_id"))
            if eid not in event_ids or eid in labels:
                raise ValueError("unknown or duplicate label event")
            if r.get("label") not in ("confirmed_attack", "confirmed_benign", "unknown"):
                raise ValueError("invalid label")
            if not isinstance(r.get("review_ref"), str) or not r["review_ref"].strip():
                raise ValueError("review reference required")
            if r["label"] == "confirmed_attack" and (
                    not isinstance(r.get("incident_id"), str) or not r["incident_id"].strip()):
                raise ValueError("attack incident_id required")
            if r.get("stage") is not None and not isinstance(r["stage"], str):
                raise ValueError("stage must be a string")
            labels[eid] = r
    return labels


def rank_by_budget(events, scores, bucket_ns, k):
    groups = defaultdict(list)
    for e, score in zip(events, scores):
        groups[e.time // bucket_ns].append((float(score), e.id))
    return {eid for group in groups.values()
            for _, eid in sorted(group, key=lambda x: (-x[0], x[1]))[:k]}


def metrics(events, selected, labels):
    ids = {e.id for e in events}
    attack = {i for i in ids if labels.get(i, {}).get("label") == "confirmed_attack"}
    benign = {i for i in ids if labels.get(i, {}).get("label") == "confirmed_benign"}
    incidents = {labels[i]["incident_id"] for i in attack}
    hit_incidents = {labels[i]["incident_id"] for i in attack & selected}
    stages = {(labels[i]["incident_id"], labels[i]["stage"]) for i in attack
              if isinstance(labels[i].get("stage"), str) and labels[i]["stage"]}
    hit_stages = {(labels[i]["incident_id"], labels[i]["stage"]) for i in attack & selected
                  if isinstance(labels[i].get("stage"), str) and labels[i]["stage"]}
    return {"events": len(ids), "alerts": len(selected), "confirmed_attack_events": len(attack),
            "attack_events_flagged": len(attack & selected),
            "attack_event_recall": len(attack & selected) / len(attack) if attack else None,
            "confirmed_benign_events": len(benign), "confirmed_benign_flagged": len(benign & selected),
            "adjudicated_benign_flag_rate": len(benign & selected) / len(benign) if benign else None,
            "unknown_alerts": len(selected - attack - benign),
            "incidents_with_labeled_events": len(incidents), "incidents_flagged": len(hit_incidents),
            "labeled_incident_stages": len(stages), "incident_stages_flagged": len(hit_stages)}


def evaluate(events, labels, *, train_end, test_start, window_ns, max_edges, bucket_ns, k):
    from sklearn.ensemble import IsolationForest
    if not train_end < test_start or bucket_ns <= 0 or k <= 0:
        raise ValueError("invalid split or budget")
    if any((a.time, a.id) > (b.time, b.id) for a, b in zip(events, events[1:])):
        raise ValueError("events must be sorted")
    rows = extract(events, window_ns, max_edges)
    train = [r for r in rows if r[0].time < train_end]
    cal = [r for r in rows if train_end <= r[0].time < test_start]
    test = [r for r in rows if r[0].time >= test_start]
    if len(train) < 2 or not cal or not test:
        raise ValueError("train, calibration and test windows must be populated")
    if train_end % bucket_ns or test_start % bucket_ns:
        raise ValueError("split boundaries must align to review buckets")
    models = {}
    for name, contextual in (("local_ml", False), ("graph_ml", True)):
        model = IsolationForest(n_estimators=200, max_samples=min(256, len(train)),
                                random_state=20261226, n_jobs=1)
        model.fit([r[1] + (r[2] if contextual else []) for r in train])
        models[name] = model
    def score(part):
        return {"context_rule": [rule_score(r[1], r[2]) for r in part],
                "local_ml": -models["local_ml"].score_samples([r[1] for r in part]),
                "graph_ml": -models["graph_ml"].score_samples([r[1] + r[2] for r in part])}
    # Calibration is descriptive. No parameters are selected using test labels.
    report = {"schema": SCHEMA, "status": "EXPLORATORY_UNLESS_SEPARATELY_PREREGISTERED",
              "training_events": len(train), "calibration_events": len(cal), "test_events": len(test),
              "train_end_ns": train_end, "test_start_ns": test_start, "window_ns": window_ns,
              "max_active_edges": max_edges, "bucket_ns": bucket_ns, "alerts_per_bucket": k,
              "training_assumption": "unlabeled historical events may contain attacks",
              "ranking": "offline top K per bucket, not immediate streaming alerts",
              "production_action_authorized": False, "methods": {}, "calibration_alerts": {}}
    cal_events, test_events = [r[0] for r in cal], [r[0] for r in test]
    for name, scores in score(cal).items():
        report["calibration_alerts"][name] = len(rank_by_budget(cal_events, scores, bucket_ns, k))
    selected_by_method = {}
    for name, scores in score(test).items():
        chosen = rank_by_budget(test_events, scores, bucket_ns, k)
        selected_by_method[name] = chosen
        details = metrics(test_events, chosen, labels)
        score_by_id = {r[0].id: float(s) for r, s in zip(test, scores)}
        details["alert_evidence"] = [
            {"event_id": r[0].id, "score": score_by_id[r[0].id],
             "prior_related_event_ids": r[3],
             "observed_features": dict(zip(LOCAL_NAMES + GRAPH_NAMES, r[1] + r[2])),
             "review_bucket_end_ns": (r[0].time // bucket_ns + 1) * bucket_ns}
            for r in test if r[0].id in chosen]
        first = {}
        detected = {}
        for r in test:
            e = r[0]
            label = labels.get(e.id, {})
            if label.get("label") != "confirmed_attack":
                continue
            incident = label["incident_id"]
            first[incident] = min(first.get(incident, e.time), e.time)
            if e.id in chosen:
                end = (e.time // bucket_ns + 1) * bucket_ns
                detected[incident] = min(detected.get(incident, end), end)
        details["first_review_delay_ns_by_detected_incident"] = {
            incident: end - first[incident] for incident, end in sorted(detected.items())}
        report["methods"][name] = details
    # Paired incident-level contrast. Resampling assumes incidents are
    # exchangeable and can be optimistic when campaigns share infrastructure.
    incidents = defaultdict(set)
    for e in test_events:
        label = labels.get(e.id, {})
        if label.get("label") == "confirmed_attack":
            incidents[label["incident_id"]].add(e.id)
    import random
    rng = random.Random(20261226)
    report["incident_recall_contrasts"] = {}
    for baseline in ("context_rule", "local_ml"):
        differences = [int(bool(ids & selected_by_method["graph_ml"])) -
                       int(bool(ids & selected_by_method[baseline]))
                       for _, ids in sorted(incidents.items())]
        if not differences:
            report["incident_recall_contrasts"][baseline] = None
            continue
        draws = sorted(sum(rng.choices(differences, k=len(differences))) / len(differences)
                       for _ in range(2000))
        report["incident_recall_contrasts"][baseline] = {
            "graph_minus_baseline": sum(differences) / len(differences),
            "descriptive_bootstrap_95_interval": [draws[49], draws[1949]],
            "labeled_incidents": len(differences),
            "warning": "Incident independence is unverified; related incidents can share campaigns."
        }
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("events", "labels", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    for name in ("events-sha256", "labels-sha256"):
        p.add_argument("--" + name, required=True)
    for name in ("train-end-ns", "test-start-ns"):
        p.add_argument("--" + name, type=int, required=True)
    p.add_argument("--window-seconds", type=int, default=300)
    p.add_argument("--bucket-seconds", type=int, default=3600)
    p.add_argument("--k", type=int, default=10)
    p.add_argument("--max-events", type=int, default=200000)
    p.add_argument("--max-active-edges", type=int, default=100000)
    a = p.parse_args()
    if a.output.exists() or a.output.is_symlink():
        p.error("output must not exist")
    events, skipped = load_events(a.events, a.events_sha256, a.max_events)
    ids = {e.id for e in events if e.time >= a.test_start_ns}
    labels = read_labels(a.labels, a.labels_sha256, ids)
    result = evaluate(events, labels, train_end=a.train_end_ns, test_start=a.test_start_ns,
                      window_ns=a.window_seconds * NS, max_edges=a.max_active_edges,
                      bucket_ns=a.bucket_seconds * NS, k=a.k)
    import platform
    import sklearn
    result.update(events_sha256=a.events_sha256, labels_sha256=a.labels_sha256,
                  implementation_sha256=sha256(__file__), python_version=platform.python_version(),
                  sklearn_version=sklearn.__version__, model_seed=20261226, model_trees=200,
                  skipped_noneligible_records=skipped)
    with a.output.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")


if __name__ == "__main__":
    main()
