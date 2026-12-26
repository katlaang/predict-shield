import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from uuid import UUID

from provenance_temporal import (Event, WindowGraph, extract, evaluate, load_events,
                                 parse_cdm, read_labels, rank_by_budget, metrics, sha256)


def uid(n):
    return str(UUID(int=n))


def event(n, t, a=1, b=2, kind="EVENT_READ"):
    return Event(uid(n), t, uid(100), uid(a), uid(b), kind, None)


def record(n=10):
    return {"CDMVersion": "18", "datum": {"com.bbn.tc.schema.avro.cdm18.Event": {
        "uuid": uid(n), "hostId": uid(100), "subject": {"com.bbn.tc.schema.avro.cdm18.UUID": uid(1)},
        "predicateObject": {"UUID": uid(2)}, "timestampNanos": n,
        "type": "EVENT_READ", "size": {"long": 12}}}}


class ProvenanceTests(unittest.TestCase):
    def test_parser_and_missing_endpoint(self):
        self.assertEqual(parse_cdm(record()).size, 12)
        r = record()
        r["datum"]["com.bbn.tc.schema.avro.cdm18.Event"]["predicateObject"] = None
        self.assertIsNone(parse_cdm(r))
        with self.assertRaises(ValueError):
            parse_cdm({"CDMVersion": "17"})

    def test_no_future_or_same_timestamp_leakage(self):
        events = [event(1, 10), event(2, 10), event(3, 11)]
        rows = extract(events, 5, 20)
        self.assertEqual(rows[0][2][0], 1)
        self.assertEqual(rows[1][2][0], 1)
        self.assertEqual(rows[2][2][0], 0)
        self.assertEqual(set(rows[2][3]), {uid(1), uid(2)})
        later = extract(events + [event(4, 100)], 5, 20)
        self.assertEqual(rows, later[:3])

    def test_expiration_and_cap(self):
        rows = extract([event(1, 10), event(2, 16)], 5, 2)
        self.assertEqual(rows[1][2][0], 1)
        with self.assertRaisesRegex(ValueError, "cap exceeded"):
            extract([event(1, 10), event(2, 11)], 5, 1)

    def test_host_scope(self):
        a = event(1, 10)
        b = Event(uid(2), 11, uid(101), a.subject, a.object, a.kind, None)
        self.assertEqual(extract([a, b], 5, 10)[1][2][0], 1)

    def test_budget_ties_and_unknown_labels(self):
        e = [event(1, 10), event(2, 11), event(3, 21)]
        chosen = rank_by_budget(e, [1, 1, 1], 10, 1)
        self.assertEqual(chosen, {uid(1), uid(3)})
        m = metrics(e, chosen, {uid(1): {"label": "confirmed_attack", "incident_id": "x",
                                          "stage": "discovery"}})
        self.assertEqual(m["unknown_alerts"], 1)
        self.assertIsNone(m["adjudicated_benign_flag_rate"])
        self.assertEqual(m["incident_stages_flagged"], 1)

    def test_hash_duplicate_and_label_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "events.jsonl"
            p.write_text((json.dumps(record()) + "\n") * 2)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_events(p, sha256(p), 10)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                load_events(p, "0" * 64, 10)
            lab = Path(tmp) / "labels.jsonl"
            lab.write_text(json.dumps({"event_id": uid(999), "label": "confirmed_benign",
                                       "review_ref": "test"}) + "\n")
            with self.assertRaisesRegex(ValueError, "unknown"):
                read_labels(lab, sha256(lab), {uid(10)})

    def test_model_smoke_and_equal_budgets(self):
        events = [event(n, n, a=n % 4 + 1, b=n % 7 + 5,
                        kind="EVENT_WRITE" if n % 3 else "EVENT_READ")
                  for n in range(1, 91)]
        result = evaluate(events, {}, train_end=30, test_start=60, window_ns=5,
                          max_edges=20, bucket_ns=10, k=2)
        self.assertFalse(result["production_action_authorized"])
        self.assertEqual(len({m["alerts"] for m in result["methods"].values()}), 1)
        self.assertTrue(all(m["attack_event_recall"] is None
                            for m in result["methods"].values()))


if __name__ == "__main__":
    unittest.main()
