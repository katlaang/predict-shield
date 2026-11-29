import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import live_faults as lf
import evaluate_live as ev

UP_BASE = 18490


def payload(node, revision=3, epoch=None):
    return {"instance": node, "applied_revision": revision, "cache_age_ms": 120, "cache_ttl_ms": 10000,
            "legitimate_service_latency_ms": 15, "handled_events": 4, "refresh_failed": False,
            "scheduled_callbacks_pending": 0, "consumer_state_observed": True, "consumer_running": True,
            "consumer_paused": False, "consumer_pause_requested": False,
            "observed_at_epoch_ms": int(time.time() * 1000) if epoch is None else epoch,
            "broker_consumer_lag_measured": False, "observation_type": "operator_pre_action_v2"}


def fake_upstreams():
    servers = []
    for i, node in enumerate(lf.ENFORCERS):
        class H(BaseHTTPRequestHandler):
            n = node

            def do_GET(self):  # noqa: N802
                body = json.dumps(payload(self.n)).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        s = ThreadingHTTPServer(("127.0.0.1", UP_BASE + i), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
    return servers


class LiveFaults(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = fake_upstreams()
        cls.state = lf.FaultState({n: f"http://127.0.0.1:{UP_BASE + i}" for i, n in enumerate(lf.ENFORCERS)})
        cls.proxy = lf.start_proxy(cls.state)
        cls.place = {"timeout_node": "enforcer-b", "misattributed_slot": "enforcer-a", "misattributed_source": "enforcer-c"}

    @classmethod
    def tearDownClass(cls):
        for s in cls.up + cls.proxy:
            s.shutdown()

    def run_condition(self, cond):
        self.state.set(cond, self.place)
        c = lf.collect("x" * 32)
        return c, lf.gate(c)

    def test_clean_admitted(self):
        c, (ok, why) = self.run_condition("clean")
        self.assertTrue(ok, why)
        self.assertTrue(all(r["observed"] for r in c["observations"]))

    def test_timeout_marks_one_missing(self):
        c, (ok, why) = self.run_condition("timeout_one")
        self.assertFalse(ok)
        self.assertEqual([r["node"] for r in c["observations"] if not r["observed"]], ["enforcer-b"])

    def test_schema_marks_all_missing(self):
        c, (ok, why) = self.run_condition("schema_v3")
        self.assertFalse(ok)
        self.assertFalse(any(r["observed"] for r in c["observations"]))

    def test_stale_passes_collector_but_fails_gate(self):
        with self.state.lock:
            self.state.stale = {n: json.dumps(payload(n, revision=1, epoch=int(time.time() * 1000) - 3000)).encode()
                                for n in lf.ENFORCERS}
        c, (ok, why) = self.run_condition("stale_all")
        self.assertTrue(all(r["observed"] for r in c["observations"]), "stale data must look valid to the collector")
        self.assertFalse(ok)
        self.assertTrue(why.startswith("NOT_FRESH"))
        self.assertEqual({r["applied_revision"] for r in c["observations"]}, {1})

    def test_misattribution_is_not_detected(self):
        c, (ok, why) = self.run_condition("misattributed_one")
        self.assertTrue(all(r["observed"] for r in c["observations"]))
        self.assertTrue(ok, "registered expectation: the gate cannot detect a fresh, relabelled payload")

    def test_snapshot_mode_matches_timing(self):
        snap = lf.take_snapshot(self.state.upstream, "x" * 32)
        with self.state.lock:
            self.state.snapshot = snap["bodies"]
            self.state.stale = {n: json.dumps(payload(n, revision=1, epoch=int(snap["start_epoch_ms"]) - 3000)).encode()
                                for n in lf.ENFORCERS}
        win = (snap["start_epoch_ms"], snap["end_epoch_ms"])
        time.sleep(0.6)  # collections happen later than the snapshot, as in the lab
        results = {}
        for cond in lf.CONDITIONS:
            self.state.set(cond, self.place)
            c = lf.collect("x" * 32)
            results[cond] = (c, lf.gate(c, win))
        with self.state.lock:
            self.state.snapshot = None
        self.assertTrue(results["clean"][1][0], results["clean"][1][1])
        self.assertFalse(results["timeout_one"][1][0])
        self.assertFalse(results["schema_v3"][1][0])
        self.assertTrue(results["stale_all"][1][1].startswith("NOT_FRESH"))
        self.assertTrue(results["misattributed_one"][1][0])
        clean_ages = {r["node"]: r["cache_age_ms"] for r in results["clean"][0]["observations"]}
        mis = {r["node"]: r for r in results["misattributed_one"][0]["observations"]}
        for n in lf.ENFORCERS:
            if n != self.place["misattributed_slot"]:
                self.assertEqual(mis[n]["cache_age_ms"], clean_ages[n], "unaffected nodes must be identical to clean")

    def test_validate_matches_production_collector(self):
        import pilot
        cases = {"enforcer-a": (200, payload("enforcer-a")), "enforcer-b": (200, {**payload("enforcer-b"), "observation_type": "v3"}),
                 "enforcer-c": (200, payload("enforcer-b")), "enforcer-hidden": (503, {"instance": "enforcer-hidden"})}
        orig = pilot.request
        pilot.request = lambda node, path, **kw: (cases[node][0], cases[node][1], 1.0)
        try:
            prod = {r["node"]: r["observed"] for r in pilot.operator_telemetry("x" * 32)}
        finally:
            pilot.request = orig
        mine = {n: lf.validate(n, s, p) for n, (s, p) in cases.items()}
        self.assertEqual(prod, mine)

    def test_placement_deterministic(self):
        a = lf.placement(1, "mechanism-003", 2)
        self.assertEqual(a, lf.placement(1, "mechanism-003", 2))
        self.assertNotEqual(a["misattributed_slot"], a["misattributed_source"])


class Scoring(unittest.TestCase):
    def synthetic(self):
        eps = []
        for c in range(4):
            for r in range(3):
                persistent = c < 3
                arms = {}
                for a in ev.ACTIONS:
                    resolved = (a == "restart_enforcer") or not persistent
                    arms[a] = {"run_id": f"{c}-{r}-{a}", "resolved": resolved, "failed": 10 if a == "restart_enforcer" else 0,
                               "budget": 25, "restart_permitted": True,
                               "pre": {"features": {"cache_ttl_ms": 10000, "requested_rps": 20, "visible_enforcement_processes": 4},
                                       "external_deny_observations": [{"http_status": 403}], "routing_profile": "balanced"}}
                obs = [{"node": n, "observed": True, **{k: v for k, v in payload(n).items() if k in lf.INT_FIELDS + lf.BOOL_FIELDS}}
                       for n in lf.ENFORCERS]
                conds = {k: {"observations": obs, "gate_admitted": k in ("clean", "misattributed_one"),
                             "gate_reason": "ADMITTED" if k in ("clean", "misattributed_one") else "NOT_FRESH:x"}
                         for k in lf.CONDITIONS}
                eps.append({"configuration_id": f"cfg-{c}", "repeat": r, "complete": True, "arms": arms,
                            "variants": {"conditions": conds}})
        return eps

    def test_fallback_difference(self):
        def choose(ctx, eligible):
            return "monitor_only"
        res = ev.score(self.synthetic(), choose)
        self.assertEqual(res["configurations"], 4)
        h3 = res["hypotheses"]["H3_gate_runbook_minus_gate_monitor_all_faults"]
        self.assertGreater(h3["mean_difference"], 0)
        self.assertEqual(res["by_condition"]["stale_all"]["AI_gate_runbook"]["success"], 12)
        self.assertEqual(res["by_condition"]["misattributed_one"]["AI_gate_runbook"]["success"], 3)


class PostHoc(unittest.TestCase):
    def test_tolerant_gate_admits_one_missing_node_only(self):
        import time
        import posthoc_live as ph
        now = int(time.time() * 1000)
        raw = [{"node": n, "http_status": 200, "payload": payload(n, epoch=now)} for n in lf.ENFORCERS]
        cond = {"raw": raw, "request_start_epoch_ms": now - 50, "request_end_epoch_ms": now + 500}
        self.assertTrue(ph.tolerant_gate(cond, None))
        one = [dict(r) for r in raw]
        one[1] = {"node": one[1]["node"], "http_status": None, "payload": None}
        self.assertTrue(ph.tolerant_gate({**cond, "raw": one}, None))
        two = [dict(r) for r in one]
        two[2] = {"node": two[2]["node"], "http_status": None, "payload": None}
        self.assertFalse(ph.tolerant_gate({**cond, "raw": two}, None))
        self.assertFalse(ph.tolerant_gate(cond, (now + 10_000, now + 11_000)))


if __name__ == "__main__":
    unittest.main()
