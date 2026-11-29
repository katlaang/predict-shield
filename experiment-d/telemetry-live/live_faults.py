"""Live telemetry faults for study P8-LIVE-20261128 (see protocol.json).

A local HTTP proxy sits in front of the four real enforcer operator endpoints.
Each collection sets one fault condition, sends real HTTP requests through the
proxy, and keeps the raw payloads. The integrity gate judges only what the
collector received. Nothing here reads the oracle, the injected Kafka fault or
any outcome.
"""
from __future__ import annotations

import hashlib
import json
import random
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ENFORCERS = ("enforcer-a", "enforcer-b", "enforcer-c", "enforcer-hidden")
CONDITIONS = ("clean", "timeout_one", "schema_v3", "stale_all", "misattributed_one")
LOUD, SILENT = ("timeout_one", "schema_v3"), ("stale_all", "misattributed_one")
PROXY_BASE_PORT = 18390
CLIENT_TIMEOUT_S = 1.5
SLOW_RESPONSE_S = 2.5
SKEW_MS = 250
INT_FIELDS = ("applied_revision", "cache_age_ms", "cache_ttl_ms", "legitimate_service_latency_ms",
              "handled_events", "scheduled_callbacks_pending")
BOOL_FIELDS = ("refresh_failed", "consumer_state_observed", "consumer_running", "consumer_paused",
               "consumer_pause_requested", "broker_consumer_lag_measured")


def placement(seed: int, configuration_id: str, repeat: int) -> dict:
    """Seeded, outcome-blind choice of which nodes a fault touches in an episode."""
    h = hashlib.sha256(f"{seed}|{configuration_id}|{repeat}".encode()).digest()
    rng = random.Random(int.from_bytes(h[:8], "big"))
    slow = rng.choice(ENFORCERS)
    src, dst = rng.sample(ENFORCERS, 2)
    return {"timeout_node": slow, "misattributed_slot": dst, "misattributed_source": src}


class FaultState:
    """Shared, lock-protected proxy configuration."""

    def __init__(self, upstream: dict[str, str]):
        self.upstream = dict(upstream)
        self.lock = threading.Lock()
        self.condition = "clean"
        self.place = {"timeout_node": None, "misattributed_slot": None, "misattributed_source": None}
        self.stale: dict[str, bytes] = {}
        self.snapshot: dict[str, bytes] | None = None  # amendment 1: serve every condition from one snapshot

    def set(self, condition: str, place: dict) -> None:
        if condition not in CONDITIONS:
            raise ValueError("Unregistered condition")
        with self.lock:
            self.condition, self.place = condition, dict(place)

    def view(self):
        with self.lock:
            return self.condition, dict(self.place), dict(self.stale), (dict(self.snapshot) if self.snapshot is not None else None)


def fetch(url: str, token: str, timeout: float = 5.0) -> tuple[int | None, bytes]:
    req = urllib.request.Request(url, headers={"X-Lab-Control": token})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(16384)
    except urllib.error.HTTPError as e:
        return e.code, e.read(16384)
    except (OSError, TimeoutError):
        return None, b""


def transform(node: str, condition: str, place: dict, stale: dict, upstream: dict, token: str,
              snapshot: dict | None = None) -> tuple[int | None, bytes]:
    """Apply one registered fault to one node's real response.

    With a snapshot (amendment 1), the response for every node and condition comes from the same
    single real collection, so conditions differ only in the injected fault.
    """
    if snapshot is not None and condition != "stale_all":
        def real(n):
            return (200, snapshot[n]) if n in snapshot else (None, b"")
        if condition == "misattributed_one" and node == place["misattributed_slot"]:
            status, body = real(place["misattributed_source"])
            try:
                payload = json.loads(body)
                payload["instance"] = node
                return status, json.dumps(payload).encode()
            except ValueError:
                return status, body
        if condition == "timeout_one" and node == place["timeout_node"]:
            time.sleep(SLOW_RESPONSE_S)
        status, body = real(node)
        if condition == "schema_v3" and status == 200:
            try:
                payload = json.loads(body)
                payload["observation_type"] = "operator_pre_action_v3"
                payload["applied_policy_revision"] = payload.pop("applied_revision")
                body = json.dumps(payload).encode()
            except (ValueError, KeyError):
                pass
        return status, body
    if condition == "stale_all":
        if node not in stale:
            return None, b""
        return 200, stale[node]
    if condition == "misattributed_one" and node == place["misattributed_slot"]:
        status, body = fetch(upstream[place["misattributed_source"]] + "/operator/telemetry", token)
        try:
            payload = json.loads(body)
            payload["instance"] = node
            return status, json.dumps(payload).encode()
        except ValueError:
            return status, body
    if condition == "timeout_one" and node == place["timeout_node"]:
        time.sleep(SLOW_RESPONSE_S)
    status, body = fetch(upstream[node] + "/operator/telemetry", token)
    if condition == "schema_v3" and status == 200:
        try:
            payload = json.loads(body)
            payload["observation_type"] = "operator_pre_action_v3"
            payload["applied_policy_revision"] = payload.pop("applied_revision")
            body = json.dumps(payload).encode()
        except (ValueError, KeyError):
            pass
    return status, body


def start_proxy(state: FaultState) -> list[ThreadingHTTPServer]:
    servers = []
    for i, node in enumerate(ENFORCERS):
        class Handler(BaseHTTPRequestHandler):
            target = node

            def do_GET(self):  # noqa: N802
                if self.path != "/operator/telemetry":
                    self.send_response(404)
                    self.end_headers()
                    return
                condition, place, stale, snap = state.view()
                status, body = transform(self.target, condition, place, stale, state.upstream,
                                         self.headers.get("X-Lab-Control", ""), snap)
                if status is None:
                    self.send_response(502)
                    self.end_headers()
                    return
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", PROXY_BASE_PORT + i), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    return servers


def validate(node: str, status: int | None, payload) -> bool:
    """The production collector's admission rules (pilot.operator_telemetry), unchanged."""
    valid = (status == 200 and isinstance(payload, dict) and payload.get("instance") == node
             and payload.get("observation_type") == "operator_pre_action_v2")
    if valid:
        for key in INT_FIELDS:
            v = payload.get(key)
            if type(v) is not int or v < 0:
                return False
        for key in BOOL_FIELDS:
            if type(payload.get(key)) is not bool:
                return False
        if payload.get("broker_consumer_lag_measured") is not False:
            return False
    return valid


def collect(token: str, base_port: int = PROXY_BASE_PORT) -> dict:
    """One collection cycle through the proxy, with the collector's own rules."""
    start_ms = time.time() * 1000
    rows, raw = [], []
    for i, node in enumerate(ENFORCERS):
        status, body = fetch(f"http://127.0.0.1:{base_port + i}/operator/telemetry", token, timeout=CLIENT_TIMEOUT_S)
        try:
            payload = json.loads(body) if body else None
        except ValueError:
            payload = None
        raw.append({"node": node, "http_status": status, "payload": payload})
        if not validate(node, status, payload):
            rows.append({"node": node, "observed": False, "observation_status": "UNAVAILABLE_OR_SCHEMA_INVALID"})
            continue
        rows.append({"node": node, "observed": True, **{k: payload[k] for k in INT_FIELDS + BOOL_FIELDS},
                     "operator_schema": "operator_pre_action_v2"})
    end_ms = time.time() * 1000
    return {"observations": rows, "raw": raw, "request_start_epoch_ms": start_ms, "request_end_epoch_ms": end_ms}


def take_snapshot(upstream: dict, token: str) -> dict:
    """Amendment 1: one direct real collection of all four nodes, with its window."""
    start = time.time() * 1000
    bodies, raw = {}, []
    for node in ENFORCERS:
        status, body = fetch(upstream[node] + "/operator/telemetry", token, timeout=CLIENT_TIMEOUT_S)
        raw.append({"node": node, "http_status": status, "body": body.decode("utf-8", "replace")})
        if status == 200:
            bodies[node] = body
    return {"bodies": bodies, "raw": raw, "start_epoch_ms": start, "end_epoch_ms": time.time() * 1000}


def gate(collection: dict, window: tuple[float, float] | None = None) -> tuple[bool, str]:
    """Integrity gate registered in protocol.json.

    window: amendment 1 evaluates freshness against the snapshot's own collection window.
    """
    raw = collection["raw"]
    if len(raw) != len(ENFORCERS):
        return False, "INCOMPLETE_INVENTORY"
    for r in raw:
        if not validate(r["node"], r["http_status"], r["payload"]):
            return False, "MISSING_OR_SCHEMA_INVALID:" + r["node"]
    if len({r["payload"]["instance"] for r in raw}) != len(ENFORCERS):
        return False, "DUPLICATE_IDENTITY"
    start, end = window if window is not None else (collection["request_start_epoch_ms"], collection["request_end_epoch_ms"])
    lo, hi = start - SKEW_MS, end + SKEW_MS
    for r in raw:
        t = r["payload"].get("observed_at_epoch_ms")
        if type(t) is not int or not lo <= t <= hi:
            return False, "NOT_FRESH:" + r["node"]
    return True, "ADMITTED"
