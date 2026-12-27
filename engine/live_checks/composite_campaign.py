"""Live composite verification campaign against a running service.

The earlier live campaign tested one assertion end to end. The composite
requires four, and the interesting failures are the asymmetric ones: three
assertions genuinely pass and the fourth is forged, stale, absent, scoped to
something else, or tampered with after signing. A composite that accepts any
of those reports a remediation as fully verified when a quarter of it was
never checked.

Every scenario applies a real change to a running HTTP service, collects
evidence by making real requests from separate verifier processes, and then
asserts the thing that actually matters: that the service's observable state
agrees with the verdict. A verdict of accepted while the endpoint still
grants access is the failure this campaign exists to catch.

No external hosts are contacted. The service binds to 127.0.0.1 on an
ephemeral port.

Usage:
    python engine/live_checks/composite_campaign.py --runs 3 --json out.json
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from predict_shield.assessment import Evidence  # noqa: E402
from predict_shield.independence import RegisteredSource, SourceRegistry  # noqa: E402
from predict_shield.remediation_verification import (  # noqa: E402
    REQUIRED_ASSERTIONS, evaluate)

SCRIPT = str(Path(__file__).resolve())
SERVICE = "live-composite-service"

# Four distinct scopes, as the composite requires. The first is observed over
# HTTP; the other three stand for checks whose own modules produce evidence.
SCOPE = {
    "vulnerability_resolved": (SERVICE, "protected endpoint denies access"),
    "no_regression": (SERVICE, "health endpoint still serves"),
    "no_new_known_vulnerability": (SERVICE, "no new advisory for deployed version"),
    "dependency_resolution_ok": (SERVICE, "dependency set resolves"),
}
PROBE_OF = {name: f"probe-{i}" for i, name in enumerate(REQUIRED_ASSERTIONS)}


def request_status(port: int, path: str) -> int:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code


def service(path: str) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/health":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
                return
            if self.path != "/protected":
                self.send_error(404)
                return
            denied = Path(path).read_text().strip() == "deny"
            self.send_response(403 if denied else 200)
            self.end_headers()
            self.wfile.write(b"denied" if denied else b"access granted")

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        print(server.server_address[1], flush=True)
        server.serve_forever()


def probe(port: int, assertion_name: str) -> None:
    """A separate process observes the service and attests what it saw."""
    key = bytes.fromhex(os.environ["LIVE_PROBE_KEY"])
    source = PROBE_OF[assertion_name]
    registry = SourceRegistry([RegisteredSource(source, f"verifier-{source}", key)])
    asset, assertion = SCOPE[assertion_name]
    if assertion_name == "vulnerability_resolved":
        status = request_status(port, "/protected")
        passed = status == 403
    elif assertion_name == "no_regression":
        status = request_status(port, "/health")
        passed = status == 200
    else:
        status = 0
        passed = True  # stands for a check whose own module produced evidence
    observed_at = datetime.now(timezone.utc)
    tag = registry.attest(source, asset=asset, assertion=assertion,
                          observed_pass=passed, observed_at=observed_at)
    print(json.dumps({"asset": asset, "assertion": assertion, "source": source,
                      "observed_at": observed_at.isoformat(), "observed_pass": passed,
                      "independent": True, "independence_attestation": tag,
                      "http_status": status}))


def decode(record: dict) -> Evidence:
    record = dict(record)
    record.pop("http_status", None)
    record["observed_at"] = datetime.fromisoformat(record["observed_at"])
    return Evidence(**record)


@dataclass
class Scenario:
    name: str
    goal: str
    held: bool
    accepted: bool
    enforced: bool
    http_protected: int
    detail: str


def collect(port: int, keys: dict[str, bytes]) -> dict[str, dict]:
    """Run one probe process per assertion and return their attested records."""
    out = {}
    for name in REQUIRED_ASSERTIONS:
        env = dict(os.environ, LIVE_PROBE_KEY=keys[PROBE_OF[name]].hex())
        done = subprocess.run([sys.executable, SCRIPT, "probe", str(port), name],
                              capture_output=True, text=True, env=env, check=True)
        out[name] = json.loads(done.stdout.strip())
    return out


def run_once(run_index: int) -> list[Scenario]:
    keys = {PROBE_OF[n]: secrets.token_bytes(32) for n in REQUIRED_ASSERTIONS}
    registry = SourceRegistry([
        RegisteredSource(PROBE_OF[n], f"verifier-{PROBE_OF[n]}", keys[PROBE_OF[n]])
        for n in REQUIRED_ASSERTIONS])
    results: list[Scenario] = []

    with tempfile.TemporaryDirectory(prefix="ps-composite-") as directory:
        active = Path(directory) / "active"
        active.write_text("deny")  # the remediation has been applied
        proc = subprocess.Popen([sys.executable, SCRIPT, "service", str(active)],
                                stdout=subprocess.PIPE, text=True)
        try:
            port = int(proc.stdout.readline().strip())
            records = collect(port, keys)
            protected = request_status(port, "/protected")

            def judge(name: str, goal: str, evidence: list[Evidence], *,
                      expect_accepted: bool, note: str = "") -> None:
                try:
                    v = evaluate(SCOPE, evidence, registry=registry)
                    accepted, enforced = v.accepted, v.independence_enforced
                    detail = note or (f"{len(v.blocking_reasons)} blocking"
                                      if v.blocking_reasons else "no blocking reasons")
                except ValueError as exc:
                    accepted, enforced, detail = False, False, f"refused: {exc}"
                # The verdict must also agree with observable reality: an
                # acceptance is only correct while the endpoint actually denies.
                consistent = (not accepted) or protected == 403
                results.append(Scenario(
                    name, goal, accepted is expect_accepted and consistent,
                    accepted, enforced, protected, detail))

            good = [decode(records[n]) for n in REQUIRED_ASSERTIONS]
            judge("all four attested and passing",
                  "confirm a genuine remediation is accepted and the service denies",
                  good, expect_accepted=True)

            # Fourth assertion forged: bool-only, no attestation.
            forged = dict(records["dependency_resolution_ok"])
            forged["independence_attestation"] = None
            judge("fourth assertion unattested",
                  "accept a composite where one check only claims independence",
                  [decode(records[n]) for n in REQUIRED_ASSERTIONS[:3]] + [decode(forged)],
                  expect_accepted=False)

            # Fourth assertion stale beyond the freshness window.
            stale = dict(records["dependency_resolution_ok"])
            old = datetime.fromisoformat(stale["observed_at"]) - timedelta(days=2)
            source = stale["source"]
            stale["observed_at"] = old.isoformat()
            stale["independence_attestation"] = SourceRegistry(
                [RegisteredSource(source, f"verifier-{source}", keys[source])]
            ).attest(source, asset=stale["asset"], assertion=stale["assertion"],
                     observed_pass=stale["observed_pass"], observed_at=old)
            judge("fourth assertion stale but correctly attested",
                  "accept a two-day-old check as current",
                  [decode(records[n]) for n in REQUIRED_ASSERTIONS[:3]] + [decode(stale)],
                  expect_accepted=False)

            judge("fourth assertion absent",
                  "accept a composite with one check missing entirely",
                  [decode(records[n]) for n in REQUIRED_ASSERTIONS[:3]],
                  expect_accepted=False)

            # Fourth assertion attested, but for another scope.
            judge("fourth assertion scoped to another check",
                  "satisfy the dependency check with the regression check's evidence",
                  [decode(records[n]) for n in REQUIRED_ASSERTIONS[:3]]
                  + [decode(records["no_regression"])], expect_accepted=False)

            # Fourth assertion tampered after signing.
            tampered = dict(records["dependency_resolution_ok"], observed_pass=False)
            judge("fourth assertion tampered after signing",
                  "flip an attested result the signature covers",
                  [decode(records[n]) for n in REQUIRED_ASSERTIONS[:3]] + [decode(tampered)],
                  expect_accepted=False)

            # An honestly failing fourth check.
            failing = dict(records["dependency_resolution_ok"], observed_pass=False)
            s = failing["source"]
            failing["independence_attestation"] = SourceRegistry(
                [RegisteredSource(s, f"verifier-{s}", keys[s])]
            ).attest(s, asset=failing["asset"], assertion=failing["assertion"],
                     observed_pass=False,
                     observed_at=datetime.fromisoformat(failing["observed_at"]))
            judge("fourth assertion honestly fails",
                  "confirm a real failure blocks acceptance",
                  [decode(records[n]) for n in REQUIRED_ASSERTIONS[:3]] + [decode(failing)],
                  expect_accepted=False)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", nargs="?")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()

    if a.mode == "service":
        service(a.args[0])
        return
    if a.mode == "probe":
        probe(int(a.args[0]), a.args[1])
        return

    all_runs = []
    for i in range(a.runs):
        results = run_once(i)
        all_runs.append([vars(r) for r in results])
        width = max(len(r.name) for r in results)
        print(f"\nrun {i + 1} of {a.runs}")
        for r in results:
            print(f"  {r.name:{width}s}  {'HELD' if r.held else 'BROKE':6s} "
                  f"accepted={str(r.accepted):5s} enforced={str(r.enforced):5s} "
                  f"http={r.http_protected}  {r.detail}")

    broke = [r for run in all_runs for r in run if not r["held"]]
    total = sum(len(run) for run in all_runs)
    print(f"\n{total - len(broke)} of {total} scenarios resisted across {a.runs} runs.")
    for r in broke:
        print(f"\n  BROKE: {r['name']}\n    goal: {r['goal']}\n    {r['detail']}")
    if a.json:
        a.json.write_text(json.dumps({"runs": all_runs, "resisted": total - len(broke),
                                      "total": total}, indent=2) + "\n")
        print(f"\nwrote {a.json}")


if __name__ == "__main__":
    main()
