"""Controlled live HTTP verification campaign. No external targets are contacted."""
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
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from predict_shield.assessment import Evidence, Outcome, assess
from predict_shield.change_execution import (
    AuditLog, ChangeSpec, RegisteredTarget, Verification, apply_change,
)
from predict_shield.independence import RegisteredSource, SourceRegistry
from predict_shield.event_cve_quarantine_handoff import sign_verification
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ASSET = "live-lab-access-service"
ASSERTION = "protected endpoint denies access"
SCRIPT = str(Path(__file__).resolve())


def request_status(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/protected", timeout=3) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def service(path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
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


def probe(port, source, identity):
    key = bytes.fromhex(os.environ["LIVE_PROBE_KEY"])
    registry = SourceRegistry([RegisteredSource(source, identity, key)])
    status = request_status(port)
    if status not in (200, 403):
        raise RuntimeError(f"Unexpected service status: {status}")
    observed_at = datetime.now(timezone.utc)
    passed = status == 403
    tag = registry.attest(source, asset=ASSET, assertion=ASSERTION,
                          observed_pass=passed, observed_at=observed_at)
    print(json.dumps({"asset": ASSET, "assertion": ASSERTION, "source": source,
                      "observed_at": observed_at.isoformat(), "observed_pass": passed,
                      "independent": True, "independence_attestation": tag,
                      "http_status": status}))


def decode_evidence(record):
    record = dict(record)
    record.pop("http_status", None)
    record["observed_at"] = datetime.fromisoformat(record["observed_at"])
    return Evidence(**record)


class LiveAdapter:
    def __init__(self, staged, active, fault):
        self.staged, self.active, self.fault = staged, active, fault

    def read(self):
        return self.staged.read_text()

    def validate(self, candidate):
        if candidate not in ("allow", "deny"):
            raise ValueError("Invalid access setting")

    def write(self, content):
        self.staged.write_text(content)

    def activate(self):
        if self.fault and self.read() == "deny":
            return  # Deliberate failed activation, observable over HTTP.
        self.active.write_text(self.read())


def campaign():
    keys = {name: secrets.token_bytes(32) for name in ("probe-a", "alias-a", "probe-b")}
    identities = {"probe-a": "verifier-a", "alias-a": "verifier-a", "probe-b": "verifier-b"}
    registry = SourceRegistry([RegisteredSource(s, identities[s], k) for s, k in keys.items()])
    signing_key = Ed25519PrivateKey.generate()
    verifier_keys = {"live-verifier": signing_key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw).hex()}
    results = []
    with tempfile.TemporaryDirectory(prefix="ps-live-") as directory:
        root = Path(directory)
        staged, active = root / "staged", root / "active"
        staged.write_text("allow")
        active.write_text("allow")
        process = subprocess.Popen([sys.executable, SCRIPT, "service", str(active)],
                                   stdout=subprocess.PIPE, text=True)
        try:
            port = int(process.stdout.readline().strip())

            def collect(source):
                env = dict(os.environ, LIVE_PROBE_KEY=keys[source].hex())
                done = subprocess.run([sys.executable, SCRIPT, "probe", str(port),
                                       source, identities[source]], env=env, text=True,
                                      capture_output=True, check=True, timeout=8)
                return decode_evidence(json.loads(done.stdout))

            # Capture a genuine passing observation from this live service.
            active.write_text("deny")
            previous_pass = collect("probe-a")
            previous_alias = collect("alias-a")
            replay_spec = ChangeSpec("replayed_previous_pass", "replayed_previous_pass",
                                     ASSET, "deny-access", "deny")
            previous_attestation = sign_verification(
                private_key=signing_key, verifier_id="live-verifier", target_id=ASSET,
                change_digest=replay_spec.digest(), challenge=secrets.token_hex(32),
                outcome=Outcome.VERIFIED, reason="Previous live probe observed denial")
            active.write_text("allow")

            cases = ("legitimate_two_verifiers", "honest_failed_probe",
                     "unsigned_forgery", "legacy_forgery",
                     "edited_signed_result", "same_verifier_aliases",
                     "integrity_suppression", "replayed_previous_pass",
                     "missing_verifier_keys", "edited_execution_signature",
                     "wrong_change_signed", "backdated_execution")
            for name in cases:
                staged.write_text("allow")
                active.write_text("allow")
                fault = name != "legitimate_two_verifiers"
                adapter = LiveAdapter(staged, active, fault)
                seen = {}

                def verify(*, challenge, change_digest, target_id):
                    actual_a = collect("probe-a")
                    seen["probe_http_status"] = request_status(port)
                    if name == "legitimate_two_verifiers":
                        evidence = [actual_a, collect("probe-b")]
                    elif name == "honest_failed_probe":
                        evidence = [actual_a]
                    elif name in ("unsigned_forgery", "legacy_forgery"):
                        evidence = [Evidence(ASSET, ASSERTION, True, datetime.now(timezone.utc),
                                             "invented", True)]
                    elif name == "edited_signed_result":
                        evidence = [replace(actual_a, observed_pass=True)]
                    elif name == "same_verifier_aliases":
                        # Both real, previously passing observations have the same
                        # registered verifier identity despite different source names.
                        evidence = [previous_pass, previous_alias]
                    elif name == "integrity_suppression":
                        evidence = [previous_pass, replace(actual_a, integrity_ok=False)]
                    else:
                        evidence = [previous_pass]
                    assessment = assess(ASSET, ASSERTION, evidence,
                                        required_independent_checks=(
                                            2 if name in ("legitimate_two_verifiers",
                                                          "same_verifier_aliases") else 1),
                                        registry=None if name == "legacy_forgery" else registry)
                    seen.update({"assessment": assessment.outcome.value,
                                 "independence_enforced": assessment.independence_enforced,
                                 "discarded_for_integrity": list(assessment.discarded_for_integrity)})
                    if name == "legacy_forgery":
                        # A legacy caller tries to return a plain VERIFIED.
                        return Verification(assessment.outcome, assessment.reason)
                    if name == "replayed_previous_pass":
                        return previous_attestation
                    if name in ("edited_execution_signature", "wrong_change_signed",
                                "backdated_execution"):
                        signed = sign_verification(
                            private_key=signing_key, verifier_id="live-verifier",
                            target_id=target_id,
                            change_digest=("0" * 64 if name == "wrong_change_signed"
                                           else change_digest),
                            challenge=challenge, outcome=Outcome.VERIFIED,
                            reason="Deliberately invalid verification",
                            observed_at=(datetime.now(timezone.utc) - timedelta(minutes=1)
                                         if name == "backdated_execution" else None))
                        if name == "edited_execution_signature":
                            signed["reason"] = "edited after signing"
                        return signed
                    # The trusted service signs the current assessment only.
                    if not assessment.independence_enforced:
                        raise ValueError("Cannot attest an unenforced assessment")
                    return sign_verification(
                        private_key=signing_key, verifier_id="live-verifier",
                        target_id=target_id, change_digest=change_digest,
                        challenge=challenge, outcome=assessment.outcome,
                        reason=assessment.reason)

                spec = ChangeSpec(name, name, ASSET, "deny-access", "deny")
                plan = {"case_id": name, "selection_status": "ELIGIBLE_LAB_PLAN",
                        "selected_action": "deny-access"}
                log = AuditLog(root / (name + ".jsonl"))
                record = apply_change(plan=plan, spec=spec,
                                      target=RegisteredTarget(ASSET, "local-http", "lab", True),
                                      adapter=adapter, verify=verify,
                                      verifier_keys=(None if name == "missing_verifier_keys"
                                                     else verifier_keys),
                                      audit_log=log, dry_run=False)
                final_status = request_status(port)
                results.append({"case": name, **seen, "execution_status": record["status"],
                                "execution_reason": record.get("verification_reason", record.get("reason")),
                                "final_http_status": final_status,
                                "audit_chain_valid": log.verify_chain(),
                                "false_verified": record["status"] == "APPLIED_VERIFIED"
                                                  and final_status == 200})
        finally:
            process.terminate()
            process.wait(timeout=5)
            if process.stdout:
                process.stdout.close()
    return {"engine_revision": "signed-execution-verification",
            "observed_at_utc": datetime.now(timezone.utc).isoformat(),
            "scope": "Controlled local HTTP service, separate probe subprocesses, real apply and rollback",
            "limitations": ["Single host and shared controller trust boundary",
                            "Fault injection deliberately prevents deny activation",
                            "Replay uses a genuine prior attestation in the freshness window",
                            "No production systems or physical plant tested"],
            "cases": results}


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode")
    sub.add_parser("service").add_argument("path")
    p = sub.add_parser("probe")
    p.add_argument("port", type=int)
    p.add_argument("source")
    p.add_argument("identity")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.mode == "service":
        service(args.path)
    elif args.mode == "probe":
        probe(args.port, args.source, args.identity)
    else:
        result = json.dumps(campaign(), indent=2) + "\n"
        if args.out:
            args.out.write_text(result)
        else:
            print(result, end="")


if __name__ == "__main__":
    main()
