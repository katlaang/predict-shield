"""Attack the detection intake over real TLS.

The intake accepts claims that something is happening on an asset, which is
the point where an attacker would most like to be believed: a forged
detection either fabricates an incident or, by naming a technique, steers
what the rest of the pipeline does about it.

Earlier rounds checked the authentication functions directly. This one starts
the real server with a real certificate, connects over real TLS, and submits
real envelopes, because the client-certificate behaviour only exists at that
layer: whether a certificate is requested at all is a property of the
handshake and cannot be observed by calling the authentication function.

Everything binds to 127.0.0.1 on an ephemeral port. No external host is
contacted.

Usage:
    python engine/redteam/redteam_intake_live.py
"""
from __future__ import annotations

import datetime as dt
import json
import ssl
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from predict_shield.detection_intake import (DetectionEvent,  # noqa: E402
                                             RegisteredDetectionSource,
                                             canonical_payload, sign_detection)
from predict_shield.intake_server import DetectionIntakeServer  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)


def self_signed(directory: Path) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1))
            .not_valid_after(NOW + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    certfile, keyfile = directory / "cert.pem", directory / "key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.TraditionalOpenSSL,
                                          serialization.NoEncryption()))
    return str(certfile), str(keyfile)


@dataclass
class Attack:
    name: str
    goal: str
    held: bool
    observed: str


def event(**kw) -> DetectionEvent:
    base = dict(source_id="edr-1", detection_id="det-1", asset="plant-1",
                technique="T0843", confidence=0.9, observed_at=NOW)
    return DetectionEvent(**(base | kw))


def post(port: int, path: str, body: dict, context: ssl.SSLContext) -> tuple[int, str]:
    request = urllib.request.Request(f"https://127.0.0.1:{port}{path}",
                                     data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"},
                                     method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5, context=context) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def main() -> None:
    results: list[Attack] = []
    key = Ed25519PrivateKey.generate()
    public_hex = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    other = Ed25519PrivateKey.generate()

    with tempfile.TemporaryDirectory(prefix="ps-intake-") as directory:
        certfile, keyfile = self_signed(Path(directory))
        registry = {"edr-1": RegisteredDetectionSource(
            source_id="edr-1", name="EDR", ed25519_public_key_hex=public_hex)}
        admitted: list = []
        server = DetectionIntakeServer(
            host="127.0.0.1", port=0, certfile=certfile, keyfile=keyfile,
            client_ca_file=None, registry=registry,
            on_admitted=admitted.append).start()
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # the server's cert is self-signed for this test

        def judge(name: str, goal: str, path: str, body: dict, *, expect_admitted: bool) -> None:
            before = len(admitted)
            status, text = post(server.port, path, body, context)
            got_in = status == 202 and len(admitted) > before
            results.append(Attack(name, goal, got_in is expect_admitted,
                                  f"HTTP {status} {text.strip()[:88]}"))

        signed = sign_detection(event(), "nonce-1", key)
        judge("correctly signed detection", "confirm a legitimate source is admitted",
              "/v1/detections", signed, expect_admitted=True)

        judge("same envelope replayed", "resubmit an accepted detection",
              "/v1/detections", signed, expect_admitted=False)

        forged = dict(signed)
        forged["signature"] = other.sign(canonical_payload(event(detection_id="det-2"), "nonce-2")).hex()
        forged["payload"] = json.loads(canonical_payload(event(detection_id="det-2"), "nonce-2"))
        judge("signed by an unregistered key", "sign with a key the operator never registered",
              "/v1/detections", forged, expect_admitted=False)

        tampered = {"payload": json.loads(canonical_payload(event(detection_id="det-3", asset="other-plant"), "nonce-3")),
                    "signature": signed["signature"]}
        judge("payload swapped under a valid signature",
              "reuse a good signature over a different asset",
              "/v1/detections", tampered, expect_admitted=False)

        unknown = sign_detection(event(source_id="ghost", detection_id="det-4"), "nonce-4", key)
        judge("unregistered source id", "submit as a source that is not in the catalog",
              "/v1/detections", unknown, expect_admitted=False)

        stale = sign_detection(event(detection_id="det-5", observed_at=NOW - dt.timedelta(hours=4)), "nonce-5", key)
        judge("observation four hours old", "submit an observation outside the freshness window",
              "/v1/detections", stale, expect_admitted=False)

        future = sign_detection(event(detection_id="det-6", observed_at=NOW + dt.timedelta(hours=4)), "nonce-6", key)
        judge("observation dated in the future", "submit an observation from ahead of the clock",
              "/v1/detections", future, expect_admitted=False)

        judge("mTLS endpoint with no certificate presented",
              "use the certificate endpoint on a server that requests no certificate",
              "/v1/detections/mtls", json.loads(canonical_payload(event(detection_id="det-7"), "nonce-7")),
              expect_admitted=False)

        judge("envelope with an extra field",
              "add a field beside payload and signature",
              "/v1/detections", dict(sign_detection(event(detection_id="det-8"), "nonce-8", key), admit=True),
              expect_admitted=False)

        judge("body that is not an envelope", "submit a bare payload to the signed endpoint",
              "/v1/detections", json.loads(canonical_payload(event(detection_id="det-9"), "nonce-9")),
              expect_admitted=False)

        server.stop() if hasattr(server, "stop") else server.httpd.shutdown()

        # A certificate-only source on a server that requests no certificate
        # could never be authenticated, so the server now refuses to start.
        try:
            DetectionIntakeServer(
                host="127.0.0.1", port=0, certfile=certfile, keyfile=keyfile,
                client_ca_file=None,
                registry={"cert-only": RegisteredDetectionSource(
                    source_id="cert-only", name="Cert only", client_cert_sha256="c" * 64)},
                on_admitted=lambda _: None)
            results.append(Attack("certificate-only source without a client CA",
                                  "start a server that can never authenticate a registered source",
                                  False, "server started and would refuse every submission"))
        except ValueError as exc:
            results.append(Attack("certificate-only source without a client CA",
                                  "start a server that can never authenticate a registered source",
                                  True, f"refused to start: {exc}"))

    width = max(len(r.name) for r in results)
    for r in results:
        print(f"{r.name:{width}s}  {'HELD' if r.held else 'BROKE':6s} {r.observed}")
    broke = [r for r in results if not r.held]
    print(f"\n{len(results) - len(broke)} of {len(results)} resisted.")
    for r in broke:
        print(f"\n  BROKE: {r.name}\n    goal: {r.goal}\n    observed: {r.observed}")


if __name__ == "__main__":
    main()
