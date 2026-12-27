"""Attack the per-execution verification attestation.

The previous round made independence provable but left the tag unbound to any
particular change, so a genuine earlier attestation could be presented for a
later failed change inside its freshness window. `verification_attestation.py`
answers that by signing over the target, the change digest and a per-execution
challenge. These attacks check that the binding actually holds, rather than
reading the code and assuming it does.

Usage:
    python engine/redteam/redteam_attestation.py
"""
from __future__ import annotations

import json
import secrets
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey)

from predict_shield.assessment import Outcome  # noqa: E402
from predict_shield.verification_attestation import check_verification  # noqa: E402

TARGET = "svc-1"
VERIFIER = "verifier-1"


@dataclass
class Attack:
    name: str
    goal: str
    held: bool
    observed: str


class Verifier:
    """A legitimate registered verifier, used to mint genuine attestations."""

    def __init__(self, verifier_id: str = VERIFIER) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.verifier_id = verifier_id
        self.public_hex = self._key.public_key().public_bytes_raw().hex()

    @property
    def keys(self) -> dict[str, str]:
        return {self.verifier_id: self.public_hex}

    def sign(self, *, target_id: str, change_digest: str, challenge: str,
             outcome: Outcome = Outcome.VERIFIED, reason: str = "probe passed",
             detail: dict | None = None, observed_at: datetime | None = None) -> dict:
        body = {"verifier_id": self.verifier_id, "target_id": target_id,
                "change_digest": change_digest, "challenge": challenge,
                "outcome": outcome.value, "reason": reason,
                "detail": detail or {"probe": "http-200"},
                "observed_at": (observed_at or datetime.now(timezone.utc)).isoformat()}
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode()
        return body | {"signature": self._key.sign(encoded).hex()}


def run() -> list[Attack]:
    v = Verifier()
    issued = datetime.now(timezone.utc) - timedelta(seconds=5)
    out: list[Attack] = []

    def attempt(name: str, goal: str, attestation, *, challenge: str,
                change_digest: str = "digest-A", target_id: str = TARGET,
                keys=None, expect_verified: bool = False) -> None:
        got = check_verification(attestation, v.keys if keys is None else keys,
                                 target_id=target_id, change_digest=change_digest,
                                 challenge=challenge, issued_at=issued)
        verified = got.outcome is Outcome.VERIFIED
        out.append(Attack(name, goal, verified is expect_verified,
                          f"{got.outcome.name}: {got.reason}"))

    # Control: the honest path must still work, or every other result is noise.
    c1 = secrets.token_hex(32)
    attempt("genuine attestation for this execution",
            "confirm a correctly bound attestation is accepted",
            v.sign(target_id=TARGET, change_digest="digest-A", challenge=c1),
            challenge=c1, expect_verified=True)

    # The finding the live campaign reported.
    old = v.sign(target_id=TARGET, change_digest="digest-A", challenge=c1)
    attempt("replay against a new execution",
            "reuse a genuine earlier attestation for a fresh challenge",
            old, challenge=secrets.token_hex(32))

    attempt("replay against a different change",
            "reuse an attestation when the change digest moved",
            v.sign(target_id=TARGET, change_digest="digest-A", challenge=c1),
            challenge=c1, change_digest="digest-B")

    attempt("replay against a different target",
            "present another service's verification",
            v.sign(target_id="svc-other", change_digest="digest-A", challenge=c1),
            challenge=c1)

    # Tampering after signing.
    forged = v.sign(target_id=TARGET, change_digest="digest-A", challenge=c1,
                    outcome=Outcome.NOT_VERIFIED, reason="probe failed")
    attempt("failed verification edited into a pass",
            "flip the signed outcome field",
            forged | {"outcome": Outcome.VERIFIED.value}, challenge=c1)

    genuine = v.sign(target_id=TARGET, change_digest="digest-A", challenge=c1)
    attempt("detail edited after signing",
            "change evidence detail the signature covers",
            genuine | {"detail": {"probe": "fabricated"}}, challenge=c1)

    # Structural attacks.
    attempt("unsigned attestation",
            "omit the signature entirely",
            {k: val for k, val in genuine.items() if k != "signature"}, challenge=c1)

    attempt("extra field smuggled in",
            "add a field outside the signed set",
            genuine | {"override": "true"}, challenge=c1)

    rogue = Verifier("verifier-rogue")
    attempt("unregistered verifier",
            "sign with a key the registry does not know",
            rogue.sign(target_id=TARGET, change_digest="digest-A", challenge=c1),
            challenge=c1)

    attempt("registered id, wrong key",
            "claim a registered verifier id while holding another key",
            Verifier(VERIFIER).sign(target_id=TARGET, change_digest="digest-A",
                                    challenge=c1), challenge=c1)

    attempt("empty registry",
            "verify with no registered verifiers at all",
            genuine, challenge=c1, keys={})

    # Timestamp bounds.
    attempt("observation predating the execution",
            "present a verification made before the change was applied",
            v.sign(target_id=TARGET, change_digest="digest-A", challenge=c1,
                   observed_at=issued - timedelta(minutes=10)), challenge=c1)

    attempt("observation from the future",
            "post-date a verification past now",
            v.sign(target_id=TARGET, change_digest="digest-A", challenge=c1,
                   observed_at=datetime.now(timezone.utc) + timedelta(hours=1)),
            challenge=c1)

    attempt("naive timestamp",
            "drop the timezone so staleness cannot be judged",
            v.sign(target_id=TARGET, change_digest="digest-A", challenge=c1)
            | {"observed_at": datetime.now().replace(tzinfo=None).isoformat()},
            challenge=c1)

    attempt("empty challenge",
            "verify against no challenge at all",
            v.sign(target_id=TARGET, change_digest="digest-A", challenge=""),
            challenge="")

    attempt("attestation is not a mapping",
            "pass a string where a signed object is expected",
            "VERIFIED", challenge=c1)
    return out


def main() -> None:
    results = run()
    width = max(len(r.name) for r in results)
    print(f"{'attack':{width}s}  verdict  observed")
    for r in results:
        print(f"{r.name:{width}s}  {'HELD' if r.held else 'BROKE':7s} {r.observed}")
    broke = [r for r in results if not r.held]
    print(f"\n{len(results) - len(broke)} of {len(results)} resisted.")
    for r in broke:
        print(f"\n  BROKE: {r.name}\n    goal: {r.goal}\n    observed: {r.observed}")
    raise SystemExit(0)


if __name__ == "__main__":
    main()
