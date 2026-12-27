"""Validate a verifier's signed response for one specific execution challenge."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping

from .assessment import Outcome

FIELDS = frozenset(("verifier_id", "target_id", "change_digest", "challenge",
                    "outcome", "reason", "detail", "observed_at", "signature"))
KEY = re.compile(r"[0-9a-f]{64}")
SIGNATURE = re.compile(r"[0-9a-f]{128}")


@dataclass(frozen=True)
class CheckedVerification:
    outcome: Outcome
    reason: str
    detail: dict


def valid_verifier_keys(keys: Mapping[str, str] | None) -> bool:
    return (isinstance(keys, Mapping) and bool(keys)
            and all(isinstance(name, str) and name and isinstance(key, str)
                    and KEY.fullmatch(key) for name, key in keys.items()))


def check_verification(attestation: object, keys: Mapping[str, str] | None, *,
                       target_id: str, change_digest: str, challenge: str,
                       issued_at: datetime | None = None) -> CheckedVerification:
    """Accept only a registered signature over the exact target, change and challenge."""
    def refuse(reason: str) -> CheckedVerification:
        return CheckedVerification(Outcome.NOT_VERIFIED, "verification refused: " + reason, {})

    if not valid_verifier_keys(keys):
        return refuse("no valid verifier registry")
    if not challenge or not isinstance(attestation, dict) or set(attestation) != FIELDS:
        return refuse("response is not a signed verification attestation")
    text = FIELDS - {"detail"}
    if any(not isinstance(attestation[k], str) for k in text):
        return refuse("malformed attestation fields")
    if not isinstance(attestation["detail"], dict):
        return refuse("malformed attestation detail")
    key = keys.get(attestation["verifier_id"])
    if not key:
        return refuse("verifier is not registered")
    if (attestation["target_id"] != target_id
            or attestation["change_digest"] != change_digest
            or attestation["challenge"] != challenge):
        return refuse("attestation is for a different change or execution")
    if not SIGNATURE.fullmatch(attestation["signature"]):
        return refuse("invalid signature encoding")
    body = {k: v for k, v in attestation.items() if k != "signature"}
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return refuse("signature verification is unavailable")
    try:
        # Match the canonical representation used by the signed handoff.
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode()
        observed = datetime.fromisoformat(attestation["observed_at"])
        outcome = Outcome(attestation["outcome"])
        if observed.tzinfo is None:
            return refuse("observation timestamp needs a timezone")
        if issued_at is not None and (observed < issued_at or
                observed > datetime.now(timezone.utc)):
            return refuse("observation is outside this execution")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            bytes.fromhex(attestation["signature"]), encoded)
    except (ValueError, TypeError, OverflowError, RecursionError, InvalidSignature):
        return refuse("invalid signature, timestamp or payload")
    detail = dict(attestation["detail"], verifier_id=attestation["verifier_id"])
    return CheckedVerification(outcome, attestation["reason"], detail)
