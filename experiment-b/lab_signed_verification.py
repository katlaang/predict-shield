"""Ephemeral signing adapter for local experiment-b labs only.

Production deployments must obtain attestations from a separately operated
verifier. This helper deliberately keeps its test key in the lab process.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from predict_shield.change_execution import Verification, apply_change
from predict_shield.event_cve_quarantine_handoff import sign_verification


def apply_lab_change(*, verify, **kwargs):
    if kwargs["target"].environment != "lab":
        raise ValueError("The ephemeral verification signer is restricted to lab targets")
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def attest(**context):
        result = verify()
        if not isinstance(result, Verification):
            raise TypeError("Lab verification must return a Verification")
        return sign_verification(private_key=key, verifier_id="lab-verifier",
                                 outcome=result.outcome, reason=result.reason,
                                 detail=result.detail, **context)

    return apply_change(verify=attest, verifier_keys={"lab-verifier": public}, **kwargs)
