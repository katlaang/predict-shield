"""Read-only Ed25519-verified, bounded profile override for live frozen model.

The runtime can verify but cannot sign approvals. This extension models a
*simulated* release approval, not a measured real software release.
"""
from __future__ import annotations
import copy,hashlib,json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()
def verify_approved_profile(path,pubkey_hex,original_freeze,expected_app_digest,base_profile):
    if not pubkey_hex or not expected_app_digest:raise PermissionError("Approval trust roots missing")
    data=json.loads(Path(path).read_text())
    claims=data["claims"]
    signature=bytes.fromhex(data["signature"])
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).verify(signature,canonical(claims))
    if claims.get("frozen_model_sha256")!=original_freeze:
        raise PermissionError("Approval model mismatch")
    if claims.get("app_digest")!=expected_app_digest:
        raise PermissionError("Approval applies to a different application image")
    if not claims.get("release_id") or not claims.get("independent_validation_digest"):
        raise PermissionError("Missing release or validation provenance")
    additions=claims.get("new_fields")
    if not isinstance(additions,dict):raise PermissionError("New fields must be a dict")
    if len(additions)>int(claims.get("max_new_fields",-1)):
        raise PermissionError("Field expansion budget exceeded")
    copied=copy.deepcopy(base_profile)
    for full_name,profile in additions.items():
        if full_name in copied["fields"]:raise PermissionError("Cannot silently replace existing field profile")
        path,*_=full_name.rsplit("|",1)
        if not path or path not in copied["paths"]:raise PermissionError("Unapproved route")
        if not isinstance(profile,dict) or not isinstance(profile.get("chars"),list):
            raise PermissionError("Malformed field profile")
        if profile.get("min",0)<0 or profile.get("max",-1)<profile["min"]:
            raise PermissionError("Invalid value distribution")
        copied["fields"][full_name]=profile
    return copied,digest(claims)
