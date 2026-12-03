"""CTX-0 trusted pre-request context envelope.

Verifier takes a pinned, independently provisioned Ed25519 public key.
The caller cannot assert context credibility with an HTTP header. This is an
integration primitive; actual crAPI identity service has NOT signed any events.
"""
from __future__ import annotations
import base64,json,time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from context_features import TrustedContext

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def verify_envelope(envelope,*,public_key:bytes,expected_audience:str,
                    now:int|None=None,maximum_age_seconds:int=120):
    if not isinstance(envelope,dict) or set(envelope)!={"claims","signature_b64"}:
        raise PermissionError("Malformed authenticated envelope")
    claims=envelope["claims"]
    if not isinstance(claims,dict):raise PermissionError("Malformed claims")
    try:
        sig=base64.b64decode(envelope["signature_b64"],validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(sig,canonical(claims))
    except (ValueError,TypeError) as exc:
        raise PermissionError("Invalid context signature") from exc
    except Exception as exc:
        raise PermissionError("Invalid context signature") from exc
    if claims.get("issuer")!="independent-identity-service":
        raise PermissionError("Untrusted issuer")
    if claims.get("audience")!=expected_audience:
        raise PermissionError("Audience mismatch")
    if claims.get("purpose")!="pre_request_authentication_context":
        raise PermissionError("Only pre-request claims are accepted")
    t=int(time.time()) if now is None else now
    issued=claims.get("issued_at")
    expiry=claims.get("expires_at")
    if not isinstance(issued,int) or not isinstance(expiry,int):
        raise PermissionError("Invalid signed timestamps")
    if issued>t+5 or t>=expiry or expiry-issued>maximum_age_seconds or issued<t-maximum_age_seconds:
        raise PermissionError("Expired or implausible context")
    if not isinstance(claims.get("nonce"),str) or len(claims["nonce"])<12:
        raise PermissionError("Missing unique signed context nonce")
    c=TrustedContext.from_trusted_event(claims.get("context",{}),verified_provenance=True)
    if c.requires_review():
        return {"decision":"abstain_and_review","context":None,
                "reason":"missing_prior_authorized_context"}
    return {"decision":"verified_context_only","context":c,
            "reason":"signature_valid"}
