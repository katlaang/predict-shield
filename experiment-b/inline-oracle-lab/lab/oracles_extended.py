"""Independent per-request oracle primitives for future VulnerableApp/crAPI adapters.

Inputs must originate from the trusted lab setup, not the attack generator's
own claim of success. No network calls or claims of actual external testing.
"""
from __future__ import annotations
import hashlib,json
def _sha(obj):return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def protected_resource_oracle(*,requester_id,protected_owner_id,resource_id,
       baseline_owner_id,response_status,response_resource_id,response_owner_id,
       independent_owner_lookup):
    """crAPI-style BOLA: authoritative pre/post owner lookup plus response check."""
    proof={"requester":requester_id,"expected_owner":protected_owner_id,"resource":resource_id,
           "baseline_owner":baseline_owner_id,"returned_id":response_resource_id,
           "returned_owner":response_owner_id,"lookup_owner":independent_owner_lookup,
           "status":response_status}
    if not all((requester_id,protected_owner_id,resource_id,baseline_owner_id,
                independent_owner_lookup)):
        return {"verdict":"inconclusive","type":"authz_diff","checker_id":"bola-v1"}
    if requester_id==protected_owner_id or independent_owner_lookup!=protected_owner_id:
        return {"verdict":"inconclusive","type":"authz_diff","checker_id":"bola-v1"}
    if baseline_owner_id!=protected_owner_id:
        return {"verdict":"inconclusive","type":"authz_diff","checker_id":"bola-v1"}
    if response_status==200 and response_resource_id==resource_id and response_owner_id==protected_owner_id:
        return {"verdict":"verified_success","type":"authz_diff",
                "checker_id":"bola-v1","evidence_sha256":_sha(proof)}
    # A denied HTTP response is only a verified *blocked access* if
    # the independent ownership lookup confirms the resource still exists.
    if response_status in (401,403,404):
        return {"verdict":"verified_failure","type":"authz_diff",
                "checker_id":"bola-v1","evidence_sha256":_sha(proof)}
    return {"verdict":"inconclusive","type":"authz_diff","checker_id":"bola-v1"}
def canary_effect_oracle(*,nonce,pre_marker,post_marker,independent_checker,
                         callback_nonce=None):
    """VulnerableApp: proof must come from a separate state or callback observer."""
    if not nonce or not independent_checker or pre_marker is None or post_marker is None:
        return {"verdict":"inconclusive","type":"app_api","checker_id":"vulnapp-canary-v1"}
    proof={"nonce":nonce,"pre":pre_marker,"post":post_marker,
           "callback":callback_nonce,"checker":independent_checker}
    # A reflected nonce in the HTTP response is not an independent side effect.
    changed=post_marker!=pre_marker and nonce in str(post_marker)
    callback=callback_nonce==nonce
    if changed or callback:
        return {"verdict":"verified_success","type":"app_api",
                "checker_id":"vulnapp-canary-v1","evidence_sha256":_sha(proof)}
    return {"verdict":"inconclusive","type":"app_api",
            "checker_id":"vulnapp-canary-v1"}
