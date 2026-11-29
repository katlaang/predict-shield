"""Conservative app-state oracles. No scanner finding is exploit success."""
from __future__ import annotations
from hashlib import sha256
def challenge_states(doc):
    arr=doc.get("data",doc.get("challenges",[]))
    if not isinstance(arr,list):raise ValueError("missing challenge array")
    return {str(x.get("key") or x.get("name") or x.get("id")):bool(x.get("solved",False)) for x in arr if isinstance(x,dict)}
def challenge_delta(before,after,*,isolated=False,independent_evidence=None):
    a,b=challenge_states(before),challenge_states(after)
    changed=sorted(k for k in a.keys()&b.keys() if not a[k] and b[k])
    if not changed or not isolated or not independent_evidence:
        return {"verdict":"inconclusive","type":"app_api","checker_id":"juice-delta-v1",
                "evidence_sha256":None,"changed":changed,
                "note":"Challenge flip alone does not identify a successful request"}
    return {"verdict":"verified_success","type":"app_api","checker_id":"juice-delta-v1",
            "evidence_sha256":sha256(independent_evidence).hexdigest(),"changed":changed}
def authz_oracle(requester,owner,returned_owner,status,proof=None):
    if requester!=owner and returned_owner==owner and status==200 and proof:
        return {"verdict":"verified_success","type":"authz_diff","checker_id":"ownership-v1",
                "evidence_sha256":sha256(proof).hexdigest()}
    return {"verdict":"inconclusive","type":"authz_diff","checker_id":"ownership-v1","evidence_sha256":None}
