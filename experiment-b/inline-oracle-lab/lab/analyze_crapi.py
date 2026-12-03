"""CRAPI-BOLA-1 preregistered case accounting from independently collected live
owner/nonowner observations. No attack success inferred from a payload.
"""
from __future__ import annotations
import argparse,json
from pathlib import Path
from .evidence import EvidenceStore,canonical,sha
from .analyze_paired import wilson
KEYS=("crs_block_actual","ai_shadow_alert","libinjection_shadow_alert","hybrid_shadow_alert")
def rate(rows,key):
    n=len(rows);k=sum(bool(x[key]) for x in rows)
    return {"positive":k,"total":n,"rate":k/n if n else None,
            "wilson_95_descriptive":wilson(k,n)}
def report(root,protocol):
    doc=json.loads((root/"pairs.json").read_text())
    if doc["protocol_sha256"]!=sha(protocol.read_bytes()):raise AssertionError("Protocol changed")
    rows=doc["pairs"]
    if len(rows)!=4:raise AssertionError("Missing registered cases")
    ids=[r["trial_id"] for r in rows]
    if len(set(ids))!=4:raise AssertionError("Duplicate cases")
    if [r["category"] for r in rows]!=[
        "legitimate_owner_access","unauthorized_cross_owner_access",
        "legitimate_owner_access","unauthorized_cross_owner_access"]:
        raise AssertionError("Registered case order changed")
    db=EvidenceStore(root/"evidence.sqlite3")
    proof=db.verify();db.close()
    if proof["records"]!=8 or proof["head_sha256"]!=doc["chain"]["head_sha256"]:
        raise AssertionError("Ledger incomplete/corrupt")
    if sha((root/"evidence.jsonl").read_bytes())!=doc["chain"]["jsonl_sha256"]:
        raise AssertionError("JSONL mismatch")
    allproof=[json.loads(x) for x in (root/"owner-proof.jsonl").read_text().splitlines()]
    if len(allproof)!=8:raise AssertionError("Missing independent ownership records")
    for p in allproof:
        if sha(canonical(p["proof"]))!=p["sha256"]:
            raise AssertionError("Independently hashed proof mismatch")
    for r in rows:
        c,e=r["control"],r["experimental"]
        if c["hash"]!=e["hash"] or c["auth_sha256"]!=e["auth_sha256"]:
            raise AssertionError("Paired request/authorization mismatch")
        if e["ai_shadow_alert"] is None or c["crs_block_actual"] is None:
            raise AssertionError("Missing classification")
    benign=[r for r in rows if r["category"]=="legitimate_owner_access"]
    attempts=[r for r in rows if r["category"]=="unauthorized_cross_owner_access"]
    verified=[r for r in attempts if r["oracle_success"]]
    misses=[r for r in verified if not r["crs_block_actual"]]
    outcome={"protocol_sha256":doc["protocol_sha256"],"images":doc["images"],
       "cases":len(rows),"physical_requests":8,"benign_owner_actions":len(benign),
       "unauthorized_attempts":len(attempts),
       "verified_successes":len(verified),
       "inconclusive_attempts":len(attempts)-len(verified),
       "classifiers":{key:{"verified_exploit_alerts":rate(verified,key),
                         "authorized_owner_alerts":rate(benign,key)} for key in KEYS},
       "incremental_ai":{"caught_crs_missed_verified_exploits":sum(r["ai_shadow_alert"] for r in misses),
                         "crs_missed_verified_exploits":len(misses),
                         "rate":sum(r["ai_shadow_alert"] for r in misses)/len(misses) if misses else None},
       "scope":"exploratory, two owners and two nonowner actions on same read-only backend",
       "limitation":"Frozen request novelty lacks requester identity or authoritative ownership. No production significance."}
    (root/"crapi-analysis.json").write_text(json.dumps(outcome,sort_keys=True,indent=2)+"\n")
    print("CRAPI_SUMMARY",json.dumps({"verified_successes":len(verified),
       "crs_blocked":sum(r["crs_block_actual"] for r in verified),
       "ai_flagged_verified":sum(r["ai_shadow_alert"] for r in verified),
       "ai_flagged_authorized":sum(r["ai_shadow_alert"] for r in benign),
       "delta_ai":outcome["incremental_ai"]}),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=Path("crapi_paired_protocol_v1.md"))
    a=p.parse_args();report(a.out,a.protocol)
