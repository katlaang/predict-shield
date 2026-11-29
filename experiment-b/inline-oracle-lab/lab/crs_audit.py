"""Fail-closed parser for ModSecurity JSON audit records with trial-header join."""
from __future__ import annotations
import json,argparse
from pathlib import Path

def parse_document(doc):
    txn=doc.get("transaction",{})
    req=txn.get("request",{})
    headers=req.get("headers",{})
    ids=[str(v) for k,v in headers.items() if k.lower()=="x-trial-id"] if isinstance(headers,dict) else []
    if len(ids)!=1 or not ids[0]:return None
    messages=txn.get("messages",[]) or []
    rules=sorted({str(m.get("details",{}).get("ruleId")) for m in messages if
                  isinstance(m,dict) and m.get("details",{}).get("ruleId") is not None})
    score=txn.get("producer",{}).get("inbound_anomaly_score")
    return {"trial_id":ids[0],"crs_matched_rules":rules,
            "crs_score":float(score) if score is not None else None,
            "transaction_id":txn.get("unique_id") or txn.get("id")}

def load_audit(path):
    raw=Path(path).read_text()
    try:
        obj=json.loads(raw)
        docs=obj if isinstance(obj,list) else [obj]
    except json.JSONDecodeError:
        docs=[json.loads(s) for s in raw.splitlines() if s.strip()]
    result={}
    for doc in docs:
        row=parse_document(doc)
        if row is None:continue
        if row["trial_id"] in result:raise ValueError("Duplicate trial ID in audit")
        result[row["trial_id"]]=row
    return result

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("audit");p.add_argument("--out",required=True)
    a=p.parse_args()
    Path(a.out).write_text(json.dumps(load_audit(a.audit),indent=2,sort_keys=True)+"\n")
