"""Correlate actual ModSecurity JSON audit transactions by X-Trial-ID.

Rule ID lists reflect recorded rule matches. Never guess a numeric CRS score.
"""
from __future__ import annotations
import argparse,json,re
from pathlib import Path
def docs(text):
    decoder=json.JSONDecoder();pos=0
    while pos<len(text):
        while pos<len(text) and text[pos].isspace():pos+=1
        if pos==len(text):break
        obj,end=decoder.raw_decode(text,pos);pos=end
        if isinstance(obj,list):
            yield from obj
        else:yield obj
def parse(txn):
    txn=txn.get("transaction",txn)
    req=txn.get("request",{})
    hs=req.get("headers",{})
    ids=[]
    if isinstance(hs,dict):
        ids=[str(v) for k,v in hs.items() if k.lower()=="x-trial-id"]
    elif isinstance(hs,list):
        ids=[str(h.get("value","")) for h in hs if isinstance(h,dict) and str(h.get("name","")).lower()=="x-trial-id"]
    if len(ids)!=1 or not ids[0]:return None
    matched=[]
    score=None
    for msg in txn.get("messages",[]):
        if not isinstance(msg,dict):continue
        detail=msg.get("details") or {}
        if detail.get("ruleId") is not None:matched.append(str(detail["ruleId"]))
        info=" ".join(str(msg.get(k,"")) for k in ("message","data"))+" "+str(detail.get("data",""))
        found=re.search(r"(?:Total Inbound Anomaly Score|Inbound Anomaly Score)\s*:\s*(\d+)",info,re.I)\n        if not found and str(detail.get("ruleId"))=="949110":\n            found=re.search(r"Total Score:\\s*(\\d+)",str(msg.get("message","")),re.I)
        if found:score=float(found.group(1))
    return {"trial_id":ids[0],"crs_matched_rules":sorted(set(matched)),
      "crs_score":score,"transaction_id":txn.get("unique_id") or txn.get("id"),
      "audit_response_status":txn.get("response",{}).get("http_code")}
def read(path):
    result={}
    for obj in docs(Path(path).read_text(errors="replace")):
        d=parse(obj)
        if d is None:continue
        if d["trial_id"] in result:raise ValueError("duplicate audit ID "+d["trial_id"])
        result[d["trial_id"]]=d
    return result
if __name__=="__main__":
    a=argparse.ArgumentParser();a.add_argument("path");a.add_argument("--out")
    opts=a.parse_args();d=read(opts.path)
    s=json.dumps(d,indent=2,sort_keys=True)
    if opts.out:Path(opts.out).write_text(s+"\n")
    else:print(s)
