"""Registered AUTH-1: legitimate successful/failed authentication paired trial.

No attacks. Non-malicious login attempts independently validated on the
detection-only replica; actual CRS blocks on equivalent requests count as
false blocks. Frozen AI is shadow-only.
"""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path
from .golden_trial import wait_for_audit
from .paired_campaign import send,CONTROL,EXPERIMENTAL,FROZEN
from .evidence import EvidenceStore,canonical,sha,canonical_request,event

ACCOUNTS=(
 ("admin@juice-sh.op","admin123"),
 ("jim@juice-sh.op","ncc-1701"),
 ("bender@juice-sh.op","OhG0dPlease1nsertLiquor!"),
 ("john@juice-sh.op","y&x5Z#f6W532Z4445#Ae2HkwZVyDb7&oCUaDzFU")
)
FAILED=(
 ("dem0@juice-sh.op","demo"),
 ("demo@juice-sh.op","wrong-password"),
 ("",""),
 ("nonexistent@example.invalid","definitely-wrong")
)
def registered():
    cases=[]
    for i,(email,password) in enumerate(ACCOUNTS):
        cases.append({"category":"legitimate_successful_login","name":f"login_valid_{i}",
          "method":"POST","path":"/rest/user/login",
          "body":json.dumps({"email":email,"password":password},separators=(",",":")).encode(),
          "expected_email":email,"expected_http":200})
    for i,(email,password) in enumerate(FAILED):
        cases.append({"category":"legitimate_failed_login","name":f"login_wrong_{i}",
          "method":"POST","path":"/rest/user/login",
          "body":json.dumps({"email":email,"password":password},separators=(",",":")).encode(),
          "expected_email":None,"expected_http":401})
    cases.append({"category":"legitimate_search","name":"healthy_search",
      "method":"GET","path":"/rest/products/search?q=apple","body":b"",
      "expected_email":None,"expected_http":200})
    return cases

def auth_response(status,payload,case):
    if status!=case["expected_http"]:
        raise AssertionError(f"Unreliable benign ground truth for {case['name']} (status {status})")
    if case["category"]=="legitimate_failed_login":
        # Juice Shop's HTTP 401 auth failure may be plain text, not JSON.
        # Require absence of any issued JWT or authentication object.
        try:failed=json.loads(payload)
        except ValueError:failed={"message":payload.decode("utf-8","replace")}
        if isinstance(failed,dict) and ((failed.get("authentication") or {}).get("token") or failed.get("token")):
            raise AssertionError("Invalid login unexpectedly returned authentication token")
        return None
    try:obj=json.loads(payload)
    except ValueError as exc:raise AssertionError("Expected JSON response absent") from exc
    if case["category"]=="legitimate_search":
        if not isinstance(obj.get("data"),list):raise AssertionError("Search schema invalid")
        return None
    auth=obj.get("authentication") or {}
    token=auth.get("token")
    if case["category"]=="legitimate_successful_login":
        if not isinstance(token,str) or len(token)<=20 or auth.get("umail")!=case["expected_email"]:
            raise AssertionError("Legitimate login independently not authenticated as expected")
        return sha(token.encode())
    if token:raise AssertionError("Invalid login unexpectedly returned valid token")
    return None

def run(session,images,out,protocol):
    if session not in range(4):raise AssertionError("Unregistered app session")
    out.mkdir(parents=True,exist_ok=True)
    store=EvidenceStore(out/"auth.sqlite3")
    records=[];proofs=[]
    try:
        for i,case in enumerate(registered()):
            trial=f"auth-s{session}-n{i:02d}"
            h=sha(canonical_request(case["method"],case["path"],case["body"]))
            arms=("control","experimental") if session%2==0 else ("experimental","control")
            pair={}
            for arm in arms:
                status,payload,headers,latency=send(arm,case,trial)
                audit=wait_for_audit(Path("artifacts")/f"crs-{arm}.json",trial,timeout=45)
                if not audit["transaction_id"]:raise AssertionError("No CRS transaction identifier")
                if status>=500:raise AssertionError("App or WAF failure "+str(status))
                if arm=="experimental":
                    proof=auth_response(status,payload,case)
                    if headers.get("X-PS-Profile-Freeze")!=FROZEN or headers.get("X-PS-Profile-Active")!=FROZEN:
                        raise AssertionError("Model freeze or active profile altered")
                    if headers.get("X-PS-Policy")!="observe" or headers.get("X-PS-Policy-Mode")!="observe":
                        raise AssertionError("AI not in shadow mode")
                    if headers.get("X-PS-Field-Alert") not in ("true","false") or headers.get("X-PS-Libinjection") not in ("true","false"):
                        raise AssertionError("Score flags missing")
                    ai=headers["X-PS-Field-Alert"]=="true"
                    lib=headers["X-PS-Libinjection"]=="true"
                    novelty=float(headers["X-PS-Field-Score"])
                    crs_block=None
                    proof_record={"trial":trial,"kind":case["category"],
                         "status":status,"expected_email":case["expected_email"],
                         "token_sha256":proof,
                         "raw_response_sha256":sha(payload)}
                    proofs.append(proof_record)
                else:
                    crs_block=status==403 and bool(audit["crs_matched_rules"])
                    if not crs_block and status!=case["expected_http"]:
                        raise AssertionError(f"Control auth mismatch case={case['name']} actual={status} expected={case['expected_http']} crs_rules={audit['crs_matched_rules']}")
                    ai=lib=novelty=None
                e=event(trial,arm,h,status,images["juice_digest"],
                    FROZEN if arm=="experimental" else "not_applied",
                    score={"ai_shadow_alert":ai,"request_novelty":novelty,
                           "libinjection_flag":lib},
                    crs=audit,oracle={"verdict":"not_applicable",
                         "type":"legitimate_authentication", "checker_id":None,
                         "evidence_sha256":None},latency=latency)
                e["experiment_id"]="experiment-b-auth-v1"
                e["session_id"]=f"fresh-auth-session-{session}"
                e["category"]=case["category"]
                e["protocol_sha256"]=protocol
                e["policy_decision"]="observe" if arm=="experimental" else ("block" if crs_block else "allow")
                store.append(e)
                pair[arm]={"http_status":status,"request_sha256":h,
                    "crs_matched_rules":audit["crs_matched_rules"],
                    "crs_transaction_id":audit["transaction_id"],
                    "crs_block_actual":crs_block,
                    "ai_shadow_alert":ai,"libinjection_shadow_alert":lib,
                    "novelty":novelty}
            if pair["control"]["request_sha256"]!=pair["experimental"]["request_sha256"]:
                raise AssertionError("Paired hash mismatch")
            record={"trial_id":trial,"category":case["category"],"name":case["name"],
               "control":pair["control"],"experimental":pair["experimental"],
               "crs_block_actual":pair["control"]["crs_block_actual"],
               "ai_shadow_alert":pair["experimental"]["ai_shadow_alert"],
               "libinjection_shadow_alert":pair["experimental"]["libinjection_shadow_alert"]}
            record["hybrid_shadow_alert"]=record["crs_block_actual"] or record["ai_shadow_alert"]
            records.append(record)
        if len(records)!=9:raise AssertionError("Not 9 cases")
        manifest=store.export(out/"auth.jsonl")
        (out/"auth-proofs.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in proofs))
        (out/"auth-pairs.json").write_text(json.dumps({"session":session,"protocol_sha256":protocol,
          "images":images,"ledger":manifest,"pairs":records},sort_keys=True,indent=2)+"\n")
        print("AUTH_SESSION",json.dumps({"session":session,
          "pairs":len(records),"crs_false_blocks":sum(x["crs_block_actual"] for x in records),
          "ai_false_alerts":sum(x["ai_shadow_alert"] for x in records)}),flush=True)
    finally:store.close()
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--session",type=int,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--images",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=Path("auth_protocol_v2.md"))
    a=p.parse_args()
    run(a.session,json.loads(a.images.read_text()),a.out,sha(a.protocol.read_bytes()))
