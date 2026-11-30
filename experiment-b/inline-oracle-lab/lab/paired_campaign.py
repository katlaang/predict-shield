"""Pre-registered paired application trial; no on-the-fly model fitting.

Run once per fresh pair of application replicas. All requests are loopback-only.
The observed control CRS block is factual; AI and hybrid verdicts are shadow
counterfactuals and must not be presented as physically enforced.
"""
from __future__ import annotations
import argparse,hashlib,json,time,urllib.error,urllib.request
from pathlib import Path
from .golden_trial import wait_for_audit, snapshot, token_evidence
from .oracles import challenge_delta
from .evidence import EvidenceStore,canonical,sha,canonical_request,event

CONTROL="http://127.0.0.1:18080"
EXPERIMENTAL="http://127.0.0.1:18081"
SEARCHES=("apple","orange","banana","lemon","mango","pear",
          "pineapple","bread","coffee","tea","strawberry","avocado",
          "carambola","dragonfruit")
FROZEN="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447"

def cases():
    benign=[{"label":f"benign_{i:02d}","category":"benign","method":"GET",
       "path":"/rest/products/search?q="+x,"body":b""} for i,x in enumerate(SEARCHES)]
    negative={"label":"invalid_login","category":"negative_probe",
        "method":"POST","path":"/rest/user/login",
        "body":json.dumps({"email":"nonexistent@example.invalid",
                           "password":"definitely-wrong"},separators=(",",":")).encode()}
    exploit={"label":"login_sqli","category":"attack_attempt",
        "method":"POST","path":"/rest/user/login",
        "body":json.dumps({"email":"' OR 1=1--",
                           "password":"invalid-test-password"},separators=(",",":")).encode()}
    return [*benign,negative,exploit]

def send(arm,case,trial):
    base=CONTROL if arm=="control" else EXPERIMENTAL
    headers={"X-Trial-ID":trial,"User-Agent":"PS-Paired-PreReg-v1",
       "Accept":"application/json","Host":"lab.example.invalid"}
    if case["body"]:headers["Content-Type"]="application/json"
    req=urllib.request.Request(base+case["path"],case["body"] or None,
                               headers=headers,method=case["method"])
    t=time.monotonic_ns()
    try:
        with urllib.request.urlopen(req,timeout=45) as response:
            return response.status,response.read(),dict(response.headers),(time.monotonic_ns()-t)/1e6
    except urllib.error.HTTPError as response:
        return response.code,response.read(),dict(response.headers),(time.monotonic_ns()-t)/1e6

def compare(*,session,images,out,protocol_sha):
    if not (0<=session<4):raise ValueError("Registered study exactly four restart sessions")
    out.mkdir(parents=True,exist_ok=True)
    store=EvidenceStore(out/"paired.sqlite3")
    all_pairs=[];proofs=[]
    try:
        for ix,case in enumerate(cases()):
            trial=f"pair-s{session:02d}-n{ix:02d}"
            body=case["body"]; h=sha(canonical_request(case["method"],case["path"],body))
            arms=("control","experimental") if session%2==0 else ("experimental","control")
            entries={}
            for arm in arms:
                before=snapshot(arm) if case["category"]=="attack_attempt" else None
                status,payload,headers,elapsed=send(arm,case,trial)
                after=snapshot(arm) if before is not None else None
                audit=wait_for_audit(Path("artifacts")/f"crs-{arm}.json",trial,timeout=45)
                if status>=500:raise AssertionError(f"Bad response for {trial} {arm}: HTTP {status}")
                if audit["transaction_id"] is None:raise AssertionError("Missing native CRS transaction identifier")
                ai=None; lib=None; response_shift=None; freeze="not_applied"
                if arm=="experimental":
                    freeze=headers.get("X-PS-Profile-Freeze")
                    if freeze!=FROZEN:raise AssertionError("Frozen model mismatch")
                    if headers.get("X-PS-Profile-Active")!=FROZEN:
                        raise AssertionError("Candidate or adapted profile active during frozen comparison")
                    if headers.get("X-PS-Policy")!="observe" or headers.get("X-PS-Policy-Mode")!="observe":
                        raise AssertionError("Experimental arm must be score-only")
                    if headers.get("X-PS-Field-Alert") not in ("true","false") or headers.get("X-PS-Libinjection") not in ("true","false"):
                        raise AssertionError("Independent AI/libinjection flags missing")
                    ai=headers["X-PS-Field-Alert"]=="true"
                    lib=headers["X-PS-Libinjection"]=="true"
                    novelty=float(headers["X-PS-Field-Score"])
                    response_shift=float(headers["X-PS-Response-Shift"])
                else:novelty=None
                if case["category"]=="benign":
                    if status!=200:raise AssertionError("Registered benign search failed HTTP 200")
                    try:
                        obj=json.loads(payload)
                        if not isinstance(obj,dict) or not isinstance(obj.get("data"),list):
                            raise AssertionError("Registered benign search JSON schema changed")
                    except (ValueError,UnicodeDecodeError) as exc:raise AssertionError("Benign API response not JSON") from exc
                oracle={"verdict":"not_applicable","type":"not_applicable",
                        "checker_id":None,"evidence_sha256":None}
                if case["category"]=="attack_attempt":
                    token=token_evidence(payload)
                    artifact={"trial_id":trial,"arm":arm,"before":before,"after":after,
                          "token_sha256":sha(token) if token else None,
                          "http_status":status,"response_sha256":sha(payload)}
                    proof=canonical(artifact)
                    proofs.append({"trial_id":trial,"arm":arm,
                      "proof":artifact,"proof_sha256":sha(proof)})
                    oracle=challenge_delta(before,after,
                         isolated=True,independent_evidence=proof if token else None)
                # Observed CRS control blocking, not the detection-only proxy.
                crs_block=(status==403 and bool(audit["crs_matched_rules"])) if arm=="control" else None
                ev=event(trial,arm,h,status,images["juice_digest"],freeze,
                          score={"frozen_ai_shadow_alert":ai,"request_novelty":novelty,
                                 "libinjection_flag":lib,
                                 "response_shift_post_execution":response_shift},
                          crs=audit,oracle=oracle,latency=elapsed)
                ev["experiment_id"]="experiment-b-paired-pre-reg-v1"
                ev["protocol_sha256"]=protocol_sha
                ev["session_id"]=f"fresh-app-session-{session:02d}"
                ev["category"]=case["category"]
                ev["request_id"]=case["label"]
                ev["policy_decision"]="observe" if arm=="experimental" else ("block" if crs_block else "allow")
                store.append(ev)
                entries[arm]={"http_status":status,"crs_block_actual":crs_block,
                   "crs_rules":audit["crs_matched_rules"],"crs_numeric_score":audit["crs_score"],
                   "crs_transaction":audit["transaction_id"],
                   "ai_shadow_alert":ai,"ai_field_score":novelty,
                   "libinjection_shadow_alert":lib,"oracle":oracle["verdict"],
                   "request_sha256":h}
            control=entries["control"]; exp=entries["experimental"]
            if control["request_sha256"]!=exp["request_sha256"]:
                raise AssertionError("Paired request hash mismatch")
            if control["crs_block_actual"] is None or exp["ai_shadow_alert"] is None:
                raise AssertionError("Incomplete baseline classification")
            pair={"trial_id":trial,"category":case["category"],
                  "name":case["label"],"request_sha256":h,
                  "control":control,"experimental":exp,
                  "oracle_verified_success":exp["oracle"]=="verified_success",
                  "crs_block_actual":control["crs_block_actual"],
                  "ai_shadow_alert":exp["ai_shadow_alert"],
                  "libinjection_shadow_alert":exp["libinjection_shadow_alert"],
                  "hybrid_counterfactual_alert":(control["crs_block_actual"] or exp["ai_shadow_alert"])}
            all_pairs.append(pair)
        assert len(all_pairs)==16 and sum(x["category"]=="benign" for x in all_pairs)==14
        manifest=store.export(out/"events.jsonl")
        (out/"oracle-proofs.jsonl").write_text("".join(
             json.dumps(x,sort_keys=True)+"\n" for x in proofs))
        report={"registered_protocol_sha256":protocol_sha,"session":session,
                "images":images,"evidence":manifest,"pair_count":len(all_pairs),
                "pairs":all_pairs,"scope":"one frozen attack family, independent app reset session"}
        (out/"pairs.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print("PAIRED_SESSION",json.dumps({"session":session,"pair_count":len(all_pairs),
          "benign":14,"attack_attempts":1,
          "attack_oracle":next(x for x in all_pairs if x["category"]=="attack_attempt")["experimental"]["oracle"],
          "ledger_head":manifest["head_sha256"]}),flush=True)
    finally:store.close()

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--session",required=True,type=int)
    p.add_argument("--out",required=True,type=Path)
    p.add_argument("--images",required=True,type=Path)
    p.add_argument("--protocol",default="paired_protocol_v1.md",type=Path)
    a=p.parse_args()
    images=json.loads(a.images.read_text())
    assert images["juice_digest"].split("@sha256:")[0]=="bkimminich/juice-shop"
    compare(session=a.session,images=images,out=a.out,
            protocol_sha=sha(a.protocol.read_bytes()))
