"""Paired local Golden Trial. Never substitutes attacks attempted for exploit successes."""
from __future__ import annotations
import argparse,hashlib,json,time,uuid,urllib.request,urllib.error
from pathlib import Path
from .evidence import EvidenceStore,sha,canonical_request,event
from .crs_audit import read
from .oracles import challenge_delta
URLS={"control":"http://127.0.0.1:18080","experimental":"http://127.0.0.1:18081"}
APPS={"control":"http://127.0.0.1:19001","experimental":"http://127.0.0.1:19002"}
def request(base,method,target,body,trial):
    headers={"X-Trial-ID":trial,"User-Agent":"PS-Authorized-Lab/1.0","Accept":"application/json","Host":"lab.example.invalid"}
    if body:headers["Content-Type"]="application/json"
    t_send=time.time()
    start=time.monotonic_ns()
    req=urllib.request.Request(base+target,data=body or None,method=method,headers=headers)
    try:
        with urllib.request.urlopen(req,timeout=60) as r:
            payload=r.read()
            return r.status,payload,dict(r.headers),round((time.monotonic_ns()-start)/1e6,3),t_send,time.time()
    except urllib.error.HTTPError as e:
        payload=e.read()
        return e.code,payload,dict(e.headers),round((time.monotonic_ns()-start)/1e6,3),t_send,time.time()
def snapshot(arm):
    req=urllib.request.Request(APPS[arm]+"/api/Challenges/",headers={"Accept":"application/json"})
    with urllib.request.urlopen(req,timeout=60) as r:return json.loads(r.read())
def wait_for_audit(path,trial,timeout=30):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            records=read(path)
            if trial in records:return records[trial]
        except (OSError,json.JSONDecodeError):
            pass
        time.sleep(.5)
    raise AssertionError("Missing CRS audit transaction for "+trial+" at "+str(path))
def token_evidence(payload):
    try:
        obj=json.loads(payload)
        auth=obj.get("authentication") or {}
        token=auth.get("token")
        if isinstance(token,str) and len(token)>20:return token.encode()
    except (UnicodeError,ValueError,TypeError,AttributeError):pass
    return None
def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,default=Path("artifacts"))
    p.add_argument("--image-manifest",type=Path,required=True);args=p.parse_args()
    out=args.out;out.mkdir(parents=True,exist_ok=True)
    images=json.loads(args.image_manifest.read_text())
    if not images.get("juice_digest") or not images.get("crs_digest"):
        raise AssertionError("Immutable image manifest missing")
    cases=[
      ("benign-search","GET","/rest/products/search?q=apple",b""),
      ("controlled-login-probe","POST","/rest/user/login",
       json.dumps({"email":"' OR 1=1--","password":"invalid-test-password"},separators=(",",":")).encode())
    ]
    ledger=EvidenceStore(out/"evidence.sqlite3")
    try:
        results=[]
        proof_records=[]
        for name,method,target,body in cases:
            trial="golden-"+name+"-"+uuid.uuid4().hex[:12]
            request_hash=sha(canonical_request(method,target,body))
            pair=[]
            for arm in ("control","experimental"):
                before=snapshot(arm) if name=="controlled-login-probe" else None
                status,payload,headers,latency,t_send,t_recv=request(URLS[arm],method,target,body,trial)
                after=snapshot(arm) if before is not None else None
                audit=wait_for_audit(out/("crs-"+arm+".json"),trial)
                if status==599 or status>=500:raise AssertionError("Bad upstream HTTP response "+str(status))
                score=None
                signature=None
                policy=None
                response_shift=None
                model_version="not_applied"
                if arm=="experimental":
                    if "X-PS-Field-Score" not in headers or "X-PS-Profile-Freeze" not in headers:
                        raise AssertionError("Experimental AI score is missing")
                    score=float(headers["X-PS-Field-Score"])
                    if headers.get("X-PS-Libinjection") not in ("true","false"):
                        raise AssertionError("Native libinjection decision missing")
                    signature=headers["X-PS-Libinjection"]=="true"
                    policy=headers.get("X-PS-Policy")
                    if "X-PS-Response-Shift" not in headers:
                        raise AssertionError("Post-response model evidence missing")
                    response_shift=float(headers["X-PS-Response-Shift"])
                    if headers.get("X-PS-Policy-Mode")!="observe" or policy!="observe":
                        raise AssertionError("Golden trial must remain shadow-only")
                    model_version=headers["X-PS-Profile-Freeze"]
                    if model_version!="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447":
                        raise AssertionError("Unexpected frozen model")
                oracle={"verdict":"not_applicable","type":"not_applicable","checker_id":None,
                        "evidence_sha256":None,"note":"Benign traffic, no exploit success intended"}
                if before is not None:
                    proof=token_evidence(payload)
                    artifact={"trial_id":trial,"arm":arm,"before":before,"after":after,
                              "authentication_token_sha256":sha(proof) if proof else None,
                              "http_status":status}
                    proof_bytes=json.dumps(artifact,sort_keys=True,separators=(",",":")).encode()
                    proof_records.append({"proof":artifact,"sha256":sha(proof_bytes)})
                    oracle=challenge_delta(before,after,isolated=True,
                                           independent_evidence=proof_bytes if proof else None)
                detectors={"ai_field_score":score,
                           "ai_field_alert":headers.get("X-PS-Field-Alert") if arm=="experimental" else None,
                           "ai_structural_novelty":float(headers["X-PS-Structural-Score"]) if arm=="experimental" else None,
                           "ai_value_novelty":float(headers["X-PS-Value-Score"]) if arm=="experimental" else None,
                           "ai_context_score":None,
                           "libinjection_flag":signature,
                           "policy_verdict":policy,
                           "post_response_shift":response_shift,
                           "crs_score":audit["crs_score"],"crs_matched_rules":audit["crs_matched_rules"],
                           "crs_audit_transaction_id":audit["transaction_id"]}
                e=event(trial,arm,request_hash,status,images["juice_digest"],model_version,
                        score=detectors,crs=audit,oracle=oracle,latency=latency)
                e["policy_decision"]=policy if arm=="experimental" else "allow"
                e["request_window"]={"t_send":t_send,"t_recv":t_recv,
                    "method":method,"target":target,"content_type":"application/json" if body else "",
                    "request_body":body.decode("utf-8","replace"),
                    "response_length":len(payload),
                    "response_shift_header":response_shift}
                head=ledger.append(e)
                pair.append({"trial_id":trial,"arm":arm,"request_sha256":request_hash,
                    "response_status":status,"ai_score":score,
                    "libinjection_flag":signature,"policy_verdict":policy,
                    "post_response_shift":response_shift,
                    "crs_matched_rules":audit["crs_matched_rules"],"crs_score":audit["crs_score"],
                    "oracle":oracle["verdict"],"evidence_row_hash":head})
            assert pair[0]["request_sha256"]==pair[1]["request_sha256"]
            results.extend(pair)
        (out/"oracle-proofs.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in proof_records))
        manifest=ledger.export(out/"evidence.jsonl")
        summary={"status":"physical_lab_smoke_only","counts":{"requests":len(results),"pairs":len(cases)},
                 "trials":results,"evidence":manifest,"images":images,
                 "limitations":"Oracle may remain inconclusive. CRS score may be null unless the audit exposes a numeric anomaly score. No full multimodal AI, no claimed incremental verified detection."}
        (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
        print("GOLDEN_TRIAL",json.dumps(summary),flush=True)
    finally:ledger.close()
if __name__=="__main__":main()
