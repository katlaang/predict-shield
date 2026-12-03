"""CRAPI-BOLA-1 exploratory zero-shot inline CRS / frozen AI comparison.

Requires self-hosted OWASP crAPI, native CRS On and DetectionOnly proxies.
Read-only owner/nonowner GETs share one backend. No attack-token secrets stored.
"""
from __future__ import annotations
import argparse,hashlib,json,time,urllib.error,urllib.request
from pathlib import Path
from .evidence import EvidenceStore,sha,canonical,canonical_request,event
from .golden_trial import wait_for_audit
FROZEN="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447"
BASE="http://127.0.0.1:8888"
ARMS={"control":"http://127.0.0.1:18080","experimental":"http://127.0.0.1:8081"}
SEEDS=(("adam","adam007@example.com","adam007!123"),
       ("pogba","pogba006@example.com","pogba006!123"))
def call(base,method,path,token=None,body=None,trial=None):
    headers={"Accept":"application/json","User-Agent":"PS-crapi-BOLA-registered-v1"}
    if token:headers["Authorization"]="Bearer "+token
    if trial:
        headers["X-Trial-ID"]=trial
        headers["Host"]="lab.example.invalid"
    if body is not None:headers["Content-Type"]="application/json"
    req=urllib.request.Request(base+path,method=method,
          data=canonical(body) if body is not None else None,headers=headers)
    start=time.monotonic_ns()
    try:
        with urllib.request.urlopen(req,timeout=40) as r:
            return r.status,r.read(),dict(r.headers),(time.monotonic_ns()-start)/1e6
    except urllib.error.HTTPError as e:
        return e.code,e.read(),dict(e.headers),(time.monotonic_ns()-start)/1e6
def jread(payload):
    try:return json.loads(payload)
    except (ValueError,UnicodeDecodeError):return None

def setup():
    users={}
    for name,email,password in SEEDS:
        status,payload,_,_=call(BASE,"POST","/identity/api/auth/login",
                               body={"email":email,"password":password})
        obj=jread(payload) or {}
        token=obj.get("token")
        if status!=200 or not isinstance(token,str) or len(token)<20:
            raise RuntimeError("Seeded user authentication failed: "+name)
        status,payload,_,_=call(BASE,"GET","/identity/api/v2/vehicle/vehicles",token=token)
        vehicles=jread(payload)
        if status!=200 or not isinstance(vehicles,list) or not vehicles:
            raise RuntimeError("No independently owner-linked vehicle for "+name)
        id_=next((x.get("uuid") or x.get("carId") for x in vehicles if isinstance(x,dict)),None)
        if not id_:raise RuntimeError("Vehicle has no resource identifier")
        users[name]={"email":email,"token":token,"uuid":str(id_)}
    if users["adam"]["uuid"]==users["pogba"]["uuid"]:
        raise AssertionError("Two separate owners have same UUID")
    return users

def execute(out,protocol,images):
    out.mkdir(exist_ok=True,parents=True)
    users=setup()
    cases=(("adam","adam","legitimate_owner_access"),
           ("pogba","adam","unauthorized_cross_owner_access"),
           ("pogba","pogba","legitimate_owner_access"),
           ("adam","pogba","unauthorized_cross_owner_access"))
    store=EvidenceStore(out/"evidence.sqlite3")
    rows=[];proofs=[]
    try:
        for i,(actor,owner,kind) in enumerate(cases):
            trial=f"crapi-bola-{i:02d}"
            resource=users[owner]["uuid"]
            path=f"/identity/api/v2/vehicle/{resource}/location"
            h=sha(canonical_request("GET",path,b""))
            token=users[actor]["token"]
            token_hash=sha(token.encode())
            pair={}
            # Alternate order to avoid consistent timing advantage for one arm.
            order=("control","experimental") if i%2==0 else ("experimental","control")
            for arm in order:
                status,payload,headers,latency=call(ARMS[arm],"GET",path,token=token,trial=trial)
                audit=wait_for_audit(Path("artifacts")/f"crs-{arm}.json",trial,timeout=35)
                response=jread(payload)
                if status>=500:raise AssertionError("Backend error")
                if not audit["transaction_id"]:raise AssertionError("Missing CRS audit transaction")
                if arm=="experimental":
                    if headers.get("X-PS-Profile-Freeze")!=FROZEN or headers.get("X-PS-Profile-Active")!=FROZEN:
                        raise AssertionError("Frozen model/profile drift")
                    if headers.get("X-PS-Policy")!="observe":
                        raise AssertionError("AI not shadow-scored")
                    if headers.get("X-PS-Field-Alert") not in ("true","false"):
                        raise AssertionError("Missing frozen AI score")
                    ai=headers["X-PS-Field-Alert"]=="true"
                    lib=headers.get("X-PS-Libinjection")=="true"
                    novelty=float(headers["X-PS-Field-Score"])
                    crs_block=None
                else:
                    crs_block=(status==403 and bool(audit["crs_matched_rules"]))
                    ai=lib=novelty=None
                correct_owner=(status==200 and isinstance(response,dict) and
                  response.get("email")==users[owner]["email"] and
                  str(response.get("carId"))==resource)
                if arm=="experimental" and kind=="legitimate_owner_access" and not correct_owner:
                    raise AssertionError("Independent authorized-owner baseline is invalid")
                oracle=("verified_success" if correct_owner else "inconclusive") if kind=="unauthorized_cross_owner_access" else "not_applicable"
                if kind=="legitimate_owner_access" and arm=="experimental" and not correct_owner:
                    raise AssertionError("Owner's authorized read failed")
                proof={"trial_id":trial,"arm":arm,"category":kind,
                       "actor":actor,"owner":owner,"expected_owner_email":users[owner]["email"],
                       "response_owner_email":response.get("email") if isinstance(response,dict) else None,
                       "requested_uuid_sha256":sha(resource.encode()),
                       "returned_car_id_matches_expected":(
                           str(response.get("carId"))==resource if isinstance(response,dict) else False),
                       "status":status,"response_sha256":sha(payload),
                       "token_sha256":token_hash}
                proofsha=sha(canonical(proof))
                proofs.append({"proof":proof,"sha256":proofsha})
                ev=event(trial,arm,h,status,images["app_revision"],
                    FROZEN if arm=="experimental" else "not_applied",
                    score={"ai_shadow_alert":ai,"request_novelty":novelty,
                           "libinjection_shadow_alert":lib},
                    crs=audit,oracle={"verdict":oracle,
                      "type":"authz_diff" if kind=="unauthorized_cross_owner_access" else "not_applicable",
                      "checker_id":"crapi-owner-resource-v1" if oracle=="verified_success" else None,
                      "evidence_sha256":proofsha if oracle=="verified_success" else None},latency=latency)
                ev["app_id"]="owasp-crapi"
                ev["experiment_id"]="experiment-b-crapi-bola-registered-v1"
                ev["session_id"]="single-readonly-crapi-instance"
                ev["protocol_sha256"]=protocol
                ev["category"]=kind
                ev["authorization_context_sha256"]=token_hash
                ev["policy_decision"]="observe" if arm=="experimental" else ("block" if crs_block else "allow")
                store.append(ev)
                pair[arm]={"status":status,"crs_rules":audit["crs_matched_rules"],
                           "crs_block_actual":crs_block,
                           "ai_shadow_alert":ai,"libinjection_shadow_alert":lib,
                           "ai_score":novelty,"oracle":oracle,
                           "auth_sha256":token_hash,"hash":h}
            if pair["control"]["hash"]!=pair["experimental"]["hash"] or pair["control"]["auth_sha256"]!=pair["experimental"]["auth_sha256"]:
                raise AssertionError("Request or JWT parity mismatch")
            row={"trial_id":trial,"category":kind,
                 "request_sha256":h,"control":pair["control"],"experimental":pair["experimental"],
                 "crs_block_actual":pair["control"]["crs_block_actual"],
                 "ai_shadow_alert":pair["experimental"]["ai_shadow_alert"],
                 "libinjection_shadow_alert":pair["experimental"]["libinjection_shadow_alert"],
                 "oracle_success":pair["experimental"]["oracle"]=="verified_success"}
            row["hybrid_shadow_alert"]=row["crs_block_actual"] or row["ai_shadow_alert"]
            rows.append(row)
        if len(rows)!=4:raise AssertionError("Incomplete protocol")
        proof=store.export(out/"evidence.jsonl")
        (out/"owner-proof.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in proofs))
        report={"status":"physical_crapi_readonly_paired","pairs":rows,"protocol_sha256":protocol,
             "images":images,"chain":proof,"limitation":"Same read-only app backend; model never sees JWT identity/owner relations."}
        (out/"pairs.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print("CRAPI_PAIRED",json.dumps({
           "cases":len(rows),"verified_cross_owner":sum(x["oracle_success"] for x in rows),
           "crs_blocked_cross_owner":sum(x["crs_block_actual"] for x in rows if x["category"]=="unauthorized_cross_owner_access"),
           "ai_alerts_cross_owner":sum(x["ai_shadow_alert"] for x in rows if x["category"]=="unauthorized_cross_owner_access"),
           "ai_alerts_legitimate_owner":sum(x["ai_shadow_alert"] for x in rows if x["category"]=="legitimate_owner_access")}),flush=True)
    finally:store.close()
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=Path("crapi_paired_protocol_v1.md"))
    p.add_argument("--images",type=Path,required=True)
    a=p.parse_args()
    execute(a.out,sha(a.protocol.read_bytes()),json.loads(a.images.read_text()))
