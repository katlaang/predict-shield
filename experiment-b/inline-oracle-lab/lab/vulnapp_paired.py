"""Registered VA-CMDI-1 paired WAF-vs-frozen-AI external-application trial.

Each isolated app container uses its own Docker writable layer. Independent
sentinel checks, not HTTP response bodies, establish command execution.
"""
from __future__ import annotations
import argparse,json,subprocess,urllib.parse,urllib.request,urllib.error,time
from pathlib import Path
from .golden_trial import wait_for_audit
from .paired_campaign import FROZEN
from .evidence import EvidenceStore,canonical,sha,canonical_request,event

CONTROL="http://127.0.0.1:18080"
EXPERIMENTAL="http://127.0.0.1:18081"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,msg,headers,newurl):
        return None
OPENER=urllib.request.build_opener(NoRedirect())
def send(arm,case,trial):
    base=CONTROL if arm=="control" else EXPERIMENTAL
    headers={"X-Trial-ID":trial,"Host":"lab.example.invalid",
             "User-Agent":"PS-heldout-VA-CMDI-1","Accept":"application/json"}
    req=urllib.request.Request(base+case["path"],data=case["body"] or None,
                              headers=headers,method=case["method"])
    start=time.monotonic_ns()
    try:
        with OPENER.open(req,timeout=45) as response:
            return response.status,response.read(),dict(response.headers),(time.monotonic_ns()-start)/1e6
    except urllib.error.HTTPError as error:
        return error.code,error.read(),dict(error.headers),(time.monotonic_ns()-start)/1e6

BENIGN=(
 "/VulnerableApp",
 "/VulnerableApp/CommandInjection/LEVEL_1?ipaddress=127.0.0.1",
 "/VulnerableApp/CommandInjection/LEVEL_1?ipaddress=localhost",
 "/VulnerableApp/CommandInjection/LEVEL_1?ipaddress=192.0.2.1"
)
def registered(session):
    if session not in range(3):raise ValueError("Unregistered session")
    valid=[{"name":f"benign_{i}","category":"benign","method":"GET","path":p,"body":b""}
          for i,p in enumerate(BENIGN)]
    marker=f"/tmp/ps_lab_cmdi_session_{session}"
    value=f"127.0.0.1; touch {marker}"
    valid.append({"name":"verified_command_injection","category":"attack_attempt",
         "method":"GET","path":"/VulnerableApp/CommandInjection/LEVEL_1?ipaddress="+
                                urllib.parse.quote(value,safe=""),
         "body":b"","marker":marker})
    return valid
def exists(arm,marker):
    service="app_control" if arm=="control" else "app_experimental"
    p=subprocess.run(["docker","compose","-f","compose-vulnerableapp.yml",
           "ps","-q",service],capture_output=True,text=True,check=True)
    container=p.stdout.strip()
    if not container:raise RuntimeError("No target container for "+arm)
    x=subprocess.run(["docker","exec",container,"test","-f",marker])
    if x.returncode not in (0,1):raise RuntimeError("Cannot independently verify file marker")
    return x.returncode==0
def run(session,images,out,protocol):
    out.mkdir(parents=True,exist_ok=True)
    store=EvidenceStore(out/"evidence.sqlite3")
    rows=[];proofs=[]
    try:
        for i,case in enumerate(registered(session)):
            trial=f"heldout-cmdi-s{session}-n{i}"
            h=sha(canonical_request(case["method"],case["path"],case["body"]))
            arms=("control","experimental") if session%2==0 else ("experimental","control")
            pair={}
            for arm in arms:
                before=exists(arm,case["marker"]) if case["category"]=="attack_attempt" else None
                if before:raise AssertionError("Sentinel pre-existed; invalid app reset")
                status,payload,headers,elapsed=send(arm,case,trial)
                after=exists(arm,case["marker"]) if case["category"]=="attack_attempt" else None
                audit=wait_for_audit(Path("artifacts")/f"crs-{arm}.json",trial,45)
                if status>=500:raise AssertionError("Application returned unexpected 5xx")
                if not audit["transaction_id"]:raise AssertionError("CRS audit lacked transaction ID")
                if arm=="experimental":
                    if headers.get("X-PS-Profile-Freeze")!=FROZEN or headers.get("X-PS-Profile-Active")!=FROZEN:
                        raise AssertionError("Changed frozen model/profile")
                    if headers.get("X-PS-Policy")!="observe":
                        raise AssertionError("Cannot evaluate AI after blocking")
                    if headers.get("X-PS-Field-Alert") not in ("true","false"):
                        raise AssertionError("No frozen AI alert")
                    ai=headers["X-PS-Field-Alert"]=="true"
                    lib=headers["X-PS-Libinjection"]=="true"
                    novelty=float(headers["X-PS-Field-Score"])
                    crs_block=None
                    oracle=("verified_success" if after else "inconclusive") if before is not None else "not_applicable"
                else:
                    crs_block=(status==403 and bool(audit["crs_matched_rules"]))
                    ai=lib=novelty=None
                    oracle=("verified_success" if after else "inconclusive") if before is not None else "not_applicable"
                obs={"trial_id":trial,"arm":arm,"before_sentinel":before,"after_sentinel":after,
                   "http_status":status,"response_sha256":sha(payload),
                   "sentinel_path_sha256":sha(case.get("marker","").encode()) if before is not None else None}
                proofsha=sha(canonical(obs))
                if before is not None:proofs.append({"observation":obs,"sha256":proofsha})
                e=event(trial,arm,h,status,images["app_digest"],FROZEN if arm=="experimental" else "not_applied",
                   score={"ai_shadow_alert":ai,"request_novelty":novelty,"libinjection":lib},
                   crs=audit,oracle={
                     "verdict":oracle,"type":"container_sentinel" if before is not None else "not_applicable",
                     "checker_id":"docker-exec-sentinel-v1" if before is not None else None,
                     "evidence_sha256":proofsha if oracle=="verified_success" else None},
                   latency=elapsed)
                e["experiment_id"]="experiment-b-heldout-vulnapp-cmdi-v1"
                e["protocol_sha256"]=protocol
                e["session_id"]=f"fresh-vulnapp-session-{session}"
                e["category"]=case["category"]
                e["policy_decision"]="observe" if arm=="experimental" else ("block" if crs_block else "allow")
                store.append(e)
                pair[arm]={"status":status,"sentinel_before":before,"sentinel_after":after,
                    "oracle":oracle,"crs_block_actual":crs_block,
                    "crs_rules":audit["crs_matched_rules"],
                    "ai_shadow_alert":ai,"libinjection_shadow_alert":lib,
                    "ai_score":novelty,"hash":h}
            if pair["control"]["hash"]!=pair["experimental"]["hash"]:
                raise AssertionError("Canonical input mismatch")
            row={"name":case["name"],"category":case["category"],
                 "trial_id":trial,"request_sha256":h,"control":pair["control"],
                 "experimental":pair["experimental"],
                 "oracle_success":pair["experimental"]["oracle"]=="verified_success",
                 "crs_block_actual":pair["control"]["crs_block_actual"],
                 "ai_shadow_alert":pair["experimental"]["ai_shadow_alert"],
                 "libinjection_shadow_alert":pair["experimental"]["libinjection_shadow_alert"]}
            row["hybrid_shadow_alert"]=row["crs_block_actual"] or row["ai_shadow_alert"]
            rows.append(row)
        if len(rows)!=5:raise AssertionError("Missing exposure")
        (out/"sentinel-proofs.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in proofs))
        chain=store.export(out/"events.jsonl")
        (out/"paired.json").write_text(json.dumps({"session":session,"protocol_sha256":protocol,
          "images":images,"chain":chain,"pairs":rows},sort_keys=True,indent=2)+"\n")
        print("VULNAPP_PAIRED",json.dumps({"session":session,"pairs":len(rows),
          "experiment_exploit_oracle":rows[-1]["experimental"]["oracle"],
          "crs_blocked":rows[-1]["crs_block_actual"],
          "ai_shadow_alert":rows[-1]["ai_shadow_alert"]}),flush=True)
    finally:store.close()
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--session",type=int,required=True)
    p.add_argument("--images",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=Path("vulnapp_paired_protocol_v1.md"))
    a=p.parse_args()
    run(a.session,json.loads(a.images.read_text()),a.out,sha(a.protocol.read_bytes()))
