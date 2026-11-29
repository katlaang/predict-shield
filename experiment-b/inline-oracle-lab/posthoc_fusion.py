"""Post-response four-component frozen model evaluation on observed host syscalls.

This cannot be a pre-execution blocking decision. No zero-filled fake telemetry.
Only claim host evidence when strace records real syscalls in each request window.
"""
from __future__ import annotations
import json,sys,hashlib
from pathlib import Path
import numpy as np

ROOT=Path(__file__).resolve().parents[1]
JS=ROOT/"juiceshop-v3"
V3=ROOT/"dvwa-correlation-v3"
V1=ROOT/"dvwa-correlation"
sys.path[:0]=[str(JS),str(V3),str(V1)]
import model_js as js
import model_v3 as v3
import lab as dvwa_lab

FREEZE="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447"

def run(evidence:Path,trace:Path,dest:Path,docroot="/juice-shop"):
    frozen,bundle=js.verify(JS/"frozen-v31",FREEZE)
    rawtrace=trace.read_text(errors="replace")
    syscalls=dvwa_lab.parse_strace(rawtrace)
    if not syscalls:raise RuntimeError("No parsed host syscalls, cannot score full model")
    events=[json.loads(line) for line in evidence.read_text().splitlines()]
    target=[x for x in events if x["comparison_arm"]=="experimental"]
    if not target:raise RuntimeError("No experimental records")
    exchanges=[]
    for event in target:
        w=event["request_window"]
        rec={"path":w["target"],"body":w["request_body"],"content_type":w["content_type"]}
        # Only response byte length is used by the IsolationForest feature vector.
        body="x"*w["response_length"]
        exchanges.append(dvwa_lab.Exchange("x","host-confirm",w["method"],js.norm_path(w["target"]),
          js.fields(rec),w["t_send"],w["t_recv"],event["response_status"],body))
    # No overlapping request windows allowed: otherwise attribution is ambiguous.
    for a,b in zip(sorted(exchanges,key=lambda x:x.t_send),
                   sorted(exchanges,key=lambda x:x.t_send)[1:]):
        if b.t_send<a.t_recv:raise RuntimeError("Concurrent request windows; host correlation ambiguous")
    per=dvwa_lab.attribute(exchanges,syscalls)
    # A traced request can legitimately make no new execve/openat/connect calls.\n    # Preserve observed zero counts, but make limited telemetry coverage explicit.
    state=bundle["state"]
    raw=v3.evidence(exchanges,per,docroot,state,bundle["model"])
    cal=np.asarray(state["calibration"])
    result={"model_freeze":FREEZE,"trace_sha256":hashlib.sha256(trace.read_bytes()).hexdigest(),
      "trace_syscalls":len(syscalls),"docroot":docroot,"status":"measured_post_execution_only",
      "requests_with_no_attributed_syscalls":sum(not calls for calls in per),\n      "host_observation_caveat":"No syscall observed in a request window is not independently proven complete system coverage",\n      "results":[]}
    for i,e in enumerate(exchanges):
        ev=target[i]; row=raw[i]
        recorded=ev["request_window"].get("response_shift_header")
        # The response used here is length-preserving, not content-preserving.
        # Trust the independently measured original response-shift header,
        # and recompute fusion from it; never use surrogate body text.
        if recorded is None:raise RuntimeError("Missing measured response shift")
        row[2]=recorded
        fused=float(js.cauchy(row.reshape(1,-1),cal)[0])
        result["results"].append({
          "trial_id":ev["trial_id"],"request_sha256":ev["request_sha256"],
          "components":dict(zip(v3.COMPONENTS,[float(x) for x in row])),
          "cauchy_score":fused,
          "cauchy_alert":bool(fused>state["thresholds"]["cauchy"]),
          "frozen_threshold":float(state["thresholds"]["cauchy"]),
          "syscalls_attributed":len(per[i]),
          "source":"actual_syscalls,original_response_shift,frozen_isolation_forest",
          "timing":"post_execution"})
    dest.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    return result

if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument("--evidence",type=Path,required=True)
    p.add_argument("--trace",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--docroot",default="/juice-shop")
    a=p.parse_args()
    res=run(a.evidence,a.trace,a.out,a.docroot)
    print("POSTHOC_FUSION",json.dumps(res),flush=True)
