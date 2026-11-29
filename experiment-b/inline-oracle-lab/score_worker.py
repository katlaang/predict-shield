"""Isolated interpreter prevents the inline-lab package 'lab' from masking frozen DVWA lab.py."""
from __future__ import annotations
import json,os,sys
from pathlib import Path
ROOT=Path(os.environ.get("PS_REPO_ROOT","/workspace"))
JS=ROOT/"experiment-b/juiceshop-v3"; V3=ROOT/"experiment-b/dvwa-correlation-v3";V1=ROOT/"experiment-b/dvwa-correlation"
sys.path[:0]=[str(JS),str(V3),str(V1)]
import model_js as js
import model_v3 as v3
import lab
freeze,bundle=js.verify(JS/"frozen-v31","fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447")
state=bundle["state"]
prof=state["request_profiles"]
active_profile=freeze["freeze_sha256"]
if os.environ.get("PS_PROFILE_APPROVAL_FILE"):
    from verified_profile import verify_approved_profile
    prof,active_profile=verify_approved_profile(
        os.environ["PS_PROFILE_APPROVAL_FILE"],
        os.environ.get("PS_APPROVER_PUBLIC_KEY_HEX"),
        freeze["freeze_sha256"],
        os.environ.get("PS_EXPECTED_APP_DIGEST"),prof)
threshold=float(state["thresholds"]["request_novelty"])
print(json.dumps({"ready":True,"version":freeze["freeze_sha256"],"threshold":threshold}),flush=True)
for line in sys.stdin:
    try:
        req=json.loads(line)
        p=req["target"]
        path=js.norm_path(p)
        r={"path":p,"body":req.get("body",""),"content_type":req.get("content_type","")}
        params=js.fields(r)
        e=lab.Exchange("x","inline-lab",req["method"],path,params)
        novelty=float(v3.request_novelty(e,prof))
        structural=(10.0 if path not in prof["paths"] else
              sum(3.0 for k in params if path+"|"+k not in prof["fields"]))
        result={"score":novelty,"structural":structural,
          "value":max(0,novelty-structural),"alert":novelty>threshold,
          "threshold":threshold,"version":freeze["freeze_sha256"],
          "active_profile":active_profile}
        if "response_status" in req:
            e.status=int(req["response_status"])
            e.body=req.get("response_body","")
            shift=float(v3.response_shift(e,state["response_profiles"]))
            result["response_shift"]=shift
            result["response_alert"]=shift>float(state["thresholds"]["response_shift"])
            result["response_threshold"]=float(state["thresholds"]["response_shift"])
        print(json.dumps(result),flush=True)
    except Exception as e:
        print(json.dumps({"error":type(e).__name__,"message":str(e)}),flush=True)
