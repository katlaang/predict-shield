"""Verify and score the original frozen Juice Shop v3.1 request-only component.

This is NOT multimodal host/response fusion. Never represent it as full AI.
"""
from __future__ import annotations
import os,sys
from pathlib import Path
ROOT=Path(os.environ.get("PS_REPO_ROOT","/workspace"))
JS=ROOT/"experiment-b/juiceshop-v3"
V3=ROOT/"experiment-b/dvwa-correlation-v3"
V1=ROOT/"experiment-b/dvwa-correlation"
FREEZE="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447"

def init():
    for path in (str(JS),str(V3),str(V1)):
        if path not in sys.path:sys.path.insert(0,path)
    import model_js as js
    import model_v3 as v3
    import lab
    freeze,bundle=js.verify(JS/"frozen-v31",FREEZE)
    state=bundle["state"]
    return FrozenField(js,v3,lab,state["request_profiles"],
                       float(state["thresholds"]["request_novelty"]),freeze["freeze_sha256"])

class FrozenField:
    def __init__(self,js,v3,lab,profiles,threshold,version):
        self.js,self.v3,self.lab=js,v3,lab
        self.profiles,self.threshold,self.version=profiles,threshold,version
    def score(self,method,target,body=b"",content_type=""):
        r={"path":target,"body":body.decode("utf8","replace"),"content_type":content_type}
        path=self.js.norm_path(target)
        params=self.js.fields(r)
        e=self.lab.Exchange("x","lab",method,path,params)
        value=float(self.v3.request_novelty(e,self.profiles))
        structural=(10.0 if path not in self.profiles["paths"]
                    else sum(3.0 for f in params if path+"|"+f not in self.profiles["fields"]))
        return {"score":value,"structural":structural,"value":max(0.0,value-structural),
                "alert":value>self.threshold,"threshold":self.threshold,"version":self.version}
