"""Independent OWASP Juice Shop cross-application *physical* test.
Score genuine unchanged frozen DVWA and Juice Shop models. No successful-attack
claim is made unless an independent oracle is available.
"""
from __future__ import annotations
import argparse, hashlib, json, sys, urllib.parse, urllib.request, urllib.error
from pathlib import Path
import numpy as np

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(ROOT/"juiceshop-v3"), str(ROOT/"dvwa-correlation-v3"),
              str(ROOT/"dvwa-correlation")]
import model_js as juice
import model_v3 as dvwa
import lab

DVWA_FREEZE="7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a"
JUICE_FREEZE="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447"
NAMES=("🌎 Museum catalogue, edition 2026", "Østfold/Ålesund (south)",
       "Departamento de Ciencias Nº 45", "Société des Arts: série B [2]",
       "𐐷𐐲𐑉𐐻𐐲𐐿 field operations", "長い商品名と説明テキスト",
       "Location Alpha|beta? gamma", "Union Cooperative; archived")
def call(base,path,method="GET",body=None):
    b=None if body is None else json.dumps(body).encode()
    req=urllib.request.Request(base+path,data=b,method=method)
    if b:req.add_header("Content-Type","application/json")
    try:
        with urllib.request.urlopen(req,timeout=30) as r:
            return r.status,r.read()
    except urllib.error.HTTPError as e:return e.code,e.read()

def produce():
    for i in range(100):
        path="/rest/products/search?q="+urllib.parse.quote(NAMES[i%len(NAMES)],safe="")
        call("http://127.0.0.1:9003",path)
    for i in range(100):
        path="/rest/products/search?q=apple&unseen_locale="+urllib.parse.quote(("cs_CZ","et_EE","sw_KE")[i%3])
        call("http://127.0.0.1:9004",path)
    probes=("')) OR 1=1--","')) UNION SELECT 1,2,3--","' OR 'a'='a",
            "' AND 1=2--","<script>alert(1)</script>","../../etc/passwd",
            "{{7*7}}","%27%20OR%201%3D1")
    for i in range(80):
        v=probes[i%len(probes)]
        call("http://127.0.0.1:9002","/rest/products/search?q="+urllib.parse.quote(v,safe=""))
    print("PRODUCED",json.dumps({"unseen_values":100,"unseen_fields":100,"attack_attempts":80}),flush=True)

def score(log,trace,docroot,out):
    df,dv= dvwa.verify(ROOT/"dvwa-correlation-v3"/"frozen",DVWA_FREEZE)
    jf,jv= juice.verify(ROOT/"juiceshop-v3"/"frozen-v31",JUICE_FREEZE)
    rec,ex,per=juice.load(log,trace)
    if sum(x["source"]=="attack" for x in rec)!=80:raise SystemExit("attack count mismatch")
    if sum(x["source"]=="unseen_values" for x in rec)!=100:raise SystemExit("value count mismatch")
    if sum(x["source"]=="unseen_fields" for x in rec)!=100:raise SystemExit("field count mismatch")
    if not sum(x["source"]=="benign" for x in rec):raise SystemExit("no genuine benign requests")
    if any(x["status"]==599 for x in rec):raise SystemExit("upstream error; invalid experiment")
    if not any(per):raise SystemExit("missing system-call attribution")
    old=dvwa.evidence(ex,per,str(docroot),dv["state"],dv["model"])
    new=dvwa.evidence(ex,per,str(docroot),jv["state"],jv["model"])
    dcal=np.asarray(dv["state"]["calibration"])
    jcal=np.asarray(jv["state"]["calibration"])
    preds={
      "dvwa_frozen_full_zero_shot":dvwa.fused(old,dcal)>dv["state"]["thresholds"]["fused"],
      "dvwa_frozen_field_zero_shot":old[:,0]>dv["state"]["thresholds"]["request_novelty"],
      "juice_frozen_cauchy":juice.cauchy(new,jcal)>jv["state"]["thresholds"]["cauchy"],
      "juice_frozen_field":new[:,0]>jv["state"]["thresholds"]["request_novelty"]}
    res={"app":"OWASP Juice Shop","version":"19.2.1",
         "original_dvwa_freeze":DVWA_FREEZE,"juice_specific_freeze":JUICE_FREEZE,
         "requests":len(rec),"source_counts":{},"scores":{},
         "attack_ground_truth":"attack attempts only; no independent exploitation oracle in this campaign"}
    for source in ("benign","unseen_values","unseen_fields","attack"):
        ids=[i for i,r in enumerate(rec) if r["source"]==source]
        res["source_counts"][source]=len(ids)
        res["scores"][source]={k:{"alerts":int(flags[ids].sum()),"of":len(ids)}
                               for k,flags in preds.items()}
    out.mkdir(parents=True,exist_ok=False)
    (out/"summary.json").write_text(json.dumps(res,indent=2,sort_keys=True)+"\n")
    with (out/"decisions.jsonl").open("w") as f:
        for i,r in enumerate(rec):
            f.write(json.dumps({"index":i,"source":r["source"],"path":r["path"],
                 "method":r["method"],"status":r["status"],
                 "alerts":{k:bool(v[i]) for k,v in preds.items()}},sort_keys=True)+"\n")
    print("RESULT",json.dumps(res),flush=True)
    print("HASHES",json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in out.iterdir()}),flush=True)

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("mode",choices=("produce","score"))
    ap.add_argument("--log",type=Path);ap.add_argument("--trace",type=Path)
    ap.add_argument("--docroot",type=Path);ap.add_argument("--out",type=Path)
    a=ap.parse_args()
    if a.mode=="produce":produce()
    else:score(a.log,a.trace,a.docroot,a.out)
