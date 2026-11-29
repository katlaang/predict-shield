"""Prospective physically measured benign-profile adaptation for frozen Paper 1 DVWA v3.

This is a *new candidate*, not the original frozen detector. Original frozen model,
thresholds and its verified reference artifacts remain unchanged.
"""
from __future__ import annotations
import hashlib, json, math, random, sys, tempfile
from pathlib import Path
import numpy as np
ROOT=Path(__file__).resolve().parent
V3=ROOT.parent/"dvwa-correlation-v3"
V1=ROOT.parent/"dvwa-correlation"
sys.path[:0]=[str(V3),str(V1)]
import model_v3 as m
import detector as v1
import lab

FREEZE="7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a"
SEEDS=(2026112941,2026112942)
VALUES=("Chloë Fern","Anne–Marie","Emeka O’Reilly","São Paulo","Łódź, Polska",
        "Bjørn/André","नमस्ते मित्र","شركة البرمجيات","東京中央区",
        "New York (East)","a+b@example.org","Zürich–Basel","Nguyễn Thị Mai")
LOCALES=("en_GB","fi_FI","es_MX")
def expanded_exchange(i,seed,category):
    if category=="novel_values_benign":
        e=lab.Exchange("benign","novel_values_benign","GET","/vulnerabilities/xss_r/",
             {"name":VALUES[(i+seed)%len(VALUES)]})
    else:
        e=lab.Exchange("benign","new_parameter_benign","GET","/vulnerabilities/xss_r/",
             {"name":lab.FIRST_NAMES[(i+seed)%len(lab.FIRST_NAMES)],
              "ui_locale":LOCALES[i%len(LOCALES)]})
    e.cohort=category
    return e

def develop_requests():
    rng=random.Random(2026112931)
    ex=[]
    # 400 rows to establish what has been independently approved as benign;
    # 800 *different* rows calibrate the proposed detector. Only actual HTTP
    # responses and benign labels are used; no oracle attack labels.
    for i in range(1200):
        cat=("familiar_benign","novel_values_benign","new_parameter_benign")[i%3]
        if cat=="familiar_benign":
            e=lab.benign(rng);e.cohort=cat
        else:e=expanded_exchange(i,2026112931,cat)
        ex.append(e)
    return ex

def merge_profiles(old,extra):
    out={"paths":sorted(set(old["paths"])|set(extra["paths"])),"fields":{}}
    for key in set(old["fields"])|set(extra["fields"]):
        a=old["fields"].get(key);b=extra["fields"].get(key)
        if a is None:out["fields"][key]=b
        elif b is None:out["fields"][key]=a
        else:out["fields"][key]={"chars":sorted(set(a["chars"])|set(b["chars"])),
                   "min":min(a["min"],b["min"]),"max":max(a["max"],b["max"])}
    return out

def candidate_scores(es,per,docroot,state,model):
    st={**state}
    st["request_profiles"]=state["adapted_request_profiles"]
    return m.evidence(es,per,docroot,st,model)

def develop(frozen):
    es=develop_requests()
    with tempfile.TemporaryDirectory(prefix="paper1-dev-") as tmp:
        xs,per,root=v1.session(es,Path(tmp),False)
        extra=m.request_profiles(xs[:400])
        expanded=merge_profiles(frozen["state"]["request_profiles"],extra)
        st={**frozen["state"],"adapted_request_profiles":expanded}
        raw=candidate_scores(xs[400:],per[400:],root,st,frozen["model"])
    # Recalibrate only from the separate 800 benign physically served requests.
    new_cal=raw.copy()
    fused=m.fused(raw,new_cal,range(3))
    threshold=v1.normal_threshold(fused,0.01)
    return {"adapted_request_profiles":expanded,"calibration":new_cal.tolist(),
            "threshold":float(threshold),"developed_requests":len(xs),
            "fit_rows":400,"calibration_rows":800,
            "training_alerts":int((fused>threshold).sum())}

def test_requests(seed,port):
    rng=random.Random(seed)
    es=[]
    for _ in range(200):
        e=lab.benign(rng);e.cohort="familiar_benign";es.append(e)
    for i in range(100):es.append(expanded_exchange(i,seed,"novel_values_benign"))
    for i in range(100):es.append(expanded_exchange(i,seed,"new_parameter_benign"))
    attacks=lab.attacks(random.Random(seed+100),port,40)
    for e in attacks:e.cohort="attack_attempt"
    es+=attacks
    random.Random(seed+200).shuffle(es)
    return es

def score(seed,frozen,adapt):
    with tempfile.TemporaryDirectory(prefix="paper1-test-") as tmp:
        es,per,root=v1.session(lambda port:test_requests(seed,port),Path(tmp),True)
        if len(es)!=560 or not all(e.t_recv>e.t_send for e in es):
            raise RuntimeError("Unsuccessful physical request harness")
        base=m.evidence(es,per,root,frozen["state"],frozen["model"])
        adapted_state={**frozen["state"],
                       "request_profiles":adapt["adapted_request_profiles"]}
        proposed=m.evidence(es,per,root,adapted_state,frozen["model"])
    oldcal=np.asarray(frozen["state"]["calibration"])
    preds={"original_full":m.fused(base,oldcal)>frozen["state"]["thresholds"]["fused"],
           "original_field":base[:,0]>frozen["state"]["thresholds"]["request_novelty"],
           "adapted_three_component":m.fused(proposed,np.asarray(adapt["calibration"]),range(3))>adapt["threshold"]}
    cohorts=("familiar_benign","novel_values_benign","new_parameter_benign")
    result={"seed":seed,"oracle":{},"detectors":{}}
    for f in ("sqli","cmdi","lfi","sqli_login"):
        sub=[i for i,e in enumerate(es) if e.kind=="attack" and e.family==f]
        assert len(sub)==40
        result["oracle"][f]={"attempts":40,"successful":sum(bool(es[i].success) for i in sub)}
    for n,a in preds.items():
        d={}
        for cat in cohorts:
            indices=[i for i,e in enumerate(es) if e.cohort==cat]
            assert len(indices)==(200 if cat=="familiar_benign" else 100)
            d[cat]={"alerts":int(a[indices].sum()),"total":len(indices)}
        for f in ("sqli","cmdi","lfi","sqli_login"):
            indices=[i for i,e in enumerate(es) if e.kind=="attack" and e.family==f and e.success]
            d[f]={"detected_verified":int(a[indices].sum()),"oracle_verified":len(indices)}
        result["detectors"][n]=d
    rows=[{"index":i,"cohort":e.cohort,"family":e.family,
           "oracle_success":e.success if e.kind=="attack" else None,
           "status":e.status,"alerts":{n:bool(a[i]) for n,a in preds.items()}}
          for i,e in enumerate(es)]
    return result,rows

def main():
    freeze,bundle=m.verify(V3/"frozen",FREEZE)
    assert freeze["freeze_sha256"]==FREEZE
    out=ROOT/"output";out.mkdir(exist_ok=False)
    report={"schema":"paper1-coverage-adaptation-exploratory/1","original_model_freeze_sha256":FREEZE,
            "baseline_code_sha256":freeze["code_sha256"],"seeds":list(SEEDS),
            "status":"exploratory post hoc motivated candidate; fresh physical evaluations",
            "sessions":[]}
    adaptation=develop(bundle)
    blob=json.dumps(adaptation,sort_keys=True).encode()
    report["candidate_sha256"]=hashlib.sha256(blob).hexdigest()
    report["candidate_development"]={k:v for k,v in adaptation.items() if k not in ("adapted_request_profiles","calibration")}
    (out/"candidate.json").write_bytes(blob+b"\n")
    for seed in SEEDS:
        summary,rows=score(seed,bundle,adaptation)
        report["sessions"].append(summary)
        (out/f"summary-{seed}.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
        (out/f"rows-{seed}.jsonl").write_text("".join(json.dumps(row,sort_keys=True)+"\n" for row in rows))
        print("SESSION",seed,json.dumps(summary),flush=True)
    (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("CHECKSUMS",json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir())}),flush=True)

if __name__=="__main__":main()
