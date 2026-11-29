"""Physical DVWA baseline comparison and governed benign-drift follow-up.
Records every scored request and exact frozen model hash. Never tunes on test data.
"""
from __future__ import annotations
import argparse, hashlib, json, random, sys, tempfile, urllib.error, urllib.parse, urllib.request
from pathlib import Path
import numpy as np

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(ROOT/"dvwa-correlation-v3"),str(ROOT/"dvwa-correlation")]
import model_v3 as m
import detector as det
import lab

FREEZE="7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a"
SEED=2026112981
BENIGN_APPROVED=("Archive Registry ☀","Library/Encyclopedia v.2","Māori–English Index",
                 "Dawson (Arts) #54","Lunar Coop • 2026","Anika O'Clare [North]",
                 "海洋研究中心","Cooperative Ægir/Ørn")
UNSEEN_FUTURE=("New format ☮️ \t", "Archive <Δ> [C]", "Long future name "+("xyz"*55),
               "αβγ≠δ | suite", "☂️⛵=new-kind", "Version 4 \n New Line")
NEW_FIELDS=("display_pref","campaign_tag")
HEADERS={"User-Agent":"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
         "Accept":"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
         "Accept-Language":"en-US,en;q=0.5","Accept-Encoding":"identity"}

def proposed_benign(i,kind):
    if kind=="approved":
        e=lab.Exchange("benign","approved","GET","/vulnerabilities/xss_r/",
             {"name":BENIGN_APPROVED[i%len(BENIGN_APPROVED)]})
    elif kind=="approved_field":
        e=lab.Exchange("benign","approved_field","GET","/vulnerabilities/xss_r/",
             {"name":lab.FIRST_NAMES[i%len(lab.FIRST_NAMES)],"ui_locale":("en_GB","fi_FI","es_MX")[i%3]})
    elif kind=="future":
        e=lab.Exchange("benign","future","GET","/vulnerabilities/xss_r/",
             {"name":UNSEEN_FUTURE[i%len(UNSEEN_FUTURE)]})
    else:
        e=lab.Exchange("benign","future_field","GET","/vulnerabilities/xss_r/",
             {"name":lab.FIRST_NAMES[i%len(lab.FIRST_NAMES)],
              NEW_FIELDS[i%len(NEW_FIELDS)]:"display-only"})
    e.cohort=kind
    return e

def session_plan(port):
    rng=random.Random(SEED)
    out=[]
    for _ in range(200):
        e=lab.benign(rng);e.cohort="familiar";out.append(e)
    for kind in ("approved","approved_field","future","future_field"):
        for i in range(60):out.append(proposed_benign(i,kind))
    att=lab.attacks(random.Random(SEED+22),port,40)
    for e in att:e.cohort="attack_attempt"
    out+=att
    random.Random(SEED+99).shuffle(out)
    return out

def approved_profile(state):
    # Approval evidence is *explicit and trusted*, separate from current
    # evaluation labels; never adapt to observed attack or unverified input.
    authorized=[proposed_benign(i,k) for k in ("approved","approved_field") for i in range(60)]
    profile=m.request_profiles(authorized)
    base=state["request_profiles"]
    fields={}
    for name in set(base["fields"])|set(profile["fields"]):
        a,b=base["fields"].get(name),profile["fields"].get(name)
        if a is None:fields[name]=b
        elif b is None:fields[name]=a
        else:fields[name]={"chars":sorted(set(a["chars"])|set(b["chars"])),
            "min":min(a["min"],b["min"]),"max":max(a["max"],b["max"])}
    return {"paths":sorted(set(base["paths"])|set(profile["paths"])),"fields":fields}

def supervised_train():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    # Development-only generated labels; distinct seeds from physical test.
    # Reference receives attack labels, so not an equal-information competitor.
    rng=random.Random(2026112801)
    b=[lab.benign(rng) for _ in range(800)]
    a=lab.attacks(random.Random(2026112802),40001,100)
    txt=[encode_text(e) for e in b+a]
    target=np.array([0]*len(b)+[1]*len(a))
    vec=TfidfVectorizer(analyzer="char",ngram_range=(1,4),
                       max_features=35000,sublinear_tf=True)
    model=LogisticRegression(C=1.0,class_weight="balanced",
                             random_state=2026112803,max_iter=1000)
    model.fit(vec.fit_transform(txt),target)
    # Separate *benign* calibration, fixed before physical test scores
    rng2=random.Random(2026112804)
    cal=[lab.benign(rng2) for _ in range(600)]
    scores=model.decision_function(vec.transform([encode_text(e) for e in cal]))
    threshold=det.normal_threshold(scores,0.005)
    return vec,model,float(threshold)

def encode_text(e):
    return e.method+" "+e.path+" "+urllib.parse.urlencode(e.params)

def crs_status(e,base):
    q=urllib.parse.urlencode(e.params)
    u=base.rstrip("/")+e.path
    body=None
    if e.method=="GET":u+=("?"+q if q else "")
    else:body=q.encode()
    h=dict(HEADERS)
    if body:h["Content-Type"]="application/x-www-form-urlencoded"
    req=urllib.request.Request(u,data=body,headers=h,method=e.method)
    try:
        with urllib.request.urlopen(req,timeout=20) as r:return r.status
    except urllib.error.HTTPError as err:return err.code

def eval_all(es,per,docroot,bundle,crs_url,out):
    import libinjection
    state=bundle["state"]
    raw=m.evidence(es,per,docroot,state,bundle["model"])
    cal=np.asarray(state["calibration"])
    full=m.fused(raw,cal)>state["thresholds"]["fused"]
    field=raw[:,0]>state["thresholds"]["request_novelty"]
    updated=approved_profile(state)
    # The original frozen field threshold remains unchanged.
    updated_field=np.array([m.request_novelty(e,updated)>state["thresholds"]["request_novelty"] for e in es])
    vec,model,thr=supervised_train()
    supervised=model.decision_function(vec.transform([encode_text(e) for e in es]))>thr
    libinj=np.array([any(bool(libinjection.is_sql_injection(str(v))["is_sqli"])
                         for v in e.params.values()) for e in es])
    crs=np.array([crs_status(e,crs_url)==403 for e in es])
    preds={"frozen_full":full,"frozen_field":field,"approved_profile_field":updated_field,
           "supervised_labeled_reference":supervised,"libinjection":libinj,"owasp_crs_pl1":crs}
    cohorts=("familiar","approved","approved_field","future","future_field")
    res={"schema":"paper1-dvwa-reviewer-baselines-drift/1","freeze_sha256":FREEZE,
         "requests":len(es),"supervised_calibration_threshold":thr,
         "baseline_scope":"CRS native PL1; all original method/path/parameters with static fallback backend; supervised trained on separate generator-labelled data; libinjection SQL tokenizer",
         "profile_approval":"approved and approved_field samples are explicitly pre-authorized; future and future_field never approved",
         "oracle":{},"results":{}}
    for f in ("sqli","cmdi","lfi","sqli_login"):
        idx=[i for i,e in enumerate(es) if e.kind=="attack" and e.family==f]
        res["oracle"][f]={"attempted":len(idx),"successful":int(sum(es[i].success for i in idx))}
    for name,flags in preds.items():
        d={}
        for c in cohorts:
            idx=[i for i,e in enumerate(es) if e.cohort==c]
            d[c]={"alerts":int(flags[idx].sum()),"total":len(idx)}
        for f in ("sqli","cmdi","lfi","sqli_login"):
            idx=[i for i,e in enumerate(es) if e.kind=="attack" and e.family==f and e.success]
            d[f]={"detected_verified":int(flags[idx].sum()),"verified_success":len(idx)}
        res["results"][name]=d
    out.mkdir(exist_ok=False,parents=True)
    (out/"report.json").write_text(json.dumps(res,indent=2,sort_keys=True)+"\n")
    (out/"decisions.jsonl").write_text("".join(json.dumps({
            "index":i,"cohort":e.cohort,"family":e.family,"oracle_success":e.success if e.kind=="attack" else None,
            "alerts":{k:bool(v[i]) for k,v in preds.items()}},sort_keys=True)+"\n"
            for i,e in enumerate(es)))
    print("RESULT",json.dumps(res),flush=True)
    print("CHECKSUMS",json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir()}),flush=True)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--crs-url",default="http://127.0.0.1:8080")
    a=ap.parse_args()
    freeze,bundle=m.verify(ROOT/"dvwa-correlation-v3"/"frozen",FREEZE)
    with tempfile.TemporaryDirectory(prefix="paper1-baseline-drift-") as temp:
        es,per,root=det.session(session_plan,Path(temp),True)
        if len(es)!=600 or sum(e.cohort=="attack_attempt" for e in es)!=160:
            raise SystemExit("wrong physical execution count")
        if any(e.t_recv<=e.t_send for e in es):raise SystemExit("incomplete HTTP execution")
        eval_all(es,per,root,bundle,a.crs_url,HERE/"dvwa-output")

if __name__=="__main__":main()
