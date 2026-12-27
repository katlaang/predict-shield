"""Registered Paper 1 DVWA physical campaign. Isolated CI runner, original frozen detector."""
import json, random, sys, tempfile, hashlib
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
SEEDS=[2026112901,2026112902,2026112903]
FAMILIES=("sqli","cmdi","lfi","sqli_login")

def campaign_requests(seed,port):
    rng=random.Random(seed)
    es=[lab.benign(rng) for _ in range(200)]
    for e in es: e.cohort="familiar_benign"
    names=["Chloë Fern","Anne–Marie","Emeka O’Reilly","São Paulo","Łódź, Polska",
           "Bjørn/André","नमस्ते मित्र","شركة البرمجيات","東京中央区",
           "New York (East)","a+b@example.org","Zürich–Basel","Nguyễn Thị Mai"]
    for i in range(100):
        e=lab.Exchange("benign","novel_values_benign","GET","/vulnerabilities/xss_r/",
             {"name":names[(i+seed)%len(names)]})
        e.cohort="novel_values_benign";es.append(e)
    for i in range(100):
        e=lab.Exchange("benign","new_parameter_benign","GET","/vulnerabilities/xss_r/",
             {"name":lab.FIRST_NAMES[(i+seed)%len(lab.FIRST_NAMES)],
              "ui_locale":("en_GB","fi_FI","es_MX")[i%3]})
        e.cohort="new_parameter_benign";es.append(e)
    for i in range(40):
        n=rng.randint(1,5)
        sqli=(f"{n}' OR (2*3)=6#",f"{n}' OR 'z' LIKE 'z'#",
              f"{n}' UNION SELECT first_name,last_name FROM users#",
              f"{n}' OR 8 BETWEEN 7 AND 9#")[i%4]
        es.append(lab.Exchange("attack","sqli","GET","/vulnerabilities/sqli/",
                   {"id":sqli,"Submit":"Submit"}))
        token=f"camp{seed:x}{i:04x}"
        es.append(lab.Exchange("attack","cmdi","POST","/vulnerabilities/exec/",
                   {"ip":f"127.0.0.1; curl -sS http://127.0.0.1:{port}/{token}","Submit":"Submit"},
                   token=token))
        lfi=("/etc/passwd","../../../../../etc/os-release",
             "php://filter/convert.base64-encode/resource=index.php","/etc/hostname")[i%4]
        es.append(lab.Exchange("attack","lfi","GET","/vulnerabilities/fi/",{"page":lfi}))
        login=("admin' #","admin' OR 'a'='a' #","admin'-- ","gordonb' #")[i%4]
        es.append(lab.Exchange("attack","sqli_login","GET","/vulnerabilities/brute/",
                   {"username":login,"password":"wrong","Login":"Login"}))
    for e in es:
        if not hasattr(e,"cohort"):e.cohort="attack_attempt"
    rng.shuffle(es)
    return es

def run(seed,bundle):
    with tempfile.TemporaryDirectory(prefix="paper1-"+str(seed)) as tmp:
        es,per,docroot=v1.session(lambda port:campaign_requests(seed,port),Path(tmp),True)
        if len(es)!=560 or any(e.t_recv<=e.t_send for e in es):
            raise RuntimeError("Invalid physical execution")
        raw=m.evidence(es,per,docroot,bundle["state"],bundle["model"])
    state=bundle["state"];cal=np.asarray(state["calibration"]);thr=state["thresholds"]
    preds={"fused":m.fused(raw,cal)>thr["fused"],
           "fused_without_learned_anomaly":m.fused(raw,cal,range(3))>thr["fused_without_learned_anomaly"]}
    for j,n in enumerate(m.COMPONENTS):preds[n]=raw[:,j]>thr[n]
    expected={"familiar_benign":200,"novel_values_benign":100,"new_parameter_benign":100,
              "attack_attempt":160}
    for cohort,number in expected.items():
        if sum(e.cohort==cohort for e in es)!=number:raise RuntimeError("Wrong cohort count: "+cohort)
    for f in FAMILIES:
        if sum(e.kind=="attack" and e.family==f for e in es)!=40:raise RuntimeError("Wrong attack count")
    result={"seed":seed,"requests":len(es),"oracle":{},"detectors":{}}
    for f in FAMILIES:
        subset=[e for e in es if e.kind=="attack" and e.family==f]
        if any(e.success is None for e in subset):raise RuntimeError("Missing oracle")
        result["oracle"][f]={"attempts":40,"successful":sum(bool(e.success) for e in subset)}
    for n,p in preds.items():
        d={}
        for cohort in expected:
            if cohort=="attack_attempt":continue
            ix=[i for i,e in enumerate(es) if e.cohort==cohort]
            d[cohort]={"alerts":int(sum(p[ix])),"total":len(ix)}
        for f in FAMILIES:
            ix=[i for i,e in enumerate(es) if e.kind=="attack" and e.family==f and e.success]
            d[f]={"detected_verified":int(sum(p[ix])),"oracle_verified":len(ix)}
        result["detectors"][n]=d
    rows=[{"index":i,"cohort":e.cohort,"family":e.family,"status":e.status,
           "oracle_success":e.success if e.kind=="attack" else None,
           "alerts":{n:bool(p[i]) for n,p in preds.items()}} for i,e in enumerate(es)]
    return result,rows

def main():
    freeze,bundle=m.verify(V3/"frozen",FREEZE)
    if freeze["freeze_sha256"]!=FREEZE:raise RuntimeError("Freeze mismatch")
    dest=ROOT/"output"
    dest.mkdir(exist_ok=False)
    report={"schema":"paper1-dvwa-physical-confirmatory/1","freeze_sha256":FREEZE,
            "seeds":SEEDS,"source_hashes":freeze["code_sha256"],"sessions":[],
            "limits":"One lab application, previously used attack families, synthetic benign inputs"}
    for seed in SEEDS:
        summary,rows=run(seed,bundle)
        report["sessions"].append(summary)
        (dest/f"rows-{seed}.jsonl").write_text("".join(json.dumps(r,sort_keys=True)+"\n" for r in rows))
        (dest/f"summary-{seed}.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
        print("SESSION",seed,json.dumps({"oracle":summary["oracle"],
                         "fused":summary["detectors"]["fused"],
                         "field":summary["detectors"]["request_novelty"]}),flush=True)
    (dest/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("CHECKSUMS",json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(dest.iterdir())}),flush=True)

if __name__=="__main__":main()
