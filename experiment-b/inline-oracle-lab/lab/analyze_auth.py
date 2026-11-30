"""AUTH-1 aggregate. Ordinary failed logins are legitimate human events in
this registered controlled cohort, not verified intrusion attempts."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from .evidence import EvidenceStore,sha
from .analyze_paired import wilson

KEYS=("crs_block_actual","ai_shadow_alert","libinjection_shadow_alert","hybrid_shadow_alert")
def describe(rows,key):
    total=len(rows);pos=sum(bool(x[key]) for x in rows)
    return {"alerts":pos,"total":total,
             "rate":pos/total if total else None,
             "wilson_95_descriptive":wilson(pos,total)}
def analyze(root,protocol):
    ph=sha(protocol.read_bytes())
    all_rows=[]
    app_image=None
    for s in range(4):
        folder=root/f"s{s}"
        doc=json.loads((folder/"auth-pairs.json").read_text())
        if doc["protocol_sha256"]!=ph or doc["session"]!=s:raise AssertionError("Frozen protocol mismatch")
        if app_image is None:app_image=doc["images"]
        if app_image!=doc["images"]:raise AssertionError("Image drift across sessions")
        db=EvidenceStore(folder/"auth.sqlite3")
        proof=db.verify();db.close()
        if proof["records"]!=18 or proof["head_sha256"]!=doc["ledger"]["head_sha256"]:
            raise AssertionError("Ledger corruption or missing paired events")
        if sha((folder/"auth.jsonl").read_bytes())!=doc["ledger"]["jsonl_sha256"]:
            raise AssertionError("Corrupted JSONL")
        rows=doc["pairs"]
        if len(rows)!=9:raise AssertionError("Incomplete session")
        if len({x["trial_id"] for x in rows})!=9:raise AssertionError("Duplicate trial")
        if len((folder/"auth-proofs.jsonl").read_text().splitlines())!=9:
            raise AssertionError("Missing independent authentication responses")
        if any(x["control"]["request_sha256"]!=x["experimental"]["request_sha256"]
               for x in rows):raise AssertionError("Pair hash mismatch")
        all_rows.extend(rows)
    if len(all_rows)!=36:raise AssertionError("Expected 36 paired ordinary actions")
    by_category={name:[r for r in all_rows if r["category"]==name]
         for name in ("legitimate_successful_login","legitimate_failed_login","legitimate_search")}
    if [len(by_category[x]) for x in by_category] != [16,16,4]:
        raise AssertionError("Missing registered category")
    results={"status":"measured_authentication_classification",
         "protocol_sha256":ph,"images":app_image,"independent_app_sessions":4,
         "paired_actions":36,"physical_http_requests":72,
         "all_legitimate_cases":len(all_rows),
         "category_counts":{k:len(v) for k,v in by_category.items()},
         "baselines":{key:{"all_legitimate_actions":describe(all_rows,key),
             **{name:describe(rows,key) for name,rows in by_category.items()}}
                 for key in KEYS},
         "limitations":"Scripted small set of publicly seeded legitimate credentials, one app, only four session clusters; no general FPR claim. AI/hybrid are shadow decisions. No attack efficacy measured."}
    (root/"auth-results.json").write_text(json.dumps(results,sort_keys=True,indent=2)+"\n")
    print("AUTH_COMPARISON",json.dumps({"paired_actions":36,
        "crs_false_blocks":results["baselines"]["crs_block_actual"]["all_legitimate_actions"]["alerts"],
        "ai_false_alerts":results["baselines"]["ai_shadow_alert"]["all_legitimate_actions"]["alerts"],
        "hybrid_false_alerts":results["baselines"]["hybrid_shadow_alert"]["all_legitimate_actions"]["alerts"],
        "valid_login_ai_alerts":results["baselines"]["ai_shadow_alert"]["legitimate_successful_login"]["alerts"],
        "failed_login_ai_alerts":results["baselines"]["ai_shadow_alert"]["legitimate_failed_login"]["alerts"]}),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=Path("auth_protocol_v2.md"))
    a=p.parse_args()
    analyze(a.root,a.protocol)
