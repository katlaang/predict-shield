"""VA-CMDI-1 analysis: identical real target replicas and independent
sentinel proof. Do not infer AI superiority from three repeats."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from .evidence import EvidenceStore,sha
from .analyze_paired import wilson
KEYS=("crs_block_actual","ai_shadow_alert","libinjection_shadow_alert","hybrid_shadow_alert")
def summarize(rows,key):
    n=len(rows);k=sum(bool(x[key]) for x in rows)
    return {"alerts":k,"total":n,"ratio":k/n if n else None,
      "wilson_95_descriptive":wilson(k,n)}
def run(root,protocol):
    ph=sha(protocol.read_bytes())
    all_rows=[];images=None
    for s in range(3):
        folder=root/f"s{s}"
        data=json.loads((folder/"paired.json").read_text())
        if data["session"]!=s or data["protocol_sha256"]!=ph:
            raise AssertionError("Protocol or session mismatch")
        if images is None:images=data["images"]
        elif data["images"]!=images:raise AssertionError("Different image digests across sessions")
        store=EvidenceStore(folder/"evidence.sqlite3")
        chain=store.verify();store.close()
        if chain["records"]!=10 or chain["head_sha256"]!=data["chain"]["head_sha256"]:
            raise AssertionError("Missing or invalid session evidence")
        if sha((folder/"events.jsonl").read_bytes())!=data["chain"]["jsonl_sha256"]:
            raise AssertionError("JSONL mismatch")
        if len(data["pairs"])!=5 or len((folder/"sentinel-proofs.jsonl").read_text().splitlines())!=2:
            raise AssertionError("Incomplete sentinel evidence")
        for row in data["pairs"]:
            if row["control"]["hash"]!=row["experimental"]["hash"]:
                raise AssertionError("Canonical request parity lost")
        for line in (folder/"sentinel-proofs.jsonl").read_text().splitlines():
            artifact=json.loads(line)
            from .evidence import canonical
            if sha(canonical(artifact["observation"]))!=artifact["sha256"]:
                raise AssertionError("Oracle artifact hash invalid")
        all_rows.extend(data["pairs"])
    benign=[x for x in all_rows if x["category"]=="benign"]
    attacks=[x for x in all_rows if x["category"]=="attack_attempt"]
    verified=[x for x in attacks if x["oracle_success"]]
    missed=[x for x in verified if not x["crs_block_actual"]]
    result={"status":"measured_preliminary_heldout_application",
     "protocol_sha256":ph,"images":images,"sessions":3,"paired_cases":15,
     "physical_http_requests":30,"benign_cases":len(benign),
     "attack_attempts":len(attacks),"oracle_verified_successes":len(verified),
     "baselines":{k:{"benign_alerts":summarize(benign,k),
                     "verified_exploit_detection":summarize(verified,k)}
                   for k in KEYS},
     "delta_ai":{"caught_crs_missed_verified_exploits":sum(x["ai_shadow_alert"] for x in missed),
       "crs_missed_verified_exploits":len(missed),
       "rate":sum(x["ai_shadow_alert"] for x in missed)/len(missed) if missed else None},
     "limitations":"One external application, three restarts, one repeated known command-injection family, original Juice Shop model zero-shot, hybrid counterfactual. OCI image tag latest resolved at runtime; no claimed generality."}
    (root/"vulnapp-results.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("VULNAPP_COMPARISON",json.dumps({"verified":len(verified),
      "crs_blocked_verified":result["baselines"]["crs_block_actual"]["verified_exploit_detection"]["alerts"],
      "ai_flagged_verified":result["baselines"]["ai_shadow_alert"]["verified_exploit_detection"]["alerts"],
      "crs_benign_blocks":result["baselines"]["crs_block_actual"]["benign_alerts"]["alerts"],
      "ai_benign_alerts":result["baselines"]["ai_shadow_alert"]["benign_alerts"]["alerts"],
      "delta_ai":result["delta_ai"]}),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--root",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=Path("vulnapp_paired_protocol_v1.md"))
    a=p.parse_args();run(a.root,a.protocol)
