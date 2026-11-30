"""Pre-registered paired results; explicit numerator/denominator and uncertainty.

All classification outcomes are descriptive. Hybrid and frozen AI are shadow
counterfactuals, not actual enforced responses in this physical campaign.
"""
from __future__ import annotations
import argparse,json,math
from pathlib import Path
from .evidence import EvidenceStore,sha

KEYS=("crs_block_actual","ai_shadow_alert","libinjection_shadow_alert","hybrid_counterfactual_alert")
def wilson(k,n):
    if n==0:return None
    z=1.959963984540054
    q=k/n
    den=1+z*z/n
    c=(q+z*z/(2*n))/den
    d=z*math.sqrt((q*(1-q)+z*z/(4*n))/n)/den
    return [max(0,c-d),min(1,c+d)]
def rate(rows,key):
    n=len(rows);k=sum(bool(x[key]) for x in rows)
    return {"positive":k,"total":n,"proportion":k/n if n else None,
            "wilson_95_descriptive":wilson(k,n)}
def aggregate(root,protocol):
    expected=sha(protocol.read_bytes())
    sessions=[]
    images=None
    all_pairs=[]
    proof_count=0
    for i in range(4):
        base=root/f"s{i}"
        report=json.loads((base/"pairs.json").read_text())
        if report["session"]!=i or report["registered_protocol_sha256"]!=expected:
            raise AssertionError("Protocol/session mismatch")
        if images is None:images=report["images"]
        if images!=report["images"]:raise AssertionError("Image digest changed across sessions")
        store=EvidenceStore(base/"paired.sqlite3")
        verification=store.verify()
        store.close()
        if verification["records"]!=32 or verification["head_sha256"]!=report["evidence"]["head_sha256"]:
            raise AssertionError("Session ledger row count/integrity mismatch")
        if sha((base/"events.jsonl").read_bytes())!=report["evidence"]["jsonl_sha256"]:
            raise AssertionError("Ledger JSONL checksum mismatch")
        pairs=report["pairs"]
        if len(pairs)!=16 or sum(p["category"]=="benign" for p in pairs)!=14:
            raise AssertionError("Incomplete session")
        trials={p["trial_id"] for p in pairs}
        if len(trials)!=16:raise AssertionError("Duplicate paired trial")
        if any(p["control"]["request_sha256"]!=p["experimental"]["request_sha256"]
               for p in pairs):raise AssertionError("Request parity failure")
        session_proofs=[json.loads(x) for x in (base/"oracle-proofs.jsonl").read_text().splitlines()]
        if len(session_proofs)!=2:raise AssertionError("Missing independent oracle artifact records")
        for p in session_proofs:
            proof_bytes=json.dumps(p["proof"],sort_keys=True,separators=(",",":"),ensure_ascii=False,
                                 allow_nan=False).encode()
            if sha(proof_bytes)!=p["proof_sha256"]:raise AssertionError("Proof hash mismatch")
        for p in pairs:
            if p["category"]=="attack_attempt" and p["experimental"]["oracle"]=="verified_success":
                expected_proof=next(x for x in session_proofs if x["arm"]=="experimental" and x["trial_id"]==p["trial_id"])
                # Positive oracle must have challenge transitions AND returned auth evidence.
                proof=expected_proof["proof"]
                if not proof.get("token_sha256"):raise AssertionError("No independent token proof")
                before={str(x.get("key") or x.get("name") or x.get("id")):bool(x.get("solved",False)) for x in proof["before"]["data"]}
                after={str(x.get("key") or x.get("name") or x.get("id")):bool(x.get("solved",False)) for x in proof["after"]["data"]}
                if not any(k in after and not v and after[k] for k,v in before.items()):
                    raise AssertionError("No independently recorded challenge transition")
        sessions.append({"index":i,"records":verification,"attack_oracle":
             next(p for p in pairs if p["category"]=="attack_attempt")["experimental"]["oracle"]})
        all_pairs.extend(pairs)
        proof_count+=len(session_proofs)
    if len(all_pairs)!=64:raise AssertionError("Missing expected paired records")
    benign=[p for p in all_pairs if p["category"]=="benign"]
    neg=[p for p in all_pairs if p["category"]=="negative_probe"]
    attempts=[p for p in all_pairs if p["category"]=="attack_attempt"]
    successes=[p for p in attempts if p["oracle_verified_success"]]
    misses=[p for p in successes if not p["crs_block_actual"]]
    metrics={}
    for key in KEYS:
        metrics[key]={"benign_alert_burden":rate(benign,key),
                      "verified_exploit_detection":rate(successes,key),
                      "negative_probes_positive":rate(neg,key)}
    inc=sum(p["ai_shadow_alert"] for p in misses)
    result={"status":"measured_paired_classification","experiment":"experiment-b-paired-pre-reg-v1",
      "protocol_sha256":expected,"app_image":images["juice_digest"],
      "crs_image":images["crs_digest"],
      "sessions":sessions,"paired_cases":len(all_pairs),"actual_http_requests":2*len(all_pairs),
      "benign_requests":len(benign),"negative_probes":len(neg),
      "attack_attempts":len(attempts),
      "verified_successes":len(successes),
      "inconclusive_attempts":len(attempts)-len(successes),
      "metrics":metrics,
      "incremental_ai":{"caught_crs_missed_verified_exploits":inc,
         "crs_missed_verified_exploits":len(misses),
         "proportion":inc/len(misses) if misses else None,
         "explanation":"Undefined when CRS missed no independently verified exploit"},
      "hybrid_tradeoff":{"extra_benign_alerts":sum(p["hybrid_counterfactual_alert"] and not p["crs_block_actual"] for p in benign),
                          "added_verified_exploits":inc},
      "independence":"4 fresh application sessions, one repeated SQLi template; request-level confidence intervals do not account for within-session dependence",
      "limitations":"AI and hybrid are counterfactual shadow classifications, not actual enforced policy. Small single-attack-family preliminary evaluation; no general superiority claim."}
    (root/"comparison-results.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("PAIRED_COMPARISON",json.dumps({
      "cases":len(all_pairs),"verified_successes":len(successes),
      "crs_detected":metrics["crs_block_actual"]["verified_exploit_detection"]["positive"],
      "ai_detected":metrics["ai_shadow_alert"]["verified_exploit_detection"]["positive"],
      "crs_misses":len(misses),"incremental_ai":result["incremental_ai"],
      "crs_benign_alerts":metrics["crs_block_actual"]["benign_alert_burden"]["positive"],
      "ai_benign_alerts":metrics["ai_shadow_alert"]["benign_alert_burden"]["positive"]}),flush=True)
    return result
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--root",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=Path("paired_protocol_v1.md"))
    a=p.parse_args()
    aggregate(a.root,a.protocol)
