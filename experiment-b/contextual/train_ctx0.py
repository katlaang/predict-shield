"""CTX-0 unsupervised context model, trained and calibrated on disjoint
synthetic legitimate workflows only. No production exploit efficacy claimed.
"""
from __future__ import annotations
import hashlib,json,os,pickle,sys
from pathlib import Path
import numpy as np
from sklearn.ensemble import IsolationForest
from context_features import FEATURE_NAMES
from synthetic_cohort import splits

def digest(data):return hashlib.sha256(data).hexdigest()
def encode(rows):
    return np.asarray([row["context"].features() for row in rows],dtype=np.float64)
def run(out:Path):
    out.mkdir(parents=True,exist_ok=True)
    dev,cal,test=splits()
    # Safeguard: test probe labels are absent from any predictor feature object.
    assert "is_synthetic_probe" not in FEATURE_NAMES
    assert all(not r["is_synthetic_probe"] for r in dev+cal)
    train=encode(dev);cal_x=encode(cal)
    model=IsolationForest(n_estimators=100,contamination="auto",random_state=20261202)
    model.fit(train)
    # Invert sklearn's decision_function: higher means more anomalous.
    scores=-model.decision_function(cal_x)
    threshold=float(np.quantile(scores,0.95))
    blob=pickle.dumps(model,protocol=4)
    (out/"context-model.pkl").write_bytes(blob)
    (out/"model-sha256.txt").write_text(digest(blob)+"\n")
    samples=[]
    for entry in test:
        context=entry["context"]
        assert not context.requires_review()
        score=float(-model.decision_function(np.asarray([context.features()],dtype=np.float64))[0])
        # 'review' is deliberately NOT an automatic deny or an authorization grant.
        samples.append({"actor":entry["actor"],"resource":entry["resource"],
          "is_synthetic_probe":entry["is_synthetic_probe"],
          "anomaly_score":score,"alert":score>threshold,"decision":"observe_and_review" if score>threshold else "observe"})
    benign=[v for v in samples if not v["is_synthetic_probe"]]
    probes=[v for v in samples if v["is_synthetic_probe"]]
    result={"status":"simulation_only","protocol":"CTX-0","model_type":"IsolationForest",
      "model_sha256":digest(blob),"feature_names":list(FEATURE_NAMES),
      "data_counts":{"development_benign":len(dev),"calibration_benign":len(cal),
                     "heldout_benign":len(benign),"heldout_synthetic_probes":len(probes)},
      "threshold":threshold,"threshold_selection":"95th_percentile_disjoint_benign_calibration_only",
      "benign_alerts":sum(v["alert"] for v in benign),"benign_denominator":len(benign),
      "synthetic_probe_alerts":sum(v["alert"] for v in probes),
      "synthetic_probe_denominator":len(probes),"records":samples,
      "scope":"Synthetic data only. No oracle-verified successful exploits, no physically deployed model and no AI superiority claim."}
    raw=json.dumps(result,sort_keys=True,indent=2,allow_nan=False)
    (out/"ctx0-simulation.json").write_text(raw+"\n")
    print("CTX0_SIMULATION",json.dumps({k:result[k] for k in (
      "model_sha256","data_counts","threshold","benign_alerts",
      "benign_denominator","synthetic_probe_alerts","synthetic_probe_denominator")}),flush=True)
    return result
if __name__=="__main__":run(Path(sys.argv[1] if len(sys.argv)>1 else "artifacts/ctx0"))
