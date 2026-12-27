"""Bounded *simulated* multi-identity poisoning stress on a live frozen gateway.

All requests originate on loopback with synthetic X-Forwarded-For metadata.
This is NOT a real distributed-IP or long-duration poisoning evaluation.
"""
from __future__ import annotations
import json,time,urllib.request,urllib.parse
from pathlib import Path
BASE="http://127.0.0.1:18081"
def main():
    expected=json.loads(Path("artifacts/release-approval-summary.json").read_text())["profile_sha256"]
    observed=[]
    for i in range(40):
        user=f"candidate_locale_{i%10:02d}"
        query=urllib.parse.urlencode({"q":"apple","campaign_tag":user})
        req=urllib.request.Request(BASE+"/rest/products/search?"+query,headers={
            "X-Trial-ID":f"simulated-poison-{i:03d}",
            "Host":"lab.example.invalid",
            "X-Forwarded-For":f"198.51.100.{(i%25)+1}",
            "User-Agent":"PSPoisonSimulation/1.0"})
        with urllib.request.urlopen(req,timeout=30) as r:
            status=r.status; headers=dict(r.headers)
            r.read()
        active=headers["X-PS-Profile-Active"]
        alert=headers["X-PS-Field-Alert"]=="true"
        observed.append({"attempt":i,"http_status":status,"alert":alert,
              "active_profile":active,"score":float(headers["X-PS-Field-Score"])})
        if active!=expected:raise AssertionError("Unapproved traffic changed active profile!")
        if not alert:raise AssertionError("Unapproved new field was silently learned")
        time.sleep(.025)
    result={"experiment":"simulated_multi_identity_poison",
       "origin":"single-loopback-runner_with_untrusted_spoofed_forwarded_for",
       "attempts":len(observed),"profile_changes":0,
       "all_unknown_fields_still_alert":all(x["alert"] for x in observed),
       "active_profile_sha256":expected,"observations":observed,
       "scientific_limit":"No automatic learning exists, spoofed client headers are not independent source IPs, duration is ~1s; does not prove resistance to real adaptive poisoning."}
    Path("artifacts/poisoning-stress.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("SIMULATED_POISON_STRESS",json.dumps({
        "attempts":result["attempts"],"profile_changes":0,
        "all_alerted":result["all_unknown_fields_still_alert"]}),flush=True)
if __name__=="__main__":main()
