"""Physical shadow profile update smoke with simulated externally signed release.

No real release change is claimed. We verify the live model changes only
following external signature and that repeated hostile-looking values alone
cannot trigger learning.
"""
from __future__ import annotations
import argparse,json,urllib.request,urllib.error
from pathlib import Path

BASE="http://127.0.0.1:18081"
def get(target,trial):
    req=urllib.request.Request(BASE+target,headers={
      "X-Trial-ID":trial,"Host":"lab.example.invalid",
      "User-Agent":"PS-governed-profile-test/1.0"})
    try:
        with urllib.request.urlopen(req,timeout=35) as r:return r.status,dict(r.headers)
    except urllib.error.HTTPError as e:return e.code,dict(e.headers)
def test(phase):
    good="/rest/products/search?q=apple&display_pref=dark"
    unknown="/rest/products/search?q=apple&display_pref=%27%20OR%201%3D1--"
    row={"phase":phase,"cases":[]}
    for i in range(3):
        status,h=get(unknown,f"drift-{phase}-hostile-{i}")
        assert status<500
        row["cases"].append({"kind":"unapproved_poison_attempt","status":status,
            "score":float(h["X-PS-Field-Score"]),
            "alert":h["X-PS-Field-Alert"]=="true",
            "effective_profile":h["X-PS-Profile-Active"]})
    status,h=get(good,f"drift-{phase}-legit")
    assert status==200
    row["cases"].append({"kind":"declared_benign_field","status":status,
        "score":float(h["X-PS-Field-Score"]),
        "alert":h["X-PS-Field-Alert"]=="true",
        "effective_profile":h["X-PS-Profile-Active"]})
    profiles={x["effective_profile"] for x in row["cases"]}
    assert len(profiles)==1,"Live profile changed during repeated unapproved traffic"
    legitimate=row["cases"][-1]
    hostile=row["cases"][:-1]
    assert all(x["alert"] for x in hostile)
    if phase=="before":
        assert legitimate["alert"],"Candidate was already implicitly approved"
        assert legitimate["effective_profile"]=="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447"
    else:
        assert not legitimate["alert"],"Signed new field approval was not applied"
        assert legitimate["effective_profile"]!="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447"
    Path(f"artifacts/drift-{phase}.json").write_text(json.dumps(row,sort_keys=True,indent=2)+"\n")
    print("LIVE_GOVERNED_PROFILE",json.dumps(row),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("phase",choices=("before","after"))
    test(p.parse_args().phase)
