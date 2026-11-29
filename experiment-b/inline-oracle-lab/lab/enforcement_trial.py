"""Physical local enforcement check. No exploit-rate claim from one request."""
from __future__ import annotations
import json,urllib.request,urllib.error
from pathlib import Path
from .golden_trial import snapshot,token_evidence
def main():
    before=snapshot("experimental")
    payload=json.dumps({"email":"' OR 1=1--","password":"invalid-test-password"},separators=(",",":")).encode()
    req=urllib.request.Request("http://127.0.0.1:18081/rest/user/login",data=payload,
        headers={"Host":"lab.example.invalid","Content-Type":"application/json",
                 "X-Trial-ID":"golden-enforcement-policy-check"},method="POST")
    try:
        with urllib.request.urlopen(req,timeout=30) as response:
            status,headers,body=response.status,response.headers,response.read()
    except urllib.error.HTTPError as e:
        status,headers,body=e.code,e.headers,e.read()
    after=snapshot("experimental")
    assert status==403,(status,body[:200])
    assert headers.get("X-PS-Policy")=="block",headers
    assert headers.get("X-PS-Policy-Mode")=="enforce",headers
    assert headers.get("X-PS-Libinjection")=="true",headers
    assert headers.get("X-PS-Profile-Freeze"),"Model verification missing"
    assert before==after,"App challenge state changed during blocked request"
    result={"status":"enforcement_smoke_passed","http_status":status,
            "signature_flag":True,"policy_decision":"block","policy_mode":"enforce",
            "app_challenge_state_unchanged":True,
            "note":"Gateway stopped request before CRS/app; no per-request exploit success verdict is asserted"}
    out=Path("artifacts/policy-enforcement.json")
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("ENFORCEMENT_SMOKE",json.dumps(result),flush=True)
if __name__=="__main__":main()
