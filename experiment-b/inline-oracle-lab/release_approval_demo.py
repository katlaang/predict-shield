"""External simulated release approver. Private key never enters the AI gateway.

This lab emulates a signed contract update on a single pinned app version.
It is NOT an authentic application software-upgrade experiment.
"""
from __future__ import annotations
import json,os,secrets,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from lab.profile_registry import ProfileRegistry,authorization
from verified_profile import canonical,digest

def main():
    root=Path("artifacts")
    images=json.loads((root/"images.json").read_text())
    parent="fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447"
    # Explicit allowlist of one test field. The JavaScript app ignores this
    # optional field; the release is simulated, not derived from OpenAPI.
    claims={"frozen_model_sha256":parent,
        "app_digest":images["juice_digest"],"release_id":"SIMULATED_signed_optional_field_v1",
        "independent_validation_digest":digest({"benign":"display_pref=dark",
                     "app_status":"expected_HTTP_200","registration":"operator_lab_fixture"}),
        "max_new_fields":1,"new_fields":{
          "/rest/products/search|display_pref":{"chars":["alpha"],"min":4,"max":5}}}
    private=Ed25519PrivateKey.generate()
    pub=private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw).hex()
    sig=private.sign(canonical(claims)).hex()
    (root/"approved-profile.json").write_text(json.dumps({"claims":claims,"signature":sig},
          sort_keys=True,indent=2)+"\n")
    # HMAC only exists in the separate signer and registry process.
    reg=ProfileRegistry(root/"registry.sqlite3")
    try:
        reg.bootstrap("juice-shop",parent)
        proposal={"app_id":"juice-shop","parent_digest":parent,
                  "proposed_digest":digest(claims),
                  "approved_release":claims["release_id"],
                  "independent_validation_digest":claims["independent_validation_digest"],
                  "max_new_fields":1,"new_fields":1}
        key=secrets.token_bytes(32)
        transaction=reg.promote(proposal,authorization(proposal,key),key)
    finally:reg.db.close()
    (root/"release-approval-summary.json").write_text(json.dumps({
         "release_type":"simulated_only","profile_sha256":digest(claims),
         "parent_model_freeze":parent,"approval_public_key":pub,
         "registry_revision":transaction["revision"],"signed_claims":claims},
         sort_keys=True,indent=2)+"\n")
    # The only output the workflow needs is the *public* verifier key and
    # the application digest. Neither private signing key is persisted.
    output=os.environ.get("GITHUB_ENV")
    if not output:raise RuntimeError("Only run inside GitHub Actions")
    with open(output,"a") as f:
        f.write("PS_PROFILE_APPROVAL_FILE=/workspace/experiment-b/inline-oracle-lab/artifacts/approved-profile.json\n")
        f.write("PS_APPROVER_PUBLIC_KEY_HEX="+pub+"\n")
        f.write("PS_EXPECTED_APP_DIGEST="+images["juice_digest"]+"\n")
    print("SIMULATED_RELEASE_APPROVED",json.dumps({"profile":digest(claims),
       "registry_revision":transaction["revision"],"key_exposure":"public_only"}),flush=True)
if __name__=="__main__":main()
