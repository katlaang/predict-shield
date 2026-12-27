"""Synthetic contract tests; never mistake mocks for real lab effectiveness."""
import copy
import unittest
from datetime import datetime, timedelta, timezone

from predict_shield.ai_contracts import EvidenceSnapshot
from predict_shield.assessment import Evidence
from predict_shield.risk_evidence import canonical_digest
from unified_lab_case_adapter import execute_bound_lab_case

NOW=datetime(2026,11,14,22,0,tzinfo=timezone.utc)
ASSET="docker:"+"b"*64
CVE="CVE-2026-12345"
PURL="pkg:maven/org.example/core@1.0"
CONTROL="control-"+"x"*32
ORACLE="oracle-"+"y"*32


def discovery():
    document={"schema":"predict-shield/asset-discovery-report/1",
             "assets":[{"asset_id":ASSET,"container_id":"b"*64,
                        "image_id":"sha256:"+"a"*64}]}
    document["sha256"]=canonical_digest(document)
    return document


def plan():
    return {
        "schema":"predict-shield/unified-ai-case-plan/1",
        "case_id":"test-case",
        "created_at":NOW.isoformat(),
        "selection_status":"ELIGIBLE_LAB_PLAN",
        "selected_action":"resync_policy",
        "scope_snapshot_id":"lab-scope:lab-sha",
        "selected_action_model_fingerprint":"trained-bundle-fingerprint",
        "discovery_sha256":discovery()["sha256"],
        "applicability":"VERIFIED",
        "applicability_evidence_sources":["independent-advisory-check"],
        "dispatch_authorized":False,
        "independent_verification":"NOT_EVALUATED",
        "ai_proposals":[{"asset_id":ASSET,"cve":CVE,"purl":PURL,
                         "action_id":"resync_policy","status":"MODEL_PROPOSAL_UNVERIFIED",
                         "execution_authorized":False}],
    }


def evidence():
    return Evidence(asset=ASSET,assertion="cve-applicable:"+CVE+":"+PURL,
                    observed_pass=True,observed_at=NOW,
                    source="independent-advisory-check",independent=True)


def responses(verdict=True, action="resync_policy", trusted=True, scope=True,
              model="trained-bundle-fingerprint", live_image="sha256:"+"a"*64):
    snapshot=EvidenceSnapshot("lab-scope:lab-sha","test-case",NOW,
                               ("lab-gateway","docker"),trusted,scope)
    def collector(**kwargs):
        return snapshot,{"status":"LAB_SCOPE_SUPPORTED",
                         "production_scope_attested":False},{"sha256":"lab-sha"}
    def selector(bundle,pre_action,snapshot,**kwargs):
        return {"lab_only":True,"action_executed":False,
                "abstained":False,"selected_action":action,
                "case_id":"test-case","snapshot_id":snapshot.snapshot_id,
                "model_fingerprint":model,
                "screened":{action:{"decision":"ELIGIBLE_AUTOMATIC"}}}
    calls=[]
    def executor(rec,**kwargs):
        calls.append(rec["selected_action"])
        return {"schema":"predict-shield/lab-execution-record/1",
                "selected_action":rec["selected_action"],
                "lab_only":True,"action_executed":True,
                "oracle_verdict":"VERIFIED_LAB_ONLY"}
    def oracle_reader(token):
        return {"inventory_complete":True,
                "direct_target_observations_complete":True,
                "all_revoked_access_denied":verdict}
    def gateway_reader():
        return [{"http_status":403 if verdict else 200} for _ in range(6)]
    def assets():
        return [{"asset_id":ASSET,"container_id":"b"*64,"image_id":live_image,
                 "project":"psunified"}]
    return {"scope_collector":collector,"lab_selector":selector,
            "lab_executor":executor,"post_oracle_reader":oracle_reader,
            "post_gateway_reader":gateway_reader,
            "asset_inventory_reader":assets}, calls


def run(p=None, callbacks=None, observations=None, **kw):
    c,_=responses()
    if callbacks is not None:
        c=callbacks
    params={
        "project":"psunified",
        "source_discovery":discovery(),
        "model_bundle":{"training_fingerprint":"trained-bundle-fingerprint"},
        "pre_action":{"run_id":"test-case","oracle_features_excluded":True,
                      "experiment_type":"real_kafka_multijvm_lab"},
        "control_token":CONTROL,"oracle_token":ORACLE,
        "remaining_lab_budget":30,
        "applicability_observations":(evidence(),) if observations is None else observations,
        "now":NOW,
        **c,
    }
    params.update(kw)
    return execute_bound_lab_case(p or plan(),**params)


class UnifiedBridgeTests(unittest.TestCase):
    def test_policy_eligible_case_rechecks_oracle_but_not_cve(self):
        callback,calls=responses()
        outcome=run(callbacks=callback)
        self.assertEqual(calls,["resync_policy"])
        self.assertEqual(outcome["authorization_control_outcome"],"VERIFIED_LAB_ONLY")
        self.assertEqual(outcome["vulnerability_remediation_outcome"],"INDETERMINATE")
        self.assertFalse(outcome["vulnerability_remediation_verified"])
        self.assertEqual(outcome["unmeasured_service_continuity"],"UNKNOWN")

    def test_alternative_requires_fresh_independent_action_evidence_and_reselection(self):
        p=plan()
        p["selected_action"]="gateway_restrict"
        p["action_applicability"]={"gateway_restrict":{
            "status":"VERIFIED","has_registered_checks":True,
            "evidence_sources":["action-observer"]}}
        p["ranked_eligible_actions"]=[{"action_id":"gateway_restrict","score":0.1}]
        assertion="action-applicable:test-case:gateway_restrict:"+CVE+":"+PURL
        good=Evidence(ASSET,assertion,True,NOW,"action-observer",True)
        callback,calls=responses(action="gateway_restrict")
        with self.assertRaisesRegex(ValueError,"Fresh independent action"):
            run(p,callback)
        self.assertEqual(calls,[])
        result=run(p,callback,action_applicability_observations=(good,))
        self.assertEqual(calls,["gateway_restrict"])
        self.assertEqual(result["selected_action"],"gateway_restrict")
        self.assertFalse(result["vulnerability_remediation_verified"])

    def test_alternative_rejects_stale_changed_or_unranked_support(self):
        p=plan(); p["selected_action"]="gateway_restrict"
        p["action_applicability"]={"gateway_restrict":{
            "status":"VERIFIED","has_registered_checks":True,
            "evidence_sources":["action-observer"]}}
        p["ranked_eligible_actions"]=[{"action_id":"gateway_restrict"}]
        assertion="action-applicable:test-case:gateway_restrict:"+CVE+":"+PURL
        stale=Evidence(ASSET,assertion,True,NOW-timedelta(seconds=301),"action-observer",True)
        changed=Evidence(ASSET,assertion,True,NOW,"different-observer",True)
        callback,calls=responses(action="gateway_restrict")
        for observation,reason in ((stale,"Fresh independent action"),(changed,"source changed")):
            with self.assertRaisesRegex(ValueError,reason):
                run(p,callback,action_applicability_observations=(observation,))
        p["ranked_eligible_actions"]=[]
        with self.assertRaisesRegex(ValueError,"planning evidence"):
            run(p,callback)
        self.assertEqual(calls,[])

    def test_alternative_still_requires_fresh_selector_agreement(self):
        p=plan(); p["selected_action"]="gateway_restrict"
        p["action_applicability"]={"gateway_restrict":{
            "status":"VERIFIED","has_registered_checks":True,
            "evidence_sources":["action-observer"]}}
        p["ranked_eligible_actions"]=[{"action_id":"gateway_restrict"}]
        observation=Evidence(ASSET,"action-applicable:test-case:gateway_restrict:"+CVE+":"+PURL,
                             True,NOW,"action-observer",True)
        callback,calls=responses(action="resync_policy")
        with self.assertRaisesRegex(ValueError,"selection"):
            run(p,callback,action_applicability_observations=(observation,))
        self.assertEqual(calls,[])

    def test_evaluation_requires_pinned_digest_and_is_forwarded(self):
        callback,calls=responses()
        evaluation={"training_fingerprint":"trained-bundle-fingerprint"}
        with self.assertRaisesRegex(ValueError,"digest"):
            run(callbacks=callback,model_evaluation=evaluation,trusted_evaluation_sha256="wrong")
        self.assertEqual(calls,[])
        selector=callback["lab_selector"]
        seen={}
        def capture(*args,**kwargs):
            seen.update(kwargs)
            return selector(*args,**kwargs)
        callback["lab_selector"]=capture
        run(callbacks=callback,model_evaluation=evaluation,
            trusted_evaluation_sha256=canonical_digest(evaluation))
        self.assertEqual(seen["model_evaluation"],evaluation)

    def test_executor_ack_does_not_override_negative_oracle(self):
        callback,calls=responses(verdict=False)
        result=run(callbacks=callback)
        self.assertEqual(calls,["resync_policy"])
        self.assertEqual(result["authorization_control_outcome"],"NOT_VERIFIED_LAB_ONLY")
        self.assertFalse(result["vulnerability_remediation_verified"])

    def test_no_current_applicability_no_dispatch(self):
        callback,calls=responses()
        with self.assertRaisesRegex(ValueError,"applicability"):
            run(callbacks=callback,observations=())
        self.assertEqual(calls,[])

    def test_stale_case_no_dispatch(self):
        callback,calls=responses()
        p=plan();p["created_at"]="2026-11-14T20:00:00+00:00"
        with self.assertRaisesRegex(ValueError,"Stale"):
            run(p,callback)
        self.assertEqual(calls,[])

    def test_wrong_actual_model_fingerprint_no_dispatch(self):
        callback,calls=responses(model="other-model")
        with self.assertRaisesRegex(ValueError,"selection"):
            run(callbacks=callback)
        self.assertEqual(calls,[])

    def test_incomplete_live_scope_no_dispatch(self):
        callback,calls=responses(scope=False)
        with self.assertRaisesRegex(ValueError,"scope"):
            run(callbacks=callback)
        self.assertEqual(calls,[])

    def test_policy_selection_recomputed_not_trusted_from_plan(self):
        callback,calls=responses(action="gateway_restrict")
        with self.assertRaisesRegex(ValueError,"selection"):
            run(callbacks=callback)
        self.assertEqual(calls,[])

    def test_unapproved_action_never_reaches_executor(self):
        callback,calls=responses()
        p=plan();p["selected_action"]="restart_enforcer"
        with self.assertRaisesRegex(ValueError,"limited lab"):
            run(p,callback)
        self.assertEqual(calls,[])

    def test_plan_cannot_be_self_authorizing(self):
        callback,calls=responses()
        p=plan();p["dispatch_authorized"]=True
        with self.assertRaisesRegex(ValueError,"unexecuted"):
            run(p,callback)
        self.assertEqual(calls,[])

    def test_discovery_digest_mismatch_no_dispatch(self):
        callback,calls=responses()
        bad=discovery();bad["assets"][0]["image_id"]="sha256:forged"
        with self.assertRaisesRegex(ValueError,"integrity-bound"):
            run(callbacks=callback,source_discovery=bad)
        self.assertEqual(calls,[])

    def test_image_changed_between_discovery_and_action_blocks(self):
        callback,calls=responses(live_image="sha256:"+"f"*64)
        with self.assertRaisesRegex(ValueError,"matching image"):
            run(callbacks=callback)
        self.assertEqual(calls,[])

    def test_laboratory_projects_only(self):
        callback,calls=responses()
        with self.assertRaisesRegex(ValueError,"disposable"):
            run(callbacks=callback,project="production-isp")
        self.assertEqual(calls,[])

    def test_distinct_disposable_credentials_required(self):
        callback,calls=responses()
        with self.assertRaisesRegex(ValueError,"tokens"):
            run(callbacks=callback,oracle_token=CONTROL)
        self.assertEqual(calls,[])

    def test_replay_of_other_scope_is_blocked(self):
        callback,calls=responses()
        p=plan();p["scope_snapshot_id"]="lab-scope:other"
        with self.assertRaisesRegex(ValueError,"scope"):
            run(p,callback)
        self.assertEqual(calls,[])


if __name__=="__main__":
    unittest.main()
