import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from predict_shield.agent_coordination import (AgentAudit, CoordinatedScriptRiskProposer,
    verify_agent_audit, canonical, sha, plan_coordinated_script_integrity_case)
from predict_shield.change_execution import AuditLog
from predict_shield.script_risk_proposer import ACCEPTED, ABSTAINED, REJECTED, ScriptRiskProposal
from predict_shield.ai_contracts import ActionTier
from test_plan_script_integrity_case import ACTION, snap, predicted, run, proposer_choosing, SCRIPT, SITE, NOW, BAD_SHA384, PERMITTED
from predict_shield.script_integrity import ScriptObservation

class FixtureModel:
    """Pickleable local protocol fixture, not a learned model."""
    def __init__(self,name,reply, forbidden=None, delay=0):
        self.name,self.reply,self.forbidden,self.delay=name,reply,forbidden,delay
    def complete(self,system,prompt):
        if self.forbidden and self.forbidden in prompt:
            return '{"action":"forbidden_action"}'
        time.sleep(self.delay)
        return self.reply

def proposal(action,rationale='fixture'):
    return json.dumps({'severity':'high','action':action,'rationale':rationale})

class AssuranceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'audit.jsonl';self.log=AuditLog(self.path)
        self.key=Ed25519PrivateKey.generate(); self.audit=AgentAudit(self.log,'controller',self.key)
        self.context={'case_id':'case-1','finding_reason':'hash_mismatch','asset_criticality':'high',
                      'detection_notes':['UNTRUSTED_MARKER']}
        self.offered=['block_via_csp','revoke_sri_pin']
    def coordinate(self,p,r=None,timeout=5):
        return CoordinatedScriptRiskProposer(p,r,audit=self.audit,timeout_seconds=timeout).propose(self.context,self.offered)
    def test_no_prose_propagation_and_signed_provenance(self):
        result=self.coordinate(FixtureModel('fixture-a',proposal(self.offered[0],'UNTRUSTED_MARKER')),
                               FixtureModel('fixture-b',json.dumps({'action':self.offered[0]}),forbidden='UNTRUSTED_MARKER'))
        self.assertEqual(result.status,ACCEPTED);self.assertEqual(result.action_id,self.offered[0]); self.assertEqual(result.rationale,'')
        records=self.log.records(); self.assertEqual([r['agent_event']['stage'] for r in records],['PROPOSER','REVIEWER','FINAL'])
        self.assertNotIn('UNTRUSTED_MARKER', self.path.read_text())
        self.assertTrue(verify_agent_audit(self.log,{'controller':self.key.public_key()},expected_head=records[-1]['record_sha256']))
        # Recompute the outer chain after an edit; signature must still fail.
        records[0]['agent_event']['action']=self.offered[1]
        previous=self.log.GENESIS
        for r in records:
            r['previous_sha256']=previous; r['record_sha256']=sha(canonical({k:v for k,v in r.items() if k!='record_sha256'}));previous=r['record_sha256']
        self.path.write_text(''.join(json.dumps(r)+'\n' for r in records)); self.assertTrue(self.log.verify_chain())
        self.assertFalse(verify_agent_audit(self.log,{'controller':self.key.public_key()}))
    def test_actual_gate_receipt_and_no_dispatch(self):
        from unittest.mock import patch
        coordinator=CoordinatedScriptRiskProposer(
            FixtureModel('fixture-a',proposal(ACTION.action_id)),None,audit=self.audit)
        scope=snap()
        kwargs=dict(case_id='script-test-case',script=SCRIPT,site=SITE,
            observation=ScriptObservation(script_id='vendor-widget',sha384=BAD_SHA384,
                status_code=200,fetched_at=NOW),
            observed_domains=('cdn.vendor.example',),observed_at=NOW,
            permitted_actions_by_reason=PERMITTED,actions=(ACTION,),now=NOW,
            scope_snapshot=scope,predictions=(predicted(scope),),
            remaining_error_budgets={'example-sme.com':5})
        out=plan_coordinated_script_integrity_case(coordinator=coordinator,**kwargs)
        self.assertEqual(out['selection_status'],'ELIGIBLE_LAB_PLAN')
        self.assertFalse(out['dispatch_authorized'])
        records=self.log.records()
        self.assertEqual(records[-1]['agent_event']['stage'],'PLAN_GATE')
        self.assertEqual(records[-1]['record_sha256'],out['coordination_gate_record_sha256'])
        reported=dict(out); reported.pop('coordination_gate_record_sha256')
        self.assertEqual(records[-1]['agent_event']['plan_sha256'],sha(canonical(reported)))
        self.assertTrue(verify_agent_audit(self.log,{'controller':self.key.public_key()}))
        original=self.audit.append
        def fail_gate(event):
            if event['stage']=='PLAN_GATE': raise OSError('test gate receipt failure')
            return original(event)
        with patch.object(self.audit,'append',side_effect=fail_gate):
            refused=plan_coordinated_script_integrity_case(coordinator=coordinator,**kwargs)
        self.assertEqual(refused['selection_status'],'ESCALATE_FOR_EVIDENCE')
        self.assertIsNone(refused['selected_action'])
        self.assertFalse(refused['dispatch_authorized'])

    def test_conflicting_agents_abstain_and_invalid_review_not_accepted(self):
        p=FixtureModel('fixture-a',proposal(self.offered[0]))
        for raw in [json.dumps({'action':self.offered[1]}),'{"action":"block_via_csp","authority":true}', '{"action":"oops"}', '{"action":"block_via_csp","action":"revoke_sri_pin"}']:
            with self.subTest(raw=raw): self.assertEqual(self.coordinate(p,FixtureModel('fixture-b',raw)).status,ABSTAINED)
    def test_rejected_primary_can_be_replaced_without_forwarding_raw(self):
        result=self.coordinate(FixtureModel('fixture-a',proposal('UNTRUSTED_MARKER')),
                               FixtureModel('fixture-b',json.dumps({'action':self.offered[0]}),forbidden='UNTRUSTED_MARKER'))
        self.assertEqual(result.status,ACCEPTED)
        self.assertEqual(self.log.records()[0]['agent_event']['status'],REJECTED)
    def test_deadline_and_no_unbounded_calls(self):
        start=time.monotonic();out=self.coordinate(FixtureModel('fixture-a',proposal(self.offered[0]),delay=5),timeout=.15)
        self.assertEqual(out.status,ABSTAINED); self.assertLess(time.monotonic()-start,2)
        self.assertEqual(len(self.log.records()),2);self.assertEqual(self.log.records()[0]['agent_event']['status'],'TIMEOUT')
    def test_same_case_concurrent_attempt_rejected(self):
        import fcntl
        lock_path=self.path.parent/('agent-case-'+sha(b'case-1')+'.lock')
        with lock_path.open('a+') as handle:
            fcntl.flock(handle.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertEqual(self.coordinate(FixtureModel('a',proposal(self.offered[0]))).status,ABSTAINED)
        self.assertEqual(self.log.records(),[])
    def test_audit_corruption_fails_closed(self):
        self.log.append({'kind':'existing'})
        self.path.write_text(self.path.read_text().replace('existing','changed'))
        self.assertEqual(self.coordinate(FixtureModel('a',proposal(self.offered[0]))).status,ABSTAINED)
        self.assertEqual(len(self.log.records()),1)

class FallbackTests(unittest.TestCase):
    def _run(self,requested='not_offered',**kwargs):
        s=snap();opts=dict(proposer=proposer_choosing(requested),scope_snapshot=s,predictions=(predicted(s),),
            remaining_error_budgets={'example-sme.com':5},fallback_actions_by_reason={'hash_mismatch':(ACTION.action_id,)})
        opts.update(kwargs);return run(**opts)
    def test_rejected_proposal_recovers_only_registered_eligible_plan(self):
        out=self._run();self.assertEqual(out['selected_action'],ACTION.action_id);self.assertTrue(out['deterministic_fallback']['used']);self.assertFalse(out['dispatch_authorized'])
    def test_fallback_cannot_override_missing_evidence_budget_or_approval(self):
        for kwargs in ({'scope_snapshot':None},{'remaining_error_budgets':{}},{'actions':(replace(ACTION,tier=ActionTier.APPROVAL),)}, {'predictions':()}):
            self.assertEqual(self._run(**kwargs)['selection_status'],'ESCALATE_FOR_EVIDENCE')
    def test_abstention_is_preserved_and_unknown_policy_refused(self):
        class Abstain:
            def propose(self,*_):return ScriptRiskProposal(ABSTAINED,None)
        self.assertEqual(self._run(proposer=Abstain())['selection_status'],'ESCALATE_FOR_EVIDENCE')
        with self.assertRaises(ValueError):self._run(fallback_actions_by_reason={'hash_mismatch':('bad',)})
