"""Offline signed-proof and existing-executor integration tests for CVE handoff."""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from predict_shield.assessment import Outcome
from predict_shield.event_cve_intelligence import assess, load_assets
from predict_shield.event_cve_rank_enrichment import enrich
from predict_shield.event_cve_quarantine_handoff import (
    dispatch, prepare, sign_lab_applicability,
)
from predict_shield.vulnerability_response import (
    quarantined_paths, render_nginx_quarantine,
)
from predict_shield.change_execution import (
    AuditLog, RegisteredTarget, Verification, sign_approval,
)

NOW = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)
CVE = "CVE-2026-142748"
COMMIT = "a" * 40


class FakeScorer:
    def score_record(self, data):
        return SimpleNamespace(cve=json.loads(data)["cveMetadata"]["cveId"],
                               top_share=0.01, freeze_sha256="b" * 64)


RECORD = {
    "cveMetadata": {"cveId": CVE, "state": "PUBLISHED",
                    "datePublished": "2026-12-08"},
    "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Lab"}]}},
}


class FileAdapter:
    """A real disposable file adapter, NOT a live nginx service."""
    def __init__(self, file):
        self.file = file
        self.activations = 0

    def read(self):
        return self.file.read_text()

    def validate(self, candidate):
        assert candidate == render_nginx_quarantine(quarantined_paths(candidate))

    def write(self, content):
        self.file.write_text(content)

    def activate(self):
        self.activations += 1


class SignedHandoffTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.current = render_nginx_quarantine(["/prior"])
        self.file = self.dir / "quarantine.conf"
        self.file.write_text(self.current)
        self.adapter = FileAdapter(self.file)
        self.audit = AuditLog(self.dir / "audit.jsonl")
        self.reviewer = Ed25519PrivateKey.generate()
        self.operator = Ed25519PrivateKey.generate()
        self.registry = {"reviewer": self.reviewer.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw).hex()}
        self.target = RegisteredTarget(
            "lab-nginx", "nginx_quarantine", "lab", False,
            {"operator": self.operator.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw).hex()})
        self.asset = load_assets({"assets": [{
            "asset_id": "lab-iis-1", "confirmed_affected_cves": [CVE],
            "applicability_evidence_id": "review-evidence-1",
            "route": "/admin", "essential_route": False,
        }]})[0]
        base = assess([{"id": CVE, "vulnStatus": "Analyzed"}],
                      {CVE}, [self.asset], observed_at=NOW)
        self.report = enrich(
            base, [self.asset], FakeScorer(), COMMIT,
            fetch=lambda _: json.dumps(RECORD).encode(), observed_at=NOW)
        self.proof = self.make_proof()

    def make_proof(self, asset=None, signer=None):
        return sign_lab_applicability(
            private_key=signer or self.reviewer, issuer_id="reviewer",
            asset=asset or self.asset, cve=CVE, report=self.report,
            evidence_sha256="c" * 64, observed_at=NOW,
            expires_at=NOW + timedelta(days=1))

    def prepared(self, **kw):
        args = dict(report=self.report, asset=self.asset, cve=CVE,
                    proof=self.proof, reviewer_keys=self.registry,
                    current_include=self.current, case_id="case-cve-1",
                    target_id=self.target.target_id, change_id="change-1",
                    now=NOW)
        args.update(kw)
        return prepare(**args)

    def test_preserves_prior_routes_in_generated_closed_grammar(self):
        p = self.prepared()
        self.assertEqual(quarantined_paths(p.spec.new_content),
                         ["/admin", "/prior"])
        self.assertEqual(p.plan["policy_screened"][p.spec.action_id]["decision"],
                         "PROPOSE_FOR_APPROVAL")

    def test_no_signed_change_approval_cannot_apply(self):
        p = self.prepared()
        rec = dispatch(p, target=self.target, adapter=self.adapter,
                       verify=lambda: Verification(Outcome.VERIFIED, "not called"),
                       audit_log=self.audit, dry_run=False, now=NOW)
        self.assertEqual(rec["status"], "REFUSED")
        self.assertEqual(self.file.read_text(), self.current)

    def test_signed_approval_and_disposable_file_verification(self):
        p = self.prepared()
        approval = sign_approval(p.spec, "operator", NOW + timedelta(hours=2), self.operator)
        def readback():
            if self.file.read_text() == p.spec.new_content:
                return Verification(Outcome.VERIFIED, "independent file readback")
            return Verification(Outcome.NOT_VERIFIED, "readback mismatch")
        rec = dispatch(p, target=self.target, adapter=self.adapter,
                       verify=readback, audit_log=self.audit, approval=approval,
                       dry_run=False, now=NOW)
        self.assertEqual(rec["status"], "APPLIED_VERIFIED")
        self.assertTrue(self.audit.verify_chain())
        self.assertEqual(self.adapter.activations, 1)
        refreshed = self.prepared(current_include=self.file.read_text())
        second = dispatch(refreshed, target=self.target, adapter=self.adapter,
                          verify=readback, audit_log=self.audit,
                          approval=approval, dry_run=False, now=NOW)
        self.assertEqual(second["status"], "REFUSED")

    def test_stale_plan_cannot_erase_new_protective_route(self):
        p = self.prepared()
        # Another operator installs a protective rule after this plan.
        newer = render_nginx_quarantine(["/prior", "/another"])
        self.file.write_text(newer)
        approval = sign_approval(p.spec, "operator", NOW + timedelta(hours=2), self.operator)
        with self.assertRaises(ValueError):
            dispatch(p, target=self.target, adapter=self.adapter,
                     verify=lambda: Verification(Outcome.VERIFIED, "not reached"),
                     audit_log=self.audit, approval=approval,
                     dry_run=False, now=NOW)
        self.assertEqual(self.file.read_text(), newer)

    def test_failed_independent_check_rolls_back(self):
        p = self.prepared()
        approval = sign_approval(p.spec, "operator", NOW + timedelta(hours=2), self.operator)
        rec = dispatch(p, target=self.target, adapter=self.adapter,
                       verify=lambda: Verification(Outcome.NOT_VERIFIED, "external check failed"),
                       audit_log=self.audit, approval=approval,
                       dry_run=False, now=NOW)
        self.assertEqual(rec["status"], "ROLLED_BACK")
        self.assertTrue(rec["restored_to_snapshot"])
        self.assertEqual(self.file.read_text(), self.current)

    def test_untrusted_signer_refused(self):
        with self.assertRaises(ValueError):
            self.prepared(proof=self.make_proof(signer=Ed25519PrivateKey.generate()))

    def test_expired_signature_refused(self):
        with self.assertRaises(ValueError):
            self.prepared(now=NOW + timedelta(days=2))

    def test_changed_report_digest_refused(self):
        report = dict(self.report)
        report["findings"] = []
        with self.assertRaises(ValueError):
            self.prepared(report=report)

    def test_proof_bound_to_exact_asset_definition(self):
        asset = dict(self.asset, route="/other")
        with self.assertRaises(ValueError):
            self.prepared(asset=asset)

    def test_essential_service_never_quarantined(self):
        asset = dict(self.asset, essential_route=True)
        with self.assertRaises(PermissionError):
            self.prepared(asset=asset, proof=self.make_proof(asset=asset))

    def test_indeterminate_proof_does_not_execute(self):
        with self.assertRaises(ValueError):
            self.prepared(proof={})
        self.assertEqual(self.file.read_text(), self.current)


if __name__ == "__main__":
    unittest.main()
