"""Offline signed-proof and existing-executor integration tests for CVE handoff,
including the issue #245 trust-boundary tests: forged PreparedChange objects,
unsigned or replayed verification, key-role separation and two-process
interleaving on one target."""
import json
import multiprocessing
import tempfile
import time
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from predict_shield.assessment import Outcome
from predict_shield.event_cve_intelligence import assess, load_assets
from predict_shield.event_cve_rank_enrichment import enrich
from predict_shield.event_cve_quarantine_handoff import (
    HandoffCase, HandoffRefused, PreparedChange, TargetLock, TrustRegistry,
    check_attestation, dispatch, prepare_case, sign_lab_applicability, sign_verification,
)
from predict_shield.vulnerability_response import (
    quarantined_paths, render_nginx_quarantine,
)
from predict_shield.change_execution import (
    AuditLog, ChangeSpec, RegisteredTarget, Verification, sign_approval,
)

NOW = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)
CVE = "CVE-2026-142748"
COMMIT = "a" * 40


def hexkey(private):
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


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


class ReadbackVerifier:
    """Stands in for a registered verification service: it holds its own key
    and signs what it measured. Here the measurement is a file readback; in
    the nginx lab it is an HTTP client."""
    def __init__(self, key, file, verifier_id="verifier", gate=None):
        self.key, self.file, self.verifier_id, self.gate = key, file, verifier_id, gate

    def __call__(self, *, challenge, change_digest, target_id):
        if self.gate is not None:
            self.gate()
        ok = "/admin" in quarantined_paths(self.file.read_text())
        return sign_verification(
            private_key=self.key, verifier_id=self.verifier_id, target_id=target_id,
            change_digest=change_digest, challenge=challenge,
            outcome=Outcome.VERIFIED if ok else Outcome.NOT_VERIFIED,
            reason="file readback", observed_at=datetime.now(timezone.utc))


class SignedHandoffTests(unittest.TestCase):
    def test_malformed_verifier_attestation_fail_closed(self):
        verifier_key = Ed25519PrivateKey.generate()
        trust = TrustRegistry({"reviewer": hexkey(Ed25519PrivateKey.generate())},
                              {"verifier": hexkey(verifier_key)})
        target_id, digest, challenge = "lab-nginx", "a" * 64, "b" * 64
        valid = sign_verification(private_key=verifier_key, verifier_id="verifier",
                                  target_id=target_id, change_digest=digest,
                                  challenge=challenge, outcome=Outcome.VERIFIED,
                                  reason="verified in lab", observed_at=NOW)
        for field, replacement in (
            ("verifier_id", []), ("verifier_id", {}),
            ("target_id", []), ("change_digest", {}),
            ("challenge", []), ("outcome", []),
            ("reason", None), ("observed_at", {}),
            ("signature", []), ("detail", []),
            ("detail", {"non_json": object()}),
        ):
            with self.subTest(field=field, bad_type=type(replacement).__name__):
                malformed = dict(valid, **{field: replacement})
                outcome = check_attestation(malformed, trust, target_id=target_id,
                                            change_digest=digest, challenge=challenge)
                self.assertEqual(outcome.outcome, Outcome.NOT_VERIFIED)
                self.assertIn("verification refused", outcome.reason)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.locks = self.dir / "locks"
        self.current = render_nginx_quarantine(["/prior"])
        self.file = self.dir / "quarantine.conf"
        self.file.write_text(self.current)
        self.adapter = FileAdapter(self.file)
        self.audit = AuditLog(self.dir / "audit.jsonl")
        self.reviewer = Ed25519PrivateKey.generate()
        self.operator = Ed25519PrivateKey.generate()
        self.verifier_key = Ed25519PrivateKey.generate()
        self.trust = TrustRegistry({"reviewer": hexkey(self.reviewer)},
                                   {"verifier": hexkey(self.verifier_key)})
        self.target = RegisteredTarget(
            "lab-nginx", "nginx_quarantine", "lab", False,
            {"operator": hexkey(self.operator)})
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
        self.verifier = ReadbackVerifier(self.verifier_key, self.file)

    def make_proof(self, asset=None, signer=None):
        return sign_lab_applicability(
            private_key=signer or self.reviewer, issuer_id="reviewer",
            asset=asset or self.asset, cve=CVE, report=self.report,
            evidence_sha256="c" * 64, observed_at=NOW,
            expires_at=NOW + timedelta(days=1))

    def case(self, change_id="change-1", **kw):
        args = dict(report=self.report, asset=self.asset, proof=self.proof, cve=CVE,
                    case_id="case-cve-1", target_id=self.target.target_id,
                    change_id=change_id)
        args.update(kw)
        return HandoffCase.of(**args)

    def preview(self, case=None, include=None, trust=None):
        return prepare_case(case or self.case(), trust or self.trust,
                            current_include=self.current if include is None else include,
                            now=NOW)

    def approve(self, prepared, key=None, approver="operator"):
        return sign_approval(prepared.spec, approver, NOW + timedelta(hours=2),
                             key or self.operator)

    def go(self, case=None, expected=None, **kw):
        case = case or self.case()
        args = dict(trust=self.trust, expected=expected or self.preview(case),
                    target=self.target, adapter=self.adapter, verifier=self.verifier,
                    audit_log=self.audit, lock_dir=self.locks, dry_run=False, now=NOW)
        args.update(kw)
        return dispatch(case, **args)

    def statuses(self):
        return [r["status"] for r in self.audit.records()]

    # ------------------------------------------------ pre-existing contract

    def test_preserves_prior_routes_in_generated_closed_grammar(self):
        p = self.preview()
        self.assertEqual(quarantined_paths(p.spec.new_content), ["/admin", "/prior"])
        self.assertEqual(p.plan["policy_screened"][p.spec.action_id]["decision"],
                         "PROPOSE_FOR_APPROVAL")

    def test_dry_run_is_default_and_changes_nothing(self):
        p = self.preview()
        rec = self.go(expected=p, dry_run=True, approval=self.approve(p))
        self.assertEqual(rec["status"], "DRY_RUN")
        self.assertEqual(self.file.read_text(), self.current)

    def test_no_signed_change_approval_cannot_apply(self):
        rec = self.go()
        self.assertEqual(rec["status"], "REFUSED")
        self.assertEqual(self.file.read_text(), self.current)

    def test_signed_approval_and_registered_verifier(self):
        p = self.preview()
        approval = self.approve(p)
        rec = self.go(expected=p, approval=approval)
        self.assertEqual(rec["status"], "APPLIED_VERIFIED")
        self.assertEqual(rec["verification_detail"]["verifier_id"], "verifier")
        self.assertTrue(self.audit.verify_chain())
        self.assertEqual(self.adapter.activations, 1)
        refreshed = self.preview(include=self.file.read_text())
        second = self.go(expected=refreshed, approval=approval)
        self.assertEqual(second["status"], "REFUSED")

    def test_unserializable_signed_verifier_attestation_rolls_back(self):
        for index, bad in enumerate((float("nan"), object())):
            with self.subTest(bad_type=type(bad).__name__):
                self.file.write_text(self.current)
                case = self.case(change_id=f"bad-attestation-{index}")
                prepared = self.preview(case)
                def bad_verifier(*, challenge, change_digest, target_id):
                    response = sign_verification(
                        private_key=self.verifier_key, verifier_id="verifier",
                        target_id=target_id, change_digest=change_digest,
                        challenge=challenge, outcome=Outcome.VERIFIED,
                        reason="not accepted", observed_at=NOW)
                    response["detail"] = {"invalid": bad}
                    return response
                result = self.go(case=case, expected=prepared, approval=self.approve(prepared),
                                 verifier=bad_verifier)
                self.assertEqual(result["status"], "ROLLED_BACK")
                self.assertTrue(result["restored_to_snapshot"])
                self.assertEqual(self.file.read_text(), self.current)
                self.assertTrue(self.audit.verify_chain())
                last_attestation = [r for r in self.audit.records()
                                    if r["status"] == "VERIFICATION_ATTESTATION"][-1]
                self.assertTrue(last_attestation["attestation"]["unserializable_response_redacted"])

    def test_stale_plan_cannot_erase_new_protective_route(self):
        p = self.preview()
        newer = render_nginx_quarantine(["/prior", "/another"])
        self.file.write_text(newer)
        with self.assertRaises(HandoffRefused):
            self.go(expected=p, approval=self.approve(p))
        self.assertEqual(self.file.read_text(), newer)
        self.assertEqual(self.statuses()[-1], "HANDOFF_REFUSED")

    def test_failed_independent_check_rolls_back(self):
        p = self.preview()

        def fails(**kw):
            return sign_verification(private_key=self.verifier_key, verifier_id="verifier",
                                     outcome=Outcome.NOT_VERIFIED, reason="probe failed",
                                     observed_at=datetime.now(timezone.utc), **kw)
        rec = self.go(expected=p, approval=self.approve(p), verifier=fails)
        self.assertEqual(rec["status"], "ROLLED_BACK")
        self.assertTrue(rec["restored_to_snapshot"])
        self.assertEqual(self.file.read_text(), self.current)

    def test_untrusted_signer_refused(self):
        case = self.case(proof=self.make_proof(signer=Ed25519PrivateKey.generate()))
        with self.assertRaises(ValueError):
            self.preview(case)

    def test_expired_signature_refused(self):
        with self.assertRaises(ValueError):
            prepare_case(self.case(), self.trust, current_include=self.current,
                         now=NOW + timedelta(days=2))

    def test_changed_report_digest_refused(self):
        report = dict(self.report)
        report["findings"] = []
        with self.assertRaises(ValueError):
            self.preview(self.case(report=report))

    def test_proof_bound_to_exact_asset_definition(self):
        with self.assertRaises(ValueError):
            self.preview(self.case(asset=dict(self.asset, route="/other")))

    def test_essential_service_never_quarantined(self):
        asset = dict(self.asset, essential_route=True)
        with self.assertRaises(PermissionError):
            self.preview(self.case(asset=asset, proof=self.make_proof(asset=asset)))

    def test_indeterminate_proof_does_not_execute(self):
        with self.assertRaises(ValueError):
            self.preview(self.case(proof={}))
        self.assertEqual(self.file.read_text(), self.current)

    # ------------------------------------------------ #245 item 1: forged objects

    def test_forged_prepared_change_with_extra_route_refused(self):
        honest = self.preview()
        forged_content = render_nginx_quarantine(["/admin", "/prior", "/billing"])
        forged = replace(honest, spec=replace(honest.spec, new_content=forged_content))
        approval = sign_approval(forged.spec, "operator", NOW + timedelta(hours=2), self.operator)
        with self.assertRaises(HandoffRefused):
            self.go(expected=forged, approval=approval)
        self.assertEqual(self.file.read_text(), self.current)
        self.assertIn("recomputation", self.audit.records()[-1]["reason"])

    def test_forged_plan_dropping_prior_protection_refused(self):
        honest = self.preview()
        forged = PreparedChange(
            honest.plan,
            ChangeSpec(honest.spec.change_id, honest.spec.case_id, honest.spec.target_id,
                       honest.spec.action_id, render_nginx_quarantine(["/admin"])),
            "0" * 64, "0" * 64, honest.current_include_sha256)
        approval = sign_approval(forged.spec, "operator", NOW + timedelta(hours=2), self.operator)
        with self.assertRaises(HandoffRefused):
            self.go(expected=forged, approval=approval)
        self.assertEqual(self.file.read_text(), self.current)

    def test_forged_automatic_plan_on_auto_apply_target_refused(self):
        auto = RegisteredTarget("lab-nginx", "nginx_quarantine", "lab", True,
                                {"operator": hexkey(self.operator)})
        honest = self.preview()
        plan = dict(honest.plan, selection_status="ELIGIBLE_LAB_PLAN",
                    selected_action=honest.spec.action_id)
        forged = replace(honest, plan=plan)
        with self.assertRaises(HandoffRefused):
            self.go(expected=forged, target=auto)
        self.assertEqual(self.file.read_text(), self.current)

    def test_case_signed_by_caller_held_key_refused_at_dispatch(self):
        rogue = Ed25519PrivateKey.generate()
        case = self.case(proof=self.make_proof(signer=rogue))
        rogue_trust = TrustRegistry({"reviewer": hexkey(rogue)},
                                    {"verifier": hexkey(self.verifier_key)})
        expected = self.preview(case, trust=rogue_trust)
        with self.assertRaises(HandoffRefused):
            self.go(case=case, expected=expected, approval=self.approve(expected))
        self.assertEqual(self.file.read_text(), self.current)

    def test_non_case_object_refused(self):
        p = self.preview()
        with self.assertRaises(HandoffRefused):
            dispatch(p, trust=self.trust, expected=p, target=self.target,
                     adapter=self.adapter, verifier=self.verifier, audit_log=self.audit,
                     lock_dir=self.locks, dry_run=False, now=NOW)

    # ------------------------------------------------ #245 item 2: verification

    def test_fabricated_always_verified_callback_rolls_back(self):
        p = self.preview()
        rec = self.go(expected=p, approval=self.approve(p),
                       verifier=lambda **kw: Verification(Outcome.VERIFIED, "trust me"))
        self.assertEqual(rec["status"], "ROLLED_BACK")
        self.assertIn("not a signed verification", rec["verification_reason"])
        self.assertEqual(self.file.read_text(), self.current)

    def test_unregistered_verifier_key_rolls_back(self):
        p = self.preview()
        impostor = ReadbackVerifier(Ed25519PrivateKey.generate(), self.file)
        rec = self.go(expected=p, approval=self.approve(p), verifier=impostor)
        self.assertEqual(rec["status"], "ROLLED_BACK")
        self.assertEqual(self.file.read_text(), self.current)

    def test_replayed_attestation_rolls_back(self):
        p = self.preview()
        old = sign_verification(
            private_key=self.verifier_key, verifier_id="verifier",
            target_id=self.target.target_id, change_digest=p.spec.digest(),
            challenge="f" * 64, outcome=Outcome.VERIFIED, reason="earlier run",
            observed_at=NOW)
        rec = self.go(expected=p, approval=self.approve(p), verifier=lambda **kw: old)
        self.assertEqual(rec["status"], "ROLLED_BACK")
        self.assertIn("different change or execution", rec["verification_reason"])

    def test_verifier_error_rolls_back(self):
        p = self.preview()

        def broken(**kw):
            raise ConnectionError("probe unreachable")
        rec = self.go(expected=p, approval=self.approve(p), verifier=broken)
        self.assertEqual(rec["status"], "ROLLED_BACK")
        self.assertIn("VERIFIER_ERROR", self.statuses())

    # ------------------------------------------------ #245 item 4: roles and audit

    def test_reviewer_and_approver_must_be_distinct_keys(self):
        target = RegisteredTarget("lab-nginx", "nginx_quarantine", "lab", False,
                                  {"operator": hexkey(self.reviewer)})
        with self.assertRaises(HandoffRefused):
            self.go(target=target)
        self.assertIn("same key", self.audit.records()[-1]["reason"])

    def test_verifier_and_approver_must_be_distinct_identities(self):
        trust = TrustRegistry({"reviewer": hexkey(self.reviewer)},
                              {"operator": hexkey(self.verifier_key)})
        with self.assertRaises(HandoffRefused):
            self.go(trust=trust)

    def test_audit_retains_signed_artifacts(self):
        p = self.preview()
        approval = self.approve(p)
        self.go(expected=p, approval=approval)
        records = self.audit.records()
        authorized = next(r for r in records if r["status"] == "HANDOFF_AUTHORIZED")
        self.assertEqual(authorized["applicability_proof"], self.proof)
        self.assertEqual(authorized["approval"], approval)
        attested = next(r for r in records if r["status"] == "VERIFICATION_ATTESTATION")
        self.assertEqual(attested["attestation"]["verifier_id"], "verifier")
        self.assertEqual(attested["accepted_outcome"], "VERIFIED")
        self.assertTrue(self.audit.verify_chain())

    # ------------------------------------------------ #245 item 3: two processes

    def _two_process(self, first_outcome):
        """Process A dispatches and pauses inside verification, holding the
        target lock. Process B, prepared against the same original include,
        dispatches meanwhile. Returns both results and the file contents seen
        while A was paused."""
        ctx = multiprocessing.get_context("fork")
        a_inside, release_a = ctx.Event(), ctx.Event()
        results = ctx.Queue()
        p_a = self.preview(self.case("change-A"))
        p_b = self.preview(self.case("change-B"))
        appr_a, appr_b = self.approve(p_a), self.approve(p_b)

        def gate():
            a_inside.set()
            release_a.wait(20)

        def proc_a():
            def verifier(**kw):
                gate()
                return sign_verification(private_key=self.verifier_key,
                                         verifier_id="verifier", outcome=first_outcome,
                                         reason="A", observed_at=datetime.now(timezone.utc), **kw)
            rec = self.go(case=self.case("change-A"), expected=p_a,
                           approval=appr_a, verifier=verifier)
            results.put(("A", rec["status"], time.monotonic()))

        def proc_b():
            a_inside.wait(20)
            started = time.monotonic()
            try:
                rec = self.go(case=self.case("change-B"), expected=p_b, approval=appr_b)
                results.put(("B", rec["status"], started))
            except HandoffRefused as exc:
                results.put(("B", "HANDOFF_REFUSED:" + str(exc), started))

        a, b = ctx.Process(target=proc_a), ctx.Process(target=proc_b)
        a.start()
        self.assertTrue(a_inside.wait(20))
        b.start()
        time.sleep(0.5)
        during = self.file.read_text()
        b_finished_early = not results.empty()
        release_a.set()
        a.join(20)
        b.join(20)
        out = {}
        while not results.empty():
            name, status, stamp = results.get()
            out[name] = status
        return out, during, b_finished_early

    def test_second_process_waits_and_replans_after_applied_change(self):
        out, during, b_early = self._two_process(Outcome.VERIFIED)
        self.assertFalse(b_early, "B must block while A holds the target lock")
        self.assertEqual(quarantined_paths(during), ["/admin", "/prior"])
        self.assertEqual(out["A"], "APPLIED_VERIFIED")
        self.assertTrue(out["B"].startswith("HANDOFF_REFUSED:Target changed"))
        self.assertEqual(quarantined_paths(self.file.read_text()), ["/admin", "/prior"])
        self.assertTrue(self.audit.verify_chain())

    def test_second_process_proceeds_only_after_rollback_completes(self):
        out, during, b_early = self._two_process(Outcome.NOT_VERIFIED)
        self.assertFalse(b_early)
        self.assertEqual(out["A"], "ROLLED_BACK")
        # B was prepared against the original include, which A restored.
        self.assertEqual(out["B"], "APPLIED_VERIFIED")
        self.assertEqual(quarantined_paths(self.file.read_text()), ["/admin", "/prior"])
        self.assertTrue(self.audit.verify_chain())

    def test_cooperating_writer_cannot_enter_during_dispatch(self):
        ctx = multiprocessing.get_context("fork")
        inside, release = ctx.Event(), ctx.Event()
        p = self.preview()
        approval = self.approve(p)

        def holder():
            def verifier(**kw):
                inside.set()
                release.wait(20)
                return sign_verification(private_key=self.verifier_key,
                                         verifier_id="verifier", outcome=Outcome.VERIFIED,
                                         reason="ok", observed_at=datetime.now(timezone.utc), **kw)
            self.go(expected=p, approval=approval, verifier=verifier)

        proc = ctx.Process(target=holder)
        proc.start()
        self.assertTrue(inside.wait(20))
        with self.assertRaises(TimeoutError):
            with TargetLock(self.locks, self.target.target_id, timeout=0.3):
                pass
        release.set()
        proc.join(20)
        with TargetLock(self.locks, self.target.target_id, timeout=2):
            pass


if __name__ == "__main__":
    unittest.main()
