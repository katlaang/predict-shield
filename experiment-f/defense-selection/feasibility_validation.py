"""Feasibility, not a registered result: can an established scanner validate a
real weakness on the DVWA lab, and confirm by retest that an approved,
verified response removed it?

Sequence on a real DVWA (pinned commit) behind a real nginx:
  1. Owner-signed lab scope; Nuclei (pinned binary, recorded template set)
     runs NON_DISRUPTIVE over the application and INTRUSIVE (DAST) on the
     SQL injection route.
  2. The existing gated change path quarantines the route, with signed
     approval and independent verification (run_dvwa_quarantine.run_change).
  3. Nuclei retests the same inputs; the route's findings should be gone and
     the other pages should still work.

Used only to size the V1 study (PROTOCOL.md). Nothing here is scored.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DVWA = ROOT / "experiment-b" / "public-sources" / "dvwa"
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(DVWA))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

import run_dvwa_quarantine as lab  # noqa: E402
import run_dvwa_sast_chain as chain  # noqa: E402
from predict_shield.change_execution import AuditLog  # noqa: E402
from predict_shield.vulnerability_response import Finding, decide, quarantine_probe_paths  # noqa: E402
from predict_shield.validation_orchestrator import (  # noqa: E402
    INTRUSIVE, NON_DISRUPTIVE, ScannerPin, ValidationRequest, run_validation, sign_scope, verify_scope,
)

SQLI_INPUT = "/vulnerabilities/sqli/?id=1&Submit=Submit"
OTHER_INPUTS = ("/vulnerabilities/xss_r/?name=test", "/vulnerabilities/exec/")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--db-port", type=int, default=3306)
    args = ap.parse_args()
    pin = ScannerPin(Path(os.environ["NUCLEI_BIN"]), os.environ["NUCLEI_SHA256"],
                     Path(os.environ["NUCLEI_TEMPLATES"]))
    work = Path(tempfile.mkdtemp(prefix="ps-v1-feas-"))
    root = work / "dvwa"
    commit = chain.clone_dvwa(root)
    approver_key = Ed25519PrivateKey.generate()
    approver = (approver_key, approver_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex())
    owner = Ed25519PrivateKey.generate()
    owner_keys = {"lab-owner": owner.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()}
    dvwa = chain.DvwaServer(root, 18090, "127.0.0.1", args.db_port)
    front = lab.Front(work / "nginx", 18090, 18091)
    client = lab.ThroughFront(front)
    now = datetime.now(timezone.utc)
    scope = verify_scope(sign_scope({
        "scope_id": "dvwa-lab-v1-feasibility", "owner_id": "lab-owner", "environment": "lab",
        "targets": [front.base + "/vulnerabilities/"], "tiers": [NON_DISRUPTIVE, INTRUSIVE],
        "not_before": (now - timedelta(minutes=1)).isoformat(),
        "not_after": (now + timedelta(hours=1)).isoformat(),
        "max_requests_per_second": 30, "max_concurrency": 5, "max_minutes": 15}, owner), owner_keys)
    report = {"schema": "predict-shield/v1-validation-feasibility/1", "dvwa_commit": commit,
              "scope_document_sha256": scope.document_sha256, "not_scored": True}

    def scan(label: str, tier: str, paths, tags=()):
        run = run_validation(pin, scope, ValidationRequest(
            label, tier, tuple(front.base + p for p in paths), tuple(tags)))
        report[label] = run
        return run

    try:
        dvwa.setup_database()
        baseline = {i: [list(r) for r in dvwa.lookup(i)] for i in chain.LEGIT_IDS}
        scan("before_non_disruptive", NON_DISRUPTIVE, ("/vulnerabilities/",) + OTHER_INPUTS)
        before = scan("before_intrusive_sqli", INTRUSIVE, (SQLI_INPUT,), ("sqli",))
        sqli_found = [f for f in before["findings"] if "/vulnerabilities/sqli" in f["matched_at"]]
        decision = decide(Finding("dvwa-sqli-no-fix", "dvwa", lab.ROUTE, 0.01))
        report["decision"] = {"action": decision.action, "reasons": decision.reasons}
        report["change"] = lab.run_change(
            name="v1-feasibility-quarantine", decision=decision, paths=[lab.ROUTE], front=front,
            client=client, baseline=baseline, log=AuditLog(work / "audit.jsonl"),
            approver=approver, expect_route_blocked=True)
        report["route_probe_status_after"] = {p: front.status(p) for p in quarantine_probe_paths(lab.ROUTE)}
        after = scan("after_intrusive_sqli", INTRUSIVE, (SQLI_INPUT,), ("sqli",))
        scan("after_non_disruptive", NON_DISRUPTIVE, ("/vulnerabilities/",) + OTHER_INPUTS)
    finally:
        front.stop()
        dvwa.stop()
    report["summary"] = {
        "sqli_findings_before": len(sqli_found),
        "sqli_templates_before": sorted({f["template_id"] for f in sqli_found}),
        "change_status": report["change"]["final_status"],
        "route_probe_status_after": report["route_probe_status_after"],
        "sqli_findings_after": len([f for f in after["findings"]
                                    if "/vulnerabilities/sqli" in f["matched_at"]]),
        "non_disruptive_findings_before": len(report["before_non_disruptive"]["findings"]),
        "non_disruptive_findings_after": len(report["after_non_disruptive"]["findings"]),
        "all_runs_complete": all(report[k]["complete"] for k in (
            "before_non_disruptive", "before_intrusive_sqli", "after_intrusive_sqli",
            "after_non_disruptive")),
        "templates_sha256": before["templates_sha256"],
        "scanner_binary_sha256": before["scanner_binary_sha256"],
    }
    # An nginx gateway quarantine is exposure containment, not removal
    # of the upstream application's vulnerable code.
    summary = report["summary"]
    checks = ("before_non_disruptive", "before_intrusive_sqli",
              "after_intrusive_sqli", "after_non_disruptive")
    protected = (
        summary["sqli_findings_before"] >= 1
        and summary["sqli_findings_after"] == 0
        and summary["change_status"] == "APPLIED_VERIFIED"
        and all(code == 403 for code in summary["route_probe_status_after"].values())
        and summary["all_runs_complete"]
        and all(report[k].get("network_isolation", {}).get("network_enforced", False)
                for k in checks)
    )
    summary["security_outcome"] = "EXPOSURE_CONTAINED" if protected else "INDETERMINATE"
    summary["underlying_vulnerability_eliminated"] = False
    summary["ai_selected_response"] = False
    summary["operator_production_validation"] = False
    summary["security_outcome_basis"] = (
        "Verified gateway isolation; the upstream SQL injection was not patched."
        if protected else "Containment or network isolation was not independently established."
    )
    summary["verification_conditions"] = {
        "sqli_found_before": summary["sqli_findings_before"] >= 1,
        "sqli_not_exposed_after": summary["sqli_findings_after"] == 0,
        "gated_change_verified": summary["change_status"] == "APPLIED_VERIFIED",
        "quarantined_subpaths_blocked": all(code == 403 for code in summary["route_probe_status_after"].values()),
        "scanner_executions_complete": summary["all_runs_complete"],
        "gateway_network_enforced": all(report[k].get("network_isolation", {}).get("network_enforced", False) for k in checks),
        "gateway_no_transport_errors": all(report[k].get("network_isolation", {}).get("gateway", {}).get("errors", 1) == 0 for k in checks),
    }
    summary["failed_verification_conditions"] = [k for k, passed in summary["verification_conditions"].items() if not passed]
    summary["gateway_denials_by_scan"] = {
        k: report[k].get("network_isolation", {}).get("gateway", {}).get("refused", 0)
        for k in checks
    }
    summary["scan_coverage"] = {
        k: "PARTIAL_SCOPE_REFUSALS" if report[k].get("coverage_limited") else "NO_GATEWAY_DENIALS"
        for k in checks
    }
    protected = protected and not summary["failed_verification_conditions"]
    summary["security_outcome"] = "EXPOSURE_CONTAINED" if protected else "INDETERMINATE"
    args.output.write_text(json.dumps(report, indent=1, sort_keys=True, default=str) + "\n")
    print(json.dumps(summary, indent=1, sort_keys=True), flush=True)
    if not protected:
        raise AssertionError("V1 feasibility failed: " + ",".join(summary["failed_verification_conditions"]))


if __name__ == "__main__":
    main()
