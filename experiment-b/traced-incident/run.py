"""Traced incidents on a real localhost nginx: discovery through outcome.

Case 1 uses only real inputs: the running nginx is discovered read-only, the
published CVE-2024-7347 record (pinned by SHA-256) is correlated against it,
the frozen exploitation model ranks the record, the pinned CISA KEV snapshot
gives membership, and the configuration is checked for the condition the
advisory states (the mp4 directive). The expected outcome is no action.

Cases 2 and 3 exercise the containment path with a FICTIONAL applicability
statement and a FIXTURE rank, both labelled as such in the trace: signed
reviewer, deterministic policy, signed change approval, the #245 dispatch
with a signing HTTP verification service, then either a verified quarantine
(case 2) or a failed verification and rollback (case 3).

Every stage of every case is appended to the case trace ledger, and the
traces are then read back through the authenticated read-only trace API.
Nothing here tests or uses an exploit.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from socket import AF_INET, SOCK_STREAM, socket
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from predict_shield.assessment import Outcome
from predict_shield.case_trace import CaseTrace
from predict_shield.change_execution import AuditLog, RegisteredTarget, Verification, sign_approval
from predict_shield.event_cve_intelligence import assess, load_assets
from predict_shield.event_cve_quarantine_handoff import (
    HandoffCase, TrustRegistry, dispatch, prepare_case,
    sign_lab_applicability, sign_verification,
)
from predict_shield.event_cve_rank_enrichment import enrich
from predict_shield.exploit_scoring import ExploitScorer
from predict_shield.trace_api import make_server, serve_in_thread
from predict_shield.vulnerability_response import (
    NginxQuarantineIncludeAdapter, render_nginx_quarantine,
)

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CVE_RECORD = HERE / "data" / "CVE-2024-7347.json"
CVE_RECORD_SHA256 = "9c655729b340f926b29dd1d5ee5bd684acbc31d8025ba73498dfcccf6f604c44"
KEV_SNAPSHOT = REPO / "experiment-b" / "exploit-likelihood" / "data" / "kev-2026.11.18.json"
KEV_SHA256 = "ad618e404a43d72ac6435b6e5a8d75000778b9245a6b70dbde46530152f2eef3"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_hex(private) -> str:
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def status_of(base: str, path: str) -> int:
    try:
        with urlopen(base + path, timeout=1) as response:
            return response.status
    except HTTPError as exc:
        return exc.code


def wait_for(base: str, wanted: tuple[int, int], attempts: int = 50) -> tuple[int, int]:
    last = None
    for _ in range(attempts):
        try:
            last = (status_of(base, "/admin"), status_of(base, "/health"))
            if last == wanted:
                return last
        except (ConnectionError, TimeoutError, URLError):
            pass
        time.sleep(0.08)
    raise AssertionError("nginx response was not as expected; observed: " + str(last))


# ------------------------------------------------------------ discovery


def discover_nginx(cmd: list[str], base: str, declared_paths: tuple[str, ...] = ()) -> dict:
    """Read-only: build flags, the effective configuration and the HTTP status
    of each configured location and each path the operator declared. No
    configuration is changed."""
    built = subprocess.run(cmd + ["-V"], capture_output=True, text=True, timeout=15).stderr
    version = re.search(r"nginx version: nginx/([0-9.]+)", built)
    dump = subprocess.run(cmd + ["-T"], capture_output=True, text=True, timeout=15)
    if version is None or dump.returncode != 0:
        raise RuntimeError("Could not read nginx build or configuration")
    config = dump.stdout
    locations = sorted(set(re.findall(r"^\s*location\s+(?:\^~\s+)?(/[^\s{]*)\s*\{", config, re.M)))
    probes = {path: status_of(base, path) for path in sorted(set(locations) | set(declared_paths))}
    return {
        "summary": f"nginx {version.group(1)} on {base}, {len(locations)} locations",
        "product": "NGINX Open Source",
        "version": version.group(1),
        "build_modules": sorted(set(re.findall(r"--with-(http_[a-z0-9_]+_module)", built))),
        "build_flags_sha256": sha256_bytes(built.encode()),
        "effective_config_sha256": sha256_bytes(config.encode()),
        "directives_in_use": sorted(set(re.findall(r"^\s*([a-z_0-9]+)\s", config, re.M))),
        "locations": locations,
        "http_status": probes,
        "method": "nginx -V, nginx -T and HTTP GET of each location; read-only",
    }


# ------------------------------------------------------------ correlation


def _ver(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split("."))


def branch_affected(version: str, fixed: list[str]) -> bool:
    """NGINX lists one fixed release per maintained branch (1.26.2, 1.27.1).
    A version on a branch with a fix is affected below that fix; a version on
    any other branch is affected only below the lowest fix."""
    v = _ver(version)
    same_branch = [f for f in fixed if _ver(f)[:2] == v[:2]]
    if same_branch:
        return v < _ver(same_branch[0])
    return not fixed or v < min(_ver(f) for f in fixed)


def correlate(record: dict, asset: dict) -> dict:
    """Match the CVE's structured affected entries to the discovered product
    and version, and carry the stated configuration requirement forward."""
    cna = record["containers"]["cna"]
    matches = [a for a in cna["affected"] if a.get("product") == asset["product"]]
    if len(matches) != 1:
        return {"summary": "no structured entry for this product", "version_in_range": None}
    entry = matches[0]
    in_range = False
    for spec in entry["versions"]:
        if spec.get("status") != "affected" or spec.get("versionType") != "semver":
            continue
        fixed = [c["at"] for c in spec.get("changes", []) if c.get("status") == "unaffected"]
        lower_ok = _ver(asset["version"]) >= _ver(spec["version"])
        below_fixes = branch_affected(asset["version"], fixed)
        in_range = in_range or (lower_ok and below_fixes)
    return {
        "summary": f"{record['cveMetadata']['cveId']}: upstream version "
                   f"{asset['version']} {'is' if in_range else 'is not'} in the affected range",
        "cve": record["cveMetadata"]["cveId"],
        "record_sha256": CVE_RECORD_SHA256,
        "product": entry["product"],
        "version_in_range": in_range,
        "range_method": "CVE 5 affected entry, branch-aware fixed releases",
        "required_modules": entry.get("modules", []),
        "advisory_condition": "the mp4 directive is used in the configuration",
        "distribution_patch_status": "UNKNOWN: distributions can backport fixes "
                                     "without changing the upstream version",
    }


# ------------------------------------------------------------ cases


def case_real(trace: CaseTrace, asset: dict, scorer: ExploitScorer, kev_ids: set[str]) -> dict:
    raw = CVE_RECORD.read_bytes()
    if sha256_bytes(raw) != CVE_RECORD_SHA256:
        raise RuntimeError("Pinned CVE record changed")
    record = json.loads(raw)
    d = trace.append("DISCOVERED", asset, source="traced-incident.discover_nginx")
    corr = correlate(record, asset)
    c = trace.append("CORRELATED", corr, source="traced-incident.correlate",
                     relies_on=(d["record_sha256"],))
    estimate = scorer.score_record(raw)
    in_kev = corr["cve"] in kev_ids
    p = trace.append("PREDICTED", {
        "summary": f"frozen model rank: top {estimate.top_share:.1%}; "
                   f"{'in' if in_kev else 'not in'} KEV snapshot 2026.11.18",
        "top_share": round(estimate.top_share, 6), "score": round(estimate.score, 6),
        "reference": estimate.reference, "freeze_sha256": estimate.freeze_sha256,
        "in_kev": in_kev, "kev_snapshot_sha256": KEV_SHA256,
        "rank_is_fixture": False}, source="exploit_scoring",
        relies_on=(c["record_sha256"],))
    module_built = all(m.removeprefix("ngx_") in asset["build_modules"]
                       for m in corr["required_modules"])
    directive_used = "mp4" in asset["directives_in_use"]
    applicable = bool(corr["version_in_range"] and module_built and directive_used)
    a = trace.append("ASSESSED", {
        "summary": "not applicable: the mp4 directive is not used" if not applicable
                   else "applicable on upstream version and configuration",
        "version_in_range": corr["version_in_range"], "module_built": module_built,
        "directive_used": directive_used, "applicable": applicable,
        "caveat": corr["distribution_patch_status"]},
        source="traced-incident.configuration_check",
        relies_on=(d["record_sha256"], c["record_sha256"]))
    action = "NO_ACTION" if not applicable else "ESCALATE"
    k = trace.append("DECIDED", {
        "summary": "no action: the advisory's condition is absent" if not applicable
                   else "escalate to a person",
        "action": action, "rank_considered": estimate.top_share, "in_kev": in_kev},
        source="policy", relies_on=(a["record_sha256"], p["record_sha256"]))
    outcome = "NO_ACTION_NOT_APPLICABLE" if not applicable else "ESCALATED"
    trace.append("CLOSED", {"summary": outcome, "outcome": outcome}, source="policy",
                 relies_on=(k["record_sha256"],))
    return {"case": trace.case_id, "outcome": outcome, "top_share": estimate.top_share,
            "applicable": applicable, "version_in_range": corr["version_in_range"]}


class FixtureScorer:
    """Fixture rank for the synthetic record in cases 2 and 3 only."""
    def score_record(self, raw):
        return SimpleNamespace(cve=json.loads(raw)["cveMetadata"]["cveId"],
                               top_share=0.01, freeze_sha256="b" * 64)


def case_contained(trace: CaseTrace, asset: dict, *, adapter, base, keys, root,
                   verification_fails: bool, now: datetime) -> dict:
    cve = "CVE-2020-8203"
    d = trace.append("DISCOVERED", asset, source="traced-incident.discover_nginx")
    lab_asset = load_assets({"assets": [{
        "asset_id": "FICTIONAL-LAB-NGINX", "route": "/admin", "essential_route": False,
        "confirmed_affected_cves": [cve],
        "applicability_evidence_id": "SYNTHETIC_NOT_REAL_APPLICABILITY"}]})[0]
    if asset["http_status"].get("/admin") != 200:
        raise RuntimeError("Discovery did not observe the /admin route being served")
    source = {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "datePublished": "2020-07-01"},
              "containers": {"cna": {"descriptions": [
                  {"lang": "en", "value": "Synthetic lab source only"}]}}}
    base_report = assess([{"id": cve, "vulnStatus": "Analyzed"}], {cve}, [lab_asset], observed_at=now)
    report = enrich(base_report, [lab_asset], FixtureScorer(), "a" * 40,
                    fetch=lambda _: json.dumps(source).encode(), observed_at=now)
    c = trace.append("CORRELATED", {
        "summary": f"{cve} linked to /admin (FICTIONAL applicability)",
        "cve": cve, "report_sha256": report["sha256"], "applicability_is_fictional": True},
        source="event_cve_intelligence", relies_on=(d["record_sha256"],))
    p = trace.append("PREDICTED", {
        "summary": "fixture rank top 1.0% (not a model output)", "top_share": 0.01,
        "rank_is_fixture": True}, source="fixture", relies_on=(c["record_sha256"],))
    proof = sign_lab_applicability(
        private_key=keys["reviewer"], issuer_id="lab-reviewer", asset=lab_asset, cve=cve,
        report=report, evidence_sha256="c" * 64, observed_at=now,
        expires_at=now + timedelta(minutes=15))
    a = trace.append("ASSESSED", {
        "summary": "signed reviewer statement: asset affected (FICTIONAL)",
        "applicability_proof": proof, "applicability_is_fictional": True},
        source="event_cve_quarantine_handoff",
        relies_on=(c["record_sha256"], d["record_sha256"]))
    trust = TrustRegistry({"lab-reviewer": key_hex(keys["reviewer"])},
                          {"lab-http-probe": key_hex(keys["probe"])})
    target = RegisteredTarget("localhost-lab-nginx", "nginx_quarantine", "lab", False,
                              {"lab-approver": key_hex(keys["approver"])})
    case = HandoffCase.of(report=report, asset=lab_asset, cve=cve, proof=proof,
                          case_id=trace.case_id, target_id=target.target_id,
                          change_id=trace.case_id + "-change-1")
    preview = prepare_case(case, trust, current_include=adapter.read(), now=now)
    decision = preview.plan["decision"]
    k = trace.append("DECIDED", {
        "summary": f"{decision['action']} {preview.spec.action_id}",
        "action": decision["action"], "reasons": decision["reasons"],
        "change_digest": preview.spec.digest()},
        source="vulnerability_response.decide",
        relies_on=(a["record_sha256"], p["record_sha256"]))
    approval = sign_approval(preview.spec, "lab-approver", now + timedelta(minutes=10),
                             keys["approver"])
    cp = trace.append("CHANGE_PROPOSED", {
        "summary": "signed approval for the exact change digest",
        "change_digest": preview.spec.digest(), "approval": approval, "dry_run": False},
        source="change_execution.sign_approval", relies_on=(k["record_sha256"],))

    def http_probe_service(*, challenge, change_digest, target_id):
        if verification_fails:
            outcome, reason, detail = Outcome.NOT_VERIFIED, "controlled postcheck failure", {}
        else:
            try:
                seen = wait_for(base, (403, 200), attempts=25)
                outcome, reason = Outcome.VERIFIED, "independent HTTP client saw route blocked"
                detail = {"route_status": seen[0], "health_status": seen[1]}
            except AssertionError as exc:
                outcome, reason, detail = Outcome.NOT_VERIFIED, str(exc), {}
        return sign_verification(private_key=keys["probe"], verifier_id="lab-http-probe",
                                 target_id=target_id, change_digest=change_digest,
                                 challenge=challenge, outcome=outcome, reason=reason,
                                 detail=detail)

    # Preserve every signed approval and verifier attestation after the
    # disposable nginx process and its temporary configuration are deleted.
    evidence_dir = trace.root.parent / "evidence" / trace.case_id
    evidence_dir.mkdir(parents=True, exist_ok=True)
    audit_path = evidence_dir / "signed-change-audit.jsonl"
    audit_log = AuditLog(audit_path)
    keys_path = evidence_dir / "registered-public-keys.json"
    public_keys = {
        "schema": "predict-shield/traced-lab-trust-registry/1",
        "fixture_only": True,
        "target_id": target.target_id,
        "reviewer": {"lab-reviewer": key_hex(keys["reviewer"])},
        "approver": {"lab-approver": key_hex(keys["approver"])},
        "verifier": {"lab-http-probe": key_hex(keys["probe"])},
    }
    keys_path.write_text(json.dumps(public_keys, sort_keys=True, indent=2) + "\n")
    result = dispatch(case, trust=trust, expected=preview, target=target, adapter=adapter,
                      verifier=http_probe_service, audit_log=audit_log,
                      lock_dir=root / "locks", approval=approval, dry_run=False, now=now)
    if not audit_log.verify_chain():
        raise RuntimeError("Persistent change audit chain is invalid")
    if not audit_path.is_file() or not keys_path.is_file():
        raise RuntimeError("Signed audit evidence was not retained")
    # nginx reloads asynchronously after apply or rollback; wait for the
    # state the result implies, and record what was actually seen otherwise.
    wanted = (403, 200) if result["status"] == "APPLIED_VERIFIED" else (200, 200)
    try:
        after = wait_for(base, wanted)
    except AssertionError:
        after = (status_of(base, "/admin"), status_of(base, "/health"))
    r = trace.append("CHANGE_RESULT", {
        "summary": result["status"], "status": result["status"],
        "verification_reason": result.get("verification_reason"),
        "verifier": (result.get("verification_detail") or {}).get("verifier_id"),
        "http_after": list(after), "audit_record_sha256": result["record_sha256"],
        "audit_evidence_path": str(audit_path.relative_to(trace.root.parent)),
        "audit_file_sha256": sha256_bytes(audit_path.read_bytes()),
        "trust_keys_path": str(keys_path.relative_to(trace.root.parent)),
        "trust_keys_sha256": sha256_bytes(keys_path.read_bytes()),
        "signed_audit_chain_verified": True},
        source="event_cve_quarantine_handoff.dispatch", relies_on=(cp["record_sha256"],))
    outcome = {"APPLIED_VERIFIED": "CONTAINED_VERIFIED",
               "ROLLED_BACK": "CHANGE_ROLLED_BACK"}.get(result["status"], "CHANGE_REFUSED")
    trace.append("CLOSED", {"summary": outcome, "outcome": outcome}, source="policy",
                 relies_on=(r["record_sha256"],))
    return {"case": trace.case_id, "outcome": outcome, "status": result["status"],
            "http_after": list(after), "persistent_audit": str(audit_path),
            "audit_chain_verified": audit_log.verify_chain(),
            "public_key_registry": str(keys_path)}


# ------------------------------------------------------------ main


def main(out_dir: Path) -> dict:
    now = datetime.now(timezone.utc)
    kev_raw = KEV_SNAPSHOT.read_bytes()
    if sha256_bytes(kev_raw) != KEV_SHA256:
        raise RuntimeError("Pinned KEV snapshot changed")
    kev_ids = {v["cveID"] for v in json.loads(kev_raw)["vulnerabilities"]}
    scorer = ExploitScorer()
    traces = out_dir / "traces"
    with tempfile.TemporaryDirectory(prefix="predict-shield-traced-") as folder:
        root = Path(folder)
        quarantine, config = root / "quarantine.conf", root / "nginx.conf"
        original = render_nginx_quarantine([])
        quarantine.write_text(original)
        with socket(AF_INET, SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        config.write_text(
            f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\n"
            "events { worker_connections 64; }\n"
            "http {\n  access_log off;\n  server {\n"
            f"    listen 127.0.0.1:{port};\n"
            "    location /health { return 200 'HEALTHY'; }\n"
            "    location / { return 200 'BASELINE'; }\n"
            f"    include {quarantine};\n  }}\n}}\n")
        cmd = ["nginx", "-c", str(config), "-p", str(root) + "/"]
        adapter = NginxQuarantineIncludeAdapter(quarantine, cmd)
        subprocess.run(cmd + ["-t"], capture_output=True, text=True, check=True, timeout=15)
        subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=15)
        try:
            wait_for(base, (200, 200))
            asset = discover_nginx(cmd, base, declared_paths=("/admin",))
            keys = {name: Ed25519PrivateKey.generate() for name in ("reviewer", "approver", "probe")}
            stamp = now.strftime("%Y%m%dT%H%M%SZ")
            results = [case_real(CaseTrace(traces, f"{stamp}-real-cve-2024-7347"),
                                 asset, scorer, kev_ids)]
            results.append(case_contained(
                CaseTrace(traces, f"{stamp}-fixture-quarantine-verified"), asset,
                adapter=adapter, base=base, keys=keys, root=root,
                verification_fails=False, now=now))
            adapter.write(original)
            adapter.activate()
            wait_for(base, (200, 200))
            results.append(case_contained(
                CaseTrace(traces, f"{stamp}-fixture-quarantine-rolled-back"), asset,
                adapter=adapter, base=base, keys=keys, root=root,
                verification_fails=True, now=now))
            final_http = list(wait_for(base, (200, 200)))
        finally:
            subprocess.run(cmd + ["-s", "quit"], capture_output=True, text=True,
                           timeout=10, check=False)
            time.sleep(0.2)

    # All signed evidence must survive the deletion of the disposable lab.
    for case_result in results[1:]:
        audit_path = Path(case_result["persistent_audit"])
        keys_path = Path(case_result["public_key_registry"])
        if not audit_path.is_file() or not keys_path.is_file():
            raise RuntimeError("Persistent signed attestation evidence is missing after lab cleanup")
        if not AuditLog(audit_path).verify_chain():
            raise RuntimeError("Persistent audit chain fails verification after lab cleanup")

    # Read the traces back through the authenticated read-only API.
    token = secrets.token_urlsafe(32)
    server = make_server(traces, token)
    serve_in_thread(server)
    api = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        def get(path, auth=True):
            request = Request(api + path)
            if auth:
                request.add_header("Authorization", "Bearer " + token)
            try:
                with urlopen(request, timeout=5) as response:
                    return response.status, json.loads(response.read())
            except HTTPError as exc:
                return exc.code, None
        unauthenticated = get("/api/cases", auth=False)[0]
        listed = get("/api/cases")[1]["cases"]
        exported = {c["case_id"]: get("/api/cases/" + c["case_id"])[1] for c in listed}
    finally:
        server.shutdown()
        server.server_close()
    return {
        "schema": "predict-shield/traced-incident-run/1",
        "nginx_version": asset["version"],
        "cases": results,
        "final_http": final_http,
        "api_unauthenticated_status": unauthenticated,
        "api_cases": [{"case_id": c["case_id"], "verified": c["verified"],
                       "records": c["records"], "outcome": c["outcome"]} for c in listed],
        "all_traces_verified": all(e["verified"] for e in exported.values()),
        "stages": {k: [r["stage"] for r in v["records"]] for k, v in exported.items()},
        "fixture_cases_use_fictional_applicability": True,
        "exploit_used": False,
        "production_change_executed": False,
    }


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("traced-incident-output")
    print(json.dumps(main(out), indent=2, sort_keys=True))
