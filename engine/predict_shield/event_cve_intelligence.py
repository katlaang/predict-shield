"""Read-only, event-triggered vulnerability intelligence from official NVD and CISA feeds.

This is a bounded polling adapter, NOT a zero-day detector, autonomous patcher,
CVSS-based proof of applicability, or the monthly prospective KEV forecast.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
MAX_BYTES = 16_000_000
MAX_PAGES = 12
PAGE_SIZE = 2000


def parse_time(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("Timezone required")
    return t.astimezone(timezone.utc)


def utc_string(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def https_json(url: str) -> dict:
    if not (url.startswith(NVD + "?") or url == KEV):
        raise ValueError("Source URL not allowlisted")
    request = Request(url, headers={"User-Agent": "PREDICT-SHIELD-readonly-event-assessment/1"})
    with urlopen(request, timeout=30) as response:
        if response.geturl() != url:
            raise ValueError("Redirected feed is not allowlisted")
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Response too large")
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("Feed root must be an object")
    return result


def fetch_modified(start: datetime, end: datetime, *, fetch=https_json, sleep=time.sleep) -> list[dict]:
    if (start.tzinfo is None or end.tzinfo is None or end <= start or
            end - start > timedelta(days=2)):
        raise ValueError("Require a bounded positive UTC window of at most 2 days")
    records, seen = [], set()
    offset = 0
    for page in range(MAX_PAGES):
        url = NVD + "?" + urlencode({
            "lastModStartDate": utc_string(start),
            "lastModEndDate": utc_string(end),
            "resultsPerPage": PAGE_SIZE,
            "startIndex": offset,
        })
        payload = fetch(url)
        total = payload.get("totalResults")
        entries = payload.get("vulnerabilities")
        if type(total) is not int or total < 0 or not isinstance(entries, list):
            raise ValueError("Invalid NVD pagination envelope")
        if total > MAX_PAGES * PAGE_SIZE:
            raise ValueError("NVD result limit exceeded; split into smaller windows")
        if (len(entries) > PAGE_SIZE or offset + len(entries) > total or
                (offset < total and not entries)):
            raise ValueError("Incomplete NVD page")
        for entry in entries:
            record = entry.get("cve") if isinstance(entry, dict) else None
            if not isinstance(record, dict):
                raise ValueError("Missing NVD CVE record")
            identifier = record.get("id")
            if not isinstance(identifier, str) or not CVE_ID.fullmatch(identifier):
                raise ValueError("Invalid NVD CVE identifier")
            if identifier in seen:
                raise ValueError("Duplicate CVE in modified window")
            seen.add(identifier)
            records.append(record)
        offset += len(entries)
        if offset == total:
            return records
        if page + 1 == MAX_PAGES:
            break
        sleep(6.2)  # NVD recommends conservative unauthenticated pacing.
    raise ValueError("Incomplete NVD pagination; do not publish partial evidence")


def kev_index(payload: dict) -> set[str]:
    entries = payload.get("vulnerabilities")
    if not isinstance(entries, list):
        raise ValueError("Invalid CISA KEV catalog")
    result = set()
    for record in entries:
        cve = record.get("cveID") if isinstance(record, dict) else None
        if not isinstance(cve, str) or not CVE_ID.fullmatch(cve) or cve in result:
            raise ValueError("Invalid or duplicate KEV CVE")
        result.add(cve)
    return result


def load_assets(payload: dict) -> list[dict]:
    """Operator attestations only; a discovered name/version never implies affected."""
    if not isinstance(payload, dict) or not isinstance(payload.get("assets"), list):
        raise ValueError("Expected asset snapshot with assets list")
    out, seen = [], set()
    for asset in payload["assets"]:
        if not isinstance(asset, dict) or not isinstance(asset.get("asset_id"), str):
            raise ValueError("Invalid asset")
        identifier = asset["asset_id"]
        if not identifier or identifier in seen:
            raise ValueError("Duplicate or missing asset identity")
        seen.add(identifier)
        affected = asset.get("confirmed_affected_cves", [])
        if not isinstance(affected, list) or any(
            not isinstance(c, str) or not CVE_ID.fullmatch(c) for c in affected
        ) or len(affected) != len(set(affected)):
            raise ValueError("Invalid affected-CVE attestation")
        # Confirmed applicability is only accepted when independently bound
        # to an evidence ID; do not trust an arbitrary true flag.
        if affected and (not isinstance(asset.get("applicability_evidence_id"), str)
                         or not asset["applicability_evidence_id"]):
            raise ValueError("Affected CVEs require applicability evidence ID")
        out.append(asset)
    return out


def assess(records: list[dict], kev: set[str], assets: list[dict], *, scorer=None,
           observed_at: datetime | None = None) -> dict:
    from .vulnerability_response import Finding, decide
    now = observed_at or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("Observation timestamp must have timezone")
    findings = []
    for record in sorted(records, key=lambda r: r["id"]):
        cve = record["id"]
        if record.get("vulnStatus") in ("Rejected", "REJECTED"):
            continue
        rank, freeze = None, None
        if scorer is not None:
            # This scorer expects CVE JSON 5 rather than NVD 2.0 wrappers.
            # Never silently apply it to incompatible input.
            freeze = getattr(scorer, "freeze_sha256", None)
        matches = [a for a in assets if cve in a.get("confirmed_affected_cves", [])]
        if not matches:
            findings.append({"cve": cve, "asset_id": None, "applicability": "UNKNOWN",
                             "in_kev": cve in kev, "exploit_rank": None,
                             "action": "REVIEW_APPLICABILITY",
                             "reason": "No independently attested affected asset; not evidence of safety"})
            continue
        for a in matches:
            # Rank must be explicitly sourced from a compatible, frozen CVE-JSON-5
            # record in a separate enrichment step. Absence means UNKNOWN.
            rank_map = a.get("frozen_exploit_rank_by_cve", {})
            if isinstance(rank_map, dict):
                v = rank_map.get(cve)
                if type(v) in (int, float) and 0 <= v <= 1:
                    rank = float(v)
            route = a.get("route")
            essential = a.get("essential_route", False)
            if route is not None and not isinstance(route, str):
                raise ValueError("Route must be a string or null")
            if type(essential) is not bool:
                raise ValueError("essential_route must be bool")
            result = decide(Finding(cve + ":" + a["asset_id"], a["asset_id"],
                                    route, rank, known_exploited=cve in kev,
                                    essential_route=essential))
            findings.append({
                "cve": cve, "asset_id": a["asset_id"],
                "applicability": "OPERATOR_ATTESTED_WITH_EVIDENCE_ID",
                "applicability_evidence_id": a["applicability_evidence_id"],
                "in_kev": cve in kev, "exploit_rank": rank,
                "action": result.action, "reason": "; ".join(result.reasons),
                "route_quarantine_candidate": list(result.quarantine_paths),
                "requires_independent_policy_approval": True,
            })
    result = {
        "schema": "predict-shield/event-cve-intelligence/1",
        "observed_at": now.astimezone(timezone.utc).isoformat(),
        "nvd_record_count": len(records),
        "asset_count": len(assets),
        "kev_count": len(kev),
        "nvd_records_sha256": sha256(records),
        "asset_snapshot_sha256": sha256(assets),
        "findings": findings,
        "action_executed": False,
        "forecast_model_modified": False,
        "scope": "New and modified NVD CVEs; KEV membership and supplied asset attestations",
        "limitations": [
            "NVD modification is not first exploitation and polling is not instantaneous.",
            "No source authenticated asset applicability is inferred from CVE description or CVSS.",
            "Asset-scoped ranks must be separately bound to a compatible frozen model output.",
            "No remediations are performed and no automatic dispatch authorization is issued.",
        ],
    }
    result["sha256"] = sha256(result)
    return result


def main() -> None:
    p = argparse.ArgumentParser(description="Read-only event-triggered CVE assessment")
    p.add_argument("--since", required=True, help="ISO8601 UTC beginning of modification window")
    p.add_argument("--until", required=True, help="ISO8601 UTC end of modification window")
    p.add_argument("--assets", type=Path, help="Optional operator asset snapshot JSON")
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    start, end = parse_time(args.since), parse_time(args.until)
    if end > datetime.now(timezone.utc) + timedelta(minutes=2):
        p.error("Cannot request a future window")
    if args.output.exists():
        p.error("Refusing to overwrite previous evidence")
    assets = load_assets(json.loads(args.assets.read_text())) if args.assets else []
    records = fetch_modified(start, end)
    kev_payload = https_json(KEV)
    kev = kev_index(kev_payload)
    report = assess(records, kev, assets)
    report["nvd_window_start"] = start.isoformat()
    report["nvd_window_end"] = end.isoformat()
    report["kev_snapshot_sha256"] = sha256(kev_payload)
    report["sha256"] = sha256({k: v for k, v in report.items() if k != "sha256"})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"Assessed {len(records)} changed CVEs; {len(report['findings'])} read-only findings")


if __name__ == "__main__":
    main()
