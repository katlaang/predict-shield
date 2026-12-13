"""Optional read-only frozen-model enrichment of recent-CVE intelligence reports.

Fetches official CVE JSON 5 records at one immutable repository commit.
The model is the separate, historical exploitation-likelihood ranker, not
the prospective monthly KEV forecasting model. No execution or approvals.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

from .event_cve_intelligence import CVE_ID, canonical, load_assets, sha256
from .vulnerability_response import Finding, decide

API = "https://api.github.com/repos/CVEProject/cvelistV5/commits/main"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
MAX_CVE_BYTES = 1_000_000
MAX_SCORED = 100


def fetch_bytes(url: str) -> bytes:
    if url != API and not url.startswith(RAW):
        raise ValueError("Unregistered upstream")
    with urlopen(Request(url, headers={"User-Agent": "PREDICT-SHIELD-readonly-CVE5/1"}),
                 timeout=30) as response:
        if response.geturl() != url:
            raise ValueError("Redirected source")
        content = response.read(MAX_CVE_BYTES + 1)
    if len(content) > MAX_CVE_BYTES:
        raise ValueError("Oversized upstream source")
    return content


def cve5_url(commit: str, cve_id: str) -> str:
    if not COMMIT.fullmatch(commit) or not CVE_ID.fullmatch(cve_id):
        raise ValueError("Invalid immutable commit or CVE ID")
    year, number = cve_id.split("-")[1:]
    # CVEProject/cvelistV5 groups CVEs by 1,000-ID directories, e.g. 44xxx.
    group = str(int(number) // 1000) + "xxx"
    return f"{RAW}{commit}/cves/{year}/{group}/{cve_id}.json"


def snapshot_commit(*, fetch=fetch_bytes) -> str:
    response = json.loads(fetch(API))
    commit = response.get("sha") if isinstance(response, dict) else None
    if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
        raise ValueError("Cannot pin official CVEProject source commit")
    return commit


def score_cve(cve: str, commit: str, scorer, *, fetch=fetch_bytes) -> dict:
    url = cve5_url(commit, cve)
    raw = fetch(url)
    data = json.loads(raw)
    meta = data.get("cveMetadata") if isinstance(data, dict) else None
    if not isinstance(meta, dict) or meta.get("cveId") != cve or meta.get("state") != "PUBLISHED":
        raise ValueError("CVE JSON 5 identity/state mismatch")
    out = scorer.score_record(raw)
    if out.cve != cve or not isinstance(out.top_share, (float, int)) or not 0 <= out.top_share <= 1:
        raise ValueError("Frozen scorer returned invalid identity/rank")
    if not isinstance(out.freeze_sha256, str) or len(out.freeze_sha256) != 64:
        raise ValueError("Frozen scorer missing model freeze digest")
    return {
        "cve": cve,
        "rank_top_share": float(out.top_share),
        "frozen_model_sha256": out.freeze_sha256,
        "cve5_sha256": hashlib.sha256(raw).hexdigest(),
        "cve5_source": url,
        "cve5_commit": commit,
    }


def verify_prior(report: dict, assets: list[dict]) -> None:
    if not isinstance(report, dict) or report.get("schema") != "predict-shield/event-cve-intelligence/1":
        raise ValueError("Unsupported prior assessment report")
    claim = report.get("sha256")
    if not isinstance(claim, str) or claim != sha256({k: v for k, v in report.items() if k != "sha256"}):
        raise ValueError("Prior assessment digest mismatch")
    if sha256(assets) != report.get("asset_snapshot_sha256"):
        raise ValueError("Asset snapshot differs from prior assessment")
    if report.get("action_executed") is not False or report.get("forecast_model_modified") is not False:
        raise ValueError("Unexpected execution or forecast mutation claim")
    if not isinstance(report.get("findings"), list):
        raise ValueError("Missing finding records")


def enrich(report: dict, assets: list[dict], scorer, commit: str, *,
           fetch=fetch_bytes, observed_at: datetime | None = None) -> dict:
    verify_prior(report, assets)
    if not COMMIT.fullmatch(commit):
        raise ValueError("Source commit must be pinned")
    now = observed_at or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("Observation must have timezone")
    amap = {asset["asset_id"]: asset for asset in assets}
    eligible = {}
    for finding in report["findings"]:
        asset_id, cve = finding.get("asset_id"), finding.get("cve")
        if asset_id is None:
            continue
        asset = amap.get(asset_id)
        if (asset is None or cve not in asset.get("confirmed_affected_cves", []) or
                finding.get("applicability") != "OPERATOR_ATTESTED_WITH_EVIDENCE_ID" or
                finding.get("applicability_evidence_id") != asset.get("applicability_evidence_id")):
            raise ValueError("Finding asset linkage not substantiated by supplied snapshot")
        eligible[cve] = True
    if len(eligible) > MAX_SCORED:
        raise ValueError("Too many source fetches; split and explicitly review cohort")
    # All-or-nothing: an upstream failure cannot create a partial scored report.
    ranks = {cve: score_cve(cve, commit, scorer, fetch=fetch)
             for cve in sorted(eligible)}
    rows = []
    for finding in report["findings"]:
        enriched = dict(finding)
        if finding.get("asset_id") is not None:
            asset = amap[finding["asset_id"]]
            scored = ranks[finding["cve"]]
            decision = decide(Finding(
                finding["cve"] + ":" + asset["asset_id"],
                asset["asset_id"],
                asset.get("route"),
                scored["rank_top_share"],
                known_exploited=finding.get("in_kev") is True,
                essential_route=asset.get("essential_route", False),
            ))
            enriched.update({
                "exploit_rank": scored["rank_top_share"],
                "frozen_model_sha256": scored["frozen_model_sha256"],
                "cve5_source_sha256": scored["cve5_sha256"],
                "cve5_source": scored["cve5_source"],
                "action": decision.action,
                "reason": "; ".join(decision.reasons),
                "route_quarantine_candidate": list(decision.quarantine_paths),
                "requires_independent_policy_approval": True,
            })
        rows.append(enriched)
    output = {
        "schema": "predict-shield/event-cve-frozen-rank-enrichment/1",
        "observed_at": now.astimezone(timezone.utc).isoformat(),
        "input_report_sha256": report["sha256"],
        "asset_snapshot_sha256": sha256(assets),
        "cve5_repository_commit": commit,
        "scored_cve_count": len(ranks),
        "rank_sources": [ranks[cve] for cve in sorted(ranks)],
        "findings": rows,
        "action_executed": False,
        "forecast_model_modified": False,
        "source_authenticity_limit": "Commit-addressed official upstream, not independent vendor applicability proof",
        "note": "Frozen historical exploitation model; NOT the monthly prospective KEV forecast",
    }
    output["sha256"] = sha256(output)
    return output


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--assets", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    if args.output.exists():
        p.error("Refusing to overwrite previous scored evidence")
    report = json.loads(args.report.read_text())
    assets = load_assets(json.loads(args.assets.read_text()))
    verify_prior(report, assets)
    # Load trusted, hash-verified repository model only after validating
    # the existing evidence. This model uses a verified local pickle.
    from .exploit_scoring import ExploitScorer
    scorer = ExploitScorer()
    commit = snapshot_commit()
    output = enrich(report, assets, scorer, commit)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    print(f"Frozen model scored {output['scored_cve_count']} distinct CVEs; no action dispatched")


if __name__ == "__main__":
    main()
