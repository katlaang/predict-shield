# Recent CVE intelligence: read-only operational adapter

**Status:** engineering implementation, not operational efficacy, a live operator pilot, first-exploitation prediction, or a replacement for the frozen monthly KEV forecast.

## Purpose

The existing monthly forecast cannot predict CVEs first published after its freeze date. This adapter *observes* recently modified NVD CVE records, checks CISA KEV membership, and records asset-scoped **review candidates** when an operator has separately attested that an asset is affected. It never runs an exploit or applies remediation.

Source specifications:
- NVD CVE API 2.0: https://nvd.nist.gov/developers/vulnerabilities
- CISA official KEV data repository: https://github.com/cisagov/kev-data (develop mirror JSON).

The scheduled workflow `.github/workflows/recent-cve-intelligence.yml` polls the prior seven hours four times per day, with overlapping windows. GitHub schedules can be delayed/skipped, and this first implementation has **no persistent cross-run cursor**, so it makes no no-gap or exact-once delivery claim. It emits an audit artifact for each successful run; it does not write to the monthly forecast branch.

## Commands

From the repository root:

```bash
PYTHONPATH=engine python -m unittest engine.tests.test_event_cve_intelligence -v
PYTHONPATH=engine python -m predict_shield.event_cve_intelligence \
  --since '2026-12-12T00:00:00+00:00' \
  --until '2026-12-12T06:00:00+00:00' \
  --assets /path/to/operator-asset-snapshot.json \
  --output /tmp/recent-cve-evidence.json
```

Do not overwrite an existing evidence output. With no `--assets`, new CVEs are still observed, but **all asset applicability remains UNKNOWN**.

Example strictly operator-supplied snapshot (fictional lab IDs):

```json
{
  "assets": [
    {
      "asset_id": "lab-iis-1",
      "confirmed_affected_cves": ["CVE-2026-142748"],
      "applicability_evidence_id": "lab-independent-version-check-1",
      "route": "/admin",
      "essential_route": true
    },
    {"asset_id": "lab-worker-2"}
  ]
}
```

**Security caution:** This module validates that an applicability evidence *identifier exists*, but does not independently authenticate its underlying assessment or verify product/version applicability. These operator attestations therefore cannot substitute for live independent applicability checks. An incorrect supplied attestation may create a mistaken review candidate. A discovered asset's name, CVSS, NVD configuration data, or CVE description must never be interpreted as proof that the asset is vulnerable.

The output `action` is a **deterministic review recommendation** produced by the existing `vulnerability_response.decide()`; it is not an executable authorization. A `QUARANTINE` result is just a route candidate, subject to the existing signed approval, applicability, continuity constraints, change execution, independent post-action verification and rollback path. This module deliberately does not call `change_execution`.

## AI scoring boundary

This first increment **does not invoke the frozen exploitation model**. The deployed `ExploitScorer` expects canonical CVE JSON 5 records and its own protected freeze; NVD 2.0 responses cannot be passed to it as if schema-compatible. The adapter refuses caller-supplied unverified rank values by ignoring them. `exploit_rank` remains null and non-KEV findings with no model score are escalated or recorded as unknown. No AI superiority is claimed.

A subsequent read-only enrichment adapter should obtain the exact official CVE JSON 5 record, verify its CVE identity and source timestamp/digest, call the existing frozen scorer, and bind its freeze hash and resulting rank to the same asset/CVE report. It must not retrain the already-frozen December forecast or change its results.

## Known operational gaps

1. No persisted event cursor, feed failure replay/alerting, source change ledger, or exact-once delivery across runs.
2. No source-authenticated vendor/version applicability to real customer assets. Docker discovery alone is incomplete.
3. No live asset CMDB/agent/Windows inventory or Kubernetes/cloud asset connectors.
4. No real CVE JSON 5 scoring in this ingestion path yet, no newly published CVE prioritization benchmark, and no independent evidence that it reduces time-to-remediation.
5. KEV is verified via CISA's published repository mirror. NVD/KEV polling can lag publication; no guarantee of instant detection.
6. No production remediation dispatch, no operational field study, no authenticated operator notification or dashboard push.

**Acceptance before company deployment:** establish trusted discovery/applicability, durable at-least-once event processing, authenticated operator case links, AI rank provenance and prospective latency/miss measurements. Keep this as a read-only pilot until those conditions are met.
