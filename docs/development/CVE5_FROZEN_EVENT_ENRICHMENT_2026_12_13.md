# CVE event enrichment with the frozen exploitation-likelihood model

**Status:** read-only enrichment of the separate operational NVD/KEV polling report. Does **not** retrain the frozen model or alter the monthly prospective KEV forecast.

`event_cve_intelligence.py` ingests NVD CVE API 2.0 records. `ExploitScorer` expects **CVE JSON 5** from the official CVEProject repository. Passing an NVD wrapper directly would be wrong. This module pins one CVEProject commit, retrieves only the CVEs already linked to operator-attested affected assets, validates source identity/state, hashes each canonical source record, and scores those records with the existing hash-verified `ExploitScorer`. The score is a **rank against the 2025 reference distribution**, not a calibrated exploitation probability.

Run after a prior recent-CVE report, using the **same unchanged** operator asset snapshot:

```bash
PYTHONPATH=engine python -m predict_shield.event_cve_rank_enrichment \
  --report /path/to/recent-cve-evidence.json \
  --assets /path/to/operator-asset-snapshot.json \
  --output /path/to/new-frozen-rank-evidence.json
```

Requires the frozen model's recorded dependencies, notably scikit-learn 1.7.2, and its repository-pinned model files. Output is immutable-on-write and refuses an altered prior report or changed asset snapshot. The model only scores CVEs for assets with **operator-supplied affected-CVE evidence IDs**. Source authenticity and verification of the original asset applicability remain unproven in this contract: an evidence ID by itself is not independent confirmation. Every route quarantine remains an unexecuted suggestion subject to the existing signed approval and verification process; essential routes escalate for human review.

### Verified integration path

- Source for current modification events: official NVD CVE API, bounded to 2 days and paginated.
- Source for exploitation status: CISA-maintained KEV repository mirror.
- Scoring source: official CVEProject/cvelistV5 at a 40-character commit hash, including individual record SHA256.
- Model: the already frozen separate 2024 holdout exploitation-likelihood model, not the monthly December/January KEV forecast.
- Policy: existing deterministic `vulnerability_response.decide()`.
- No execution, no patch, no HTTP exploit, no production infrastructure changes.

The workflow `.github/workflows/event-cve-frozen-ranking.yml` performs a genuine frozen-model inference on a public historical CVE record, with a **fictional asset**, in CI. This validates source/schema/model plumbing, not asset vulnerability or a real security outcome.

**Remaining for operator use:** durable event cursor, robust replay after downtime, externally authenticated SBOM/product version applicability, a real asset-inventory connector, an integrated read-only dashboard/notification, live customer pilot, and a preregistered incremental timeliness/accuracy comparison. Do not call this a production-ready service until those are established.

References:
- https://nvd.nist.gov/developers/vulnerabilities
- https://github.com/CVEProject/cvelistV5
- https://github.com/cisagov/kev-data
