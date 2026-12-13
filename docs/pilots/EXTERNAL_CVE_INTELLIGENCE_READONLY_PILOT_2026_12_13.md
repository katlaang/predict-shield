# External PREDICT-SHIELD vulnerability-intelligence validation protocol

**Status: proposed partner pilot, not executed.** No company has granted access, supplied independent ground truth, signed approval or validated this framework under this document. Do not report a field success.

## Purpose and comparison

Evaluate whether PREDICT-SHIELD finds and prioritizes vulnerabilities that actually affect a partner's authorized assets and keeps reproducible source evidence, compared against the partner's existing security workflow. Report AI ranking value **separately** from deterministic KEV/EPSS rules and asset-matching checks.

## Stage A: strictly read-only

Before accessing an environment, the partner approves exact assets, owner, data sources, access roles, allowed operations, dates, stop conditions, evidence recipients, storage and retention. No exploit attempts, unsanctioned scans, credential extraction, software modification, vendor interception or automated remediation. Never put company secrets, identifiers, credentials or private logs in public GitHub Actions artifacts.

The organization supplies approved inventory/SBOM, installed versions and software ownership, optional read-only connectors and an independently adjudicated comparator sample. Use source-specific hashes and timestamps. Preserve the distinction between advisory-listed component, verified applicability and actual exploitability.

Steps: (1) register the eligible asset population and known exclusions; (2) record the ingested NVD, CISA and vendor records, cursor, hashes and source lag; (3) match CVEs using confirmed inventory evidence and preserve UNKNOWN; (4) compare the frozen AI score to transparent rules and the partner's existing process; (5) blinded partner reviewers independently adjudicate a registered sample, including negatives; (6) preserve individual outcomes, misses, errors and uncertainty intervals.

Metrics (always with numerator, denominator, exclusions and unknowns): inventory coverage against independently reconciled scope, affected-asset precision and recall, alert workload per 100 independently reviewed assets, source availability to first review duration, backlog/replay completeness and paired ranking gain. Without independent negatives, specificity is NOT established. Without measured improvement, say not established, not successful.

## Stage B: optional staging remediation

Requires separate written authorization, exact permitted target/actions, two-stage signed approval, service-continuity budgets, independent verification source and rollback instructions. Use existing change_execution.apply_change, not a new executor. Only then test an operator-approved staging change. Verify actual service health and security impact, not just file contents. Any NOT_VERIFIED or INDETERMINATE result triggers registered rollback. If an operator authorizes only Stage A, do not represent Stage B as performed.

## Evidence package and public reporting

Retain: signed scope; independent eligible inventory; versioned source hashes, NVD/CISA/OSV provenance; model fingerprint; frozen thresholds; paired baselines; per-finding review decisions and omissions; event ledger and outage recovery; for approved Stage B, exact change approval, outcome, disruption, rollback and reviewer sign-off. Prepare a reproduction procedure without releasing restricted source data.

Register metrics and stopping rules before assessing labels. Preserve null results and disagreements. The partner approves anonymized publication separately and may withdraw access, revoke credentials and enforce data retention/deletion. No positive external validation is asserted until the company verifies the underlying measurements.

**Known current gap:** production inventory completeness, authenticated asset evidence, independently established vulnerability applicability and field operational performance remain unproven.
