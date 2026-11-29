# Paper 1 unseen legitimate input and attack-variant challenge

Registration: 2026-11-29, **after** adaptation development and evaluation results were read; before this specific challenge was scored. This is a targeted adversarial stress test, not an independent or random sample of real traffic. Its cohort construction reflects knowledge of the original detector and adaptation mechanism.

## Locked configurations
1. Frozen original DVWA-v3 four-component detector, SHA256 `7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a`.
2. Original frozen field-only request novelty.
3. Adapted three-component candidate recovered **unchanged** from GitHub Actions run `46237960216`, artifact `paper1-adaptation-results`, candidate SHA256 `bf918402d9297ad30ab3524d5277dd6787216ea3f2c15b9735d458f7c436e031` over canonical JSON bytes. No refit, change or recalibration. Abort on mismatch.
4. No threshold tuning, model editing, or fitting on challenge data.

## Three fresh application sessions
Seeds: `2026112971`, `2026112972`, `2026112973`; fresh disposable DVWA from repository's pinned commit each time; loopback only. Every session:
- 150 familiar synthetic legitimate requests sampled from original generator.
- 100 genuinely *unanticipated for the adapted candidate* legitimate requests on existing field: held-out unusual punctuation/control/emoji or lengths far beyond original field profile. None of these exact values appear in any profile-development or previous-test list. Inputs are safe inert names, not exploit payloads.
- 100 legitimate requests with a newly introduced optional `display_pref` or `campaign_tag` query field ignored by DVWA, **not** the previously approved `ui_locale`. This is intentionally a new benign schema change not available during adaptation.
- 50 requests from the **previously approved** value list and optional field, as a continuity control.
- 160 attack attempts: 40 each for SQL injection lookup, command injection, file inclusion and login SQL injection. Candidate variants are distinct strings from original campaign and adaptation, but exploit **previously studied attack families**. Some are expected to fail and will be excluded from successful-attack detection denominators but retained in records.

Total 560 per session, 1680 across 3 sessions. Per-request successful attack oracle from original laboratory response and canary, never model.

## Endpoints and metrics
Report per-session and aggregate **counts** of alerted/total for each 5-cohort condition and detected-successful/verified-successful for all four attack families. Record failed attempts and time/trace-call counts. Primary comparison is candidate versus both frozen baselines on *unanticipated legitimate cohorts* AND verified successful attacks jointly. Report no p-value claiming population-level significance, no extrapolation to live deployments and no claims that new attack families were tested.

Failure condition: if >20% of either unanticipated legitimate cohort alerts, drift robustness hypothesis fails. If candidate misses any verified successful attack caught by field-only, detectability non-inferiority fails in this challenge. Results may be unfavorable; preserve them. The 20% boundary is a deliberately permissive stress-study criterion, not an operating requirement for production. The tested input lists and scripts must be committed before running.

## Safety
Only isolated DVWA localhost application. No scanning external sites. Records are synthetic, no user data. The `candidate.json` is downloaded from the already completed and immutable GitHub Actions run using its pinned run ID, then SHA256-verified before executing. Archive all 1680 per-request decisions, freeze/candidate provenance and per-run summaries.

## Known validity risks
Multiple chosen inputs share symbol structures, session repetition does not create independent applications, optional new query fields may be ignored by application and still cause novelty alerts, and challenge is designed with knowledge of model. The protocol tests whether the candidate handles a *specified held-out challenge*, not general unknown unknowns or a sampling distribution of benign production changes.