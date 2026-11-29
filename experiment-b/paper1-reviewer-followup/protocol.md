# Paper 1: three reviewer-required follow-up studies
Registered 2026-11-29 after previous DVWA and Juice Shop experiments; findings are **exploratory unless subsequently confirmed by independent applications and oracle-qualified attack success**.

## A. Independent application
- Use OWASP Juice Shop version 19.2.1 and pinned 2026-11-26 Juice Shop model v3.1, distinct from DVWA.
- Compare unchanged DVWA frozen model on Juice Shop traffic as true zero-shot transfer versus unchanged Juice-Shop-specific frozen detector on the same traffic. Models have different training environments; this is a transfer comparison, *not* a randomized head-to-head efficacy trial.
- Generate fresh live benign shopping journeys, synthetic new benign values, benign schema changes, and separate attack probes. Verify model hashes and app digest. No exploitation success claim without an independent challenge or outcome oracle; record probes as attempts otherwise.
- Main outcome: benign alert rates and alert incidence on unanticipated benign drift by cohort. Abort scoring if telemetry missing, freeze mismatches or no real HTTP response.

## B. Frozen-threshold baseline comparison
- Use the same physically executed, authorized DVWA requests and preserve original frozen PREDICT-SHIELD model and its threshold.
- Compare with OWASP CRS at its *native fixed rules/threshold* and libinjection at its native binary rule. Record exact CRS image digest and rule configuration; no threshold adjustment after seeing labels.
- Supervised text reference must be trained only on a separately identified development cohort and compared on unseen campaigns. If training/test segregation cannot be verified, show result only as exploratory or exclude. No claim of fairness between generated labels and success-verified labels.
- CRS tests must reproduce the HTTP method, path and parameter context, avoiding unfair q-only mapping where possible. Any unavoidable proxy mismatch is stated.

## C. Legitimate drift recognition and controlled update
- Keep original frozen field-only and full detector, as well as exact previously frozen adapted candidate, fixed and unmodified.
- Compare PRE-update alarms on three new legitimate cohorts, then apply an **independent verified-benign approval event** to allow a specific schema/value update; replay with fixed refreshed profiles and inspect both benign alert changes and attack-detection losses.
- Do not automatically approve unknown input merely because attacks do not appear to succeed. Log approval provenance and evaluate attacks again after the update.
- Crucially report unseen *post-update* legitimate formats, not merely repetitions of the approved examples.

## Publication threshold
- No pooled success claims across different attack-label sources.
- Real physical request results, binary baseline outputs, and success oracle evidence must be archived with hashes.
- If any scope cannot be run, report missing rather than substituting a unit test.
- Manuscript will incorporate only audited measured outcomes and retain unfavorable outcomes and limitations.
