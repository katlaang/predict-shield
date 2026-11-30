# MEASURED: Experiment B AUTH-2, legitimate user authentication alert burden

**Successful physical run:** [GitHub Actions #46444566353](https://github.com/katlaang/predict-shield/actions/runs/46444566353). GitHub artifact ID `15391282426`, ZIP SHA256 `477fe298b396695be99ed06a19c97ddd462663b7cde84dd431072e146c47ea03`.

## Preregistration and setup corrections

Original `auth_protocol_v1.md` used a supposed seeded `demo@juice-sh.op` account that returned HTTP 401 at the control app. Run #46443324252 and diagnostic rerun #46443761935 failed before legitimate scoring. Those runs remain **invalid setup attempts** and are NOT hidden or counted in the research denominators.

The explicit amended `auth_protocol_v2.md` uses a published seeded admin account instead; the first amended run #46444212402 failed because the harness incorrectly assumed that a normal HTTP 401 login response must be JSON. The subsequent fix allowed plain-text 401 bodies **only if no auth token was returned**. There was no model retraining, threshold selection, request category relabeling or removal of a false alert.

## Actual experimental exposure

- Two isolated OWASP Juice Shop v19.2.1 replicas, fresh from original image each session, native CRS On against control and CRS DetectionOnly + frozen AI request novelty shadow against experiment.
- Original frozen Juice Shop v3.1 model hash `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`. No adaptation.
- Four fresh sessions × (four published seeded successful logins + four ordinary failed login attempts + one valid product search) = **36 paired legitimate actions, 72 actual physical HTTP requests**.
- The experimental response independently verified each expected successful login by matching `authentication.umail` plus presence of a token; it verified failed login by HTTP 401 without a returned token. The control CRS did not block any of these actions.
- Source is the published OWASP Juice Shop seeded user fixtures, not real-world authentication logs. All credentials are public lab fixture values.
- 17 unit tests passed. Each of four session ledgers had **18 events**, exact SHA-256 hash chains independently recalculated. All **36 canonical request hash pairs matched**. Original JSONL and audit logs retained in the artifact.

## Actual measured results

| Cohort | Native CRS actual blocks | Frozen AI request-novelty shadow alerts | Native libinjection shadow alerts | Counterfactual hybrid CRS OR AI |
|---|---:|---:|---:|---:|
| 16 legitimate successful logins | 0 | **16** | 0 | **16** |
| 16 routine unsuccessful user logins | 0 | **16** | 0 | **16** |
| 4 legitimate searches | 0 | 0 | 0 | 0 |
| **All 36 legitimate actions** | **0** | **32** | **0** | **32** |

The frozen AI's alert burden on registered legitimate authentication was **32/32 = 100%**. Across the wider but authentication-heavy test cohort, it was **32/36 = 88.9%**. The observed CRS block count was **0/36**. Wilson 95% descriptive bounds for AI 32/36: **[0.7469, 0.9559]**, while CRS 0/36: **[0, 0.0964]**. The confidence intervals treat correlated repeated requests as independent and cannot be used for population-level claims.

## Scientific interpretation

**Unfavorable for the current AI.** The prior registered [SQL-injection comparison #46370581440](https://github.com/katlaang/predict-shield/actions/runs/46370581440) found 4/4 confirmed SQLi detections by both CRS and frozen AI, and 0/56 benign search alerts. This new fixed benign-authentication study shows the frozen AI also flags **every successful and unsuccessful normal login**. Thus, the earlier narrow benign denominator cannot support a general application false-positive claim. The counterfactual hybrid adds no value without substantial false-alert costs in this authentication cohort.

This does NOT demonstrate that every failed login in a real system is benign. The negative credentials are known routine user actions in this **registered** isolated lab. Do not claim extrapolation to production, zero-day detection, safe adaptation, or independent application generalization.

## Next tests

1. Zero-shot external-application command injection and BOLA with equivalent CRS baseline, preserving all legitimate owner/navigation alerts.
2. Train and freeze any revised application-aware AI profile solely on independent development data; compare prospectively on NEW heldout sessions, no tuning on these AUTH-2 cases.
3. Require measured added verified exploit detections beyond CRS at controlled benign alert burden before making superiority claims.
