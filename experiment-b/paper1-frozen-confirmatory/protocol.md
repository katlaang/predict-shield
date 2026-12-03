# Paper 1 frozen-detector prospective DVWA campaign (2026-11-29)
Status: registered before execution. This is a *new* test of the previously frozen DVWA-v3 detector, not a rerun of its test-set scores.

## Fixed primary questions
1. On independently judged successful attacks from four previously used *families* but newly specified payload variants, does the **frozen field-only component** outperform the **frozen four-component Fisher fusion** in detection at the existing frozen thresholds?
2. How much do legitimate but unfamiliar inputs raise the benign alert rate in each detector?
3. Do adding host and response evidence or the forest provide incremental detection relative to field-only request novelty?

## Frozen requirements
- Branch: research/paper1-frozen-v3-confirmatory-20261129.
- Original source: experiment-b/dvwa-correlation-v3/model_v3.py, experiment-b/dvwa-correlation/lab.py and detector.py; never modify in this campaign.
- Freeze SHA-256: 7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a.
- Frozen thresholds: read only from the verified original model.
- DVWA source pinned by original laboratory code to 502ac150ce37c20ca6e04cab7c5ca959f315f2d0, bound to 127.0.0.1.
- 3 fresh, separately reset laboratory sessions; seeds [2026112901,2026112902,2026112903]; each contains 200 familiar legitimate, 200 unfamiliar legitimate and 160 attack attempts (40 per family).
- Original four families: SQL injection (lookup), command injection, local file inclusion and SQL injection (login). This is **not** an unseen attack-family experiment.
- Candidate variant strings and drift rules reside in campaign.py, committed before execution. Do not change them after observing scores.
- Attack success must be established independently with the original response/canary oracle, not the detector's scores or labels.
- Keep both failed attack attempts and successful attempts in the report, separately. Do not count failed attack attempts as detector misses.
- Primary comparisons: per-session differences in success detection and two benign alert cohorts; no pooled request-level statistical superiority or inferential p-value. Every session result must be disclosed.
- Abalations: full fusion, request-only, fusion without forest, host-only, response-only and forest-only, all at pre-frozen thresholds.
- No changing model, threshold, payloads, seeds or scoring after observing outcomes. A failed harness/invalid provenance is a void run, documented explicitly, not a successful test.
- Report checks of asset binding and exact source hashes, eligibility, counts, confirmed success rates, missed verified attacks, and benign false alarms (synthetic benign by construction).
- Each session is not an independent real-world application. Results do not demonstrate deployment effectiveness, detection of new attack families, or a population-level false-positive rate.

## Safe scope
All requests target disposable DVWA inside a GitHub-hosted CI runner via loopback. Database is disposable; canary listens on loopback. No external target scanning, third-party probing, or real user data.

## Results
None at registration. CI may generate data after this protocol is committed.