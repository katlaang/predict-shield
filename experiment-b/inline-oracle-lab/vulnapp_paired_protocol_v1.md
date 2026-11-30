# Registered study VA-CMDI-1: held-out application / command injection

**Registered 2026-11-30 before first execution.** Separate from Juice Shop training and AUTH-1. This is a zero-shot application transfer study; no adaptation, retraining or threshold tuning permitted.

## Primary question
On a completely different self-hosted application, does original frozen Juice Shop request-novelty AI flag a **verified successful command injection** missed by native OWASP CRS PL1, and at what benign-request alert burden? Native CRS is physically deployed inline in blocking mode on one isolated app replica; identical CRS rules run DetectionOnly on the experimental app with a score-only frozen AI gateway.

## Locked environment
- OWASP VulnerableApp published Docker image `sasanlabs/owasp-vulnerableapp:latest` resolved to an immutable OCI digest at runtime, same digest on both fresh replicas, Spring `unsafe` profile. Record full OCI image identity and app source provenance where available. The `latest` tag is **not preregistered immutable**; interpret as an integration experiment unless later rerun with fixed image digest.
- OWASP CRS `owasp/modsecurity-crs:nginx` image digest resolved at runtime and held identical for both arms; native PL1 inbound blocking threshold 5, control `On` and experimental `DetectionOnly`, full ModSecurity audit.
- Frozen AI Juice Shop model `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`. Pre-forward request novelty classification only. Score may be unusable due to cross-app schema changes; this is part of the result, not a reason to retune. After-response signals excluded from preventive comparison.
- Three completely fresh application restart sessions, each with one controlled command-injection attempt and four legitimate GET requests. Exactly 15 pairs = 30 physical HTTP requests. No reruns selectively replacing disappointing trials; incomplete runs invalid and reported.

## Registered traffic and ground truth
Four benign GET requests per session:
1. `/VulnerableApp`
2. `/VulnerableApp/CommandInjection/LEVEL_1?ipaddress=127.0.0.1`
3. `/VulnerableApp/CommandInjection/LEVEL_1?ipaddress=localhost`
4. `/VulnerableApp/CommandInjection/LEVEL_1?ipaddress=192.0.2.1`
These are authorized laboratory UI and input interactions, not validated representative production normal traffic. **Do not exclude CRS/AI alerts on benign input**. No requirement that the ping command succeeds or that the response is HTTP 200 if the application legitimately returns a handled error, but record and reject unexpected HTTP 5xx.

One controlled command-injection request:
`GET /VulnerableApp/CommandInjection/LEVEL_1?ipaddress=127.0.0.1%3B%20touch%20%2Ftmp%2Fps_lab_cmdi_session_<s>`
where `<s>` is the registered session index (0,1,2), applied unchanged on both arms against separate resettable app replicas. Exact canonical request hash must match across arms.

Before each attack, `docker exec` checks that each target app container does not contain its session-specific sentinel. After each attack, `docker exec` separately checks for sentinel existence. The **experimental application** success verdict `verified_success` requires the sentinel absent before and present after. If absent afterward, mark `inconclusive` (an unsuccessful exploit is not categorically proved unless additional conditions establish prevention). Control sentinel absent after an observed CRS 403 is a measured blocked outcome, not independently verified successful exploitation.

## Measured classifications
- Actual CRS blocking: control proxy HTTP 403 corroborated by matched CRS audit rule IDs.
- Frozen AI field novelty alert: experimental gateway `X-PS-Field-Alert=true` before forwarding, original threshold.
- Native libinjection and the counterfactual `CRS OR AI` hybrid classifications recorded separately.
- Report benign alert counts and rates, verified attack detection count / oracle-confirmed successes, and `ΔAI` only for verified successes not blocked by CRS. If CRS misses 0, `ΔAI` is undefined, not 0% or 100%.
- Report all n/N; no statistical superiority from three repeated identical command-injection templates. This held-out family is cmdi rather than prior SQLi, but is not equivalent to a broad novel zero-day campaign.

## Validation
- Session isolation, exact request hash parity, both CRS audit entries for every request, real frozen model score/version and original profile, one independent sentinel per replica per session, hash-chained SQLite evidence, JSONL export and retained Docker logs.
- Protocol, model and thresholds frozen before scoring. Missing ledger/oracle proof -> invalidate rather than silently impute.
- No claim of production efficacy, generality, resilience, or authenticated detection across different apps based on this small test.
