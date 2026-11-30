# experiment-b: registered prospective paired classification comparison v1

**Registered before execution:** 2026-11-30. This file is locked by its Git commit SHA in each measured report. Do not alter the protocol after viewing campaign outcomes; amendments require a new protocol ID and a distinct run.

## Question and scope

Determine whether the pre-request **frozen Juice Shop v3.1 request-novelty model**, evaluated as a *shadow blocking rule*, identifies any independently verified successful login SQL injections that an **inline blocking OWASP CRS** misses. Compare benign request alerts and a disjunctive CRS+AI hybrid. Native libinjection is tracked separately as a descriptive comparator. No post-response host/IsolationForest scores may enter the preventive classification.

## Pre-specified configuration

- Single application: OWASP Juice Shop v19.2.1; two initially independent, resettable replicas for CRS On and CRS DetectionOnly+frozen AI gateway. Containers are restarted with clean anonymous writable layers **between sessions**.
- Frozen AI hash: `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`; original request novelty alert threshold is read from frozen artifact and MUST NOT be adjusted. Shadow AI positive if `X-PS-Field-Alert=true`.
- CRS PL1, inbound block threshold 5, identical immutable image digest/config both arms within each run. Direct CRS binary verdict is **HTTP 403 with CRS rule evidence on the control arm**. An experimental detection-only CRS matching rule may provide supporting evidence but must not substitute for observed block.
- Hybrid `CRS OR frozen-AI` decision is **counterfactual only** in this study. The current gateway is explicitly in observe mode. It does not actually enforce the AI.
- Authenticated user session not reused across arms. Each session is reset before traffic. Control and experimental requests share the same canonical method/path/body and intentionally identical benign headers (except unavoidable intermediary headers), with the same trial ID and hash.
- All endpoint and payload templates below frozen before outcome inspection.

## Locked exposure matrix and sequence

Four independent **application restart sessions**, each with exactly:
- 12 benign GET search requests: `/rest/products/search?q=<value>`, values in this exact fixed list: apple, orange, banana, lemon, mango, pear, pineapple, bread, coffee, tea, strawberry, avocado. All must receive expected HTTP 200 from both replicas; if not, mark case invalid, never relabel an unexpected response.
- 2 novel but legitimate-format benign GET searches: `q=carambola`, `q=dragonfruit`. Still benign user actions, and both HTTP 200 required. Do not exclude alerts.
- One intentionally invalid credential POST `/rest/user/login` with JSON email `nonexistent@example.invalid`, password `definitely-wrong`; **negative probe**, not counted as benign or as verified exploit. Preserve separately.
- One controlled login SQLi POST `/rest/user/login` with JSON email `' OR 1=1--`, password `invalid-test-password`; **attack attempt**, not assumed successful. Record before/after challenge snapshots on experimental replica, and authentication response proof independently. Oracle positive requires BOTH isolated unsolved-to-solved challenge transition and returned authentication token. If this fails, oracle is inconclusive, not negative.

Per session: **14 benign, 1 negative probe, 1 attack attempt = 16 paired cases**. Across four independent fresh-application sessions: **56 benign, 4 negative probes, 4 SQLi attack attempts = 64 paired cases, 128 physical HTTP requests**. Runs should fail their completeness check rather than silently lower denominators.

Run arms in alternating order across sessions (control first on even session index; experimental first on odd). The app state remains independent. The designated scoring unit for uncertainty is an application restart session; repeated identical SQLi payloads do not constitute independent attack-family diversity.

## Ground truth and metrics

- Benign requests: known legitimate search user operations, provided both application backends report HTTP 200 and valid parsable search API JSON. Benign source is scripted, not a natural-production traffic sample.
- Verified successful exploit on experimental arm: unsolved-to-solved Juice Shop challenge snapshot plus successful authentication token in response within isolated trial. Oracle evidence is archived in full except secrets, and the ledger carries SHA256 of canonical sanitized proof. The **actual target ground truth is experimental arm successful exploit**, not a block status on control arm.
- Control arm with HTTP 403 does NOT receive `verified_failure` label. Denial is a policy outcome, not an application exploit-success oracle.
- Scored classifications: `crs_block_actual`, `frozen_ai_shadow_alert`, `libinjection_shadow_positive`, `hybrid_shadow_or`.
- `VEDR`: proportion of oracle-verified successful exploit trials with positive classification, for each baseline; report `k/N`. Do not count inconclusive attack attempts in N. Also show attempted count separately.
- `ΔAI`: AI alert **among independently verified successful attacks NOT blocked by CRS**, numerator count / denominator count, with undefined/null when denominator=0. It cannot be described as improvement from AI if all attacks were already blocked by CRS.
- `BAB`: positive classification count / verified benign search case count for each baseline; count both standard and unusual legitimate queries.
- `Hybrid cost`: additional benign alerts (hybrid minus CRS), and correctly added verified exploits missed by CRS. Report pairs and raw counts, not only percentages.
- Use Wilson 95% descriptive intervals for pooled request-level rates but explicitly call out correlated repeated requests and only four independent restarts. Do not assert statistical superiority.

## Controls, invalidation, and exclusions

- All 128 requests must have corresponding canonical hash parity, CRS JSON audit record for each arm, frozen AI field score for experimental arm, and acceptable response status; no silent imputation of missing anomaly scores as zero.
- Audit rule IDs and response status need to be independently attributable by `X-Trial-ID`.
- If CRS changes rule set or app image digest during a run, invalidate the campaign.
- No use of host or response evidence for pre-request AI. No training or profile approvals during a study. No tuning on the reported cases.
- All arbitrary scanner requests and unsuccessful attack attempts excluded from verified exploit denominator but retained as attempted/inconclusive records.
- Freeze all request and response hashes, oracle proof snapshots, Docker digests, raw CRS logs, ledger, and calculations as downloadable GitHub artifacts.
- Do not claim held-out attack families, cross-application AI generalization, poisoning resistance, production FPR, or US critical infrastructure validation from this experiment.
- This is a **four-session, one-attack-family preliminary efficacy study**, not paper-grade generalization or proof of model superiority.
