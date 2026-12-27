# CTX-1 prospective live context-aware detection protocol (registration candidate, 2026-12-13)

**Status: protocol only. NO new attacks, training, validation, scored trials or effectiveness measurements have been executed under CTX-1.** This document records intended methods before data collection or live scoring. It does not retrospectively preregister earlier CTX-0, AUTH-2, CRAPI-BOLA-1 or VA-CMDI-1 runs. Before any scored run, commit a separate immutable registration lock with the exact code, models, test manifest, thresholds and image digests; this document alone is not such a lock.

## Question and decision boundary

Can a **new** context-aware anomaly detector identify independently verified unauthorized actions missed by a fixed CRS baseline **at no greater legitimate-workflow analyst alert burden**, using only authenticated pre-request features? Compare separately with a deterministic authorization baseline. This is an AI detection evaluation, not a claim that anomalies grant or deny access.

Primary estimand: incremental fraction of independently verified successful unauthorized actions flagged by CTX-1 among such actions *not blocked/flagged by the locked CRS comparator*, conditional on CTX-1's adjudicated legitimate-request alert rate not exceeding the predeclared permissible budget. If the CRS-missed successful-action denominator is zero, report **undefined (0/0)**, not 0% or 100%. Report performance jointly with the actual benign alert count; a model flagging both owner and nonowner traffic is not credited with authorization discrimination.

## Separation of prior evidence

Previously scored AUTH-2, VA-CMDI-1, CRAPI-BOLA-1, CTX-0 (including its synthetic cases), Juice Shop, and Paper 1 heldouts are historical diagnostics only. Exclude their raw requests, seeded identities/resources, oracle results, thresholds and outcomes from model fitting, feature engineering choices that use their labels, calibration, and CTX-1 holdout construction. Keep a SHA256 exclusion ledger. If leakage cannot be ruled out, label the run exploratory and do not call it prospective.

## Laboratory and cohort

Use ONLY operator-owned local Docker test applications and authorized test identities. No public third-party target traffic. Register fixed application image digests, migrations/schema state, initialization scripts and environment, host architecture, trial IDs, deployment commits, CRS ruleset and paranoia level, and model code/artifact before opening holdout labels.

Define a **development** population of authenticated normal workflows and a **separate calibration** population. Use disjoint user identities, owner/resource groups, app instance resets and temporal windows, rather than random request rows. A third independent **holdout** population must be acquired or generated through a separately approved test plan after feature/threshold freeze, with predeclared legitimate owner reads, ordinary successful/failed logins, denied nonowner reads, and controlled authorization-vulnerable reads whose success is established by a separate app-state/response oracle. Include non-exploit probes and rejected attempts; never equate an attempted attack with exploit success. Enumerate counts and a minimum sample size through an approved statistical design **before** scored trials; no posthoc sample-size selection based on positive results. If enough independent groups cannot be obtained, call the experiment a feasibility pilot.

## Trust and prevention of hindsight leakage

Pre-request input may include verified session subject and role, authoritative resource relationship where a trusted source exists, request method and route template, operation type, signed prior-event history, and release identifier. It must not include post-response status, oracle verdict, future events, attack label, CRS verdict, or client-supplied purported ownership headers. Signed claims require pinned issuer/audience/purpose/key, clock bounds, and a persistent, scoped replay-nonce check; otherwise abstain. A signature does NOT prove that ownership claims are true: verify issuer's authority separately. Missing history, mismatched ownership authority, stale claims or unavailable verifier => `abstain_and_review`, counted independently, never silently normal.

For this protocol **the application ACL remains on** for any legitimate protected deployment. To causally evaluate successful BOLA in an intentionally vulnerable lab replica, isolate the replica and explicitly distinguish that security posture from policy-enforced replicas. Never disable authz on shared/public systems. Compare an ACL-enforced control as its own baseline; do not imply CRS is designed to enforce BOLA ownership.

## Prespecified comparators and outcomes

- **CRS**: pinned native ModSecurity/CRS verdicts and rule IDs, under the same original canonical requests and matched reset state.
- **Frozen historical request-only model**: unchanged model and threshold, score-only, no tuning.
- **CTX-1 contextual AI**: single frozen fitted artifact, feature schema, abstention policy, and threshold selected from development/calibration data alone, score-only.
- **Deterministic authorization policy**: separate authoritative owner/access decisions and actual protection outcomes; never call this an AI result.
- Optional hybrid OR logic must be a separate predeclared analysis and must account for all added benign alerts.

Primary outcomes per cluster: independently verified successful unauthorized accesses flagged, missed, and blocked; legitimate actions alerted/blocked; abstentions; signed-context integrity failures; end-to-end decision latency. Report TP/FP/FN/TN only when independently adjudicated labels exist. Record analyst alerts per 10,000 **adjudicated legitimate** requests (numerator and denominator), with uncertainty intervals reflecting identity/resource/session clustering, not naive repeated-request independence. For every failure, report attempted request, control/experimental result, direct oracle evidence, immutable model digest, source/app digest and exact trial ID. Preserve negative and indeterminate outcomes.

**Non-negotiable decision rule:** Claim an incremental AI benefit only if new CTX-1 flags additional independently verified successful attacks missed by CRS, *and* the legitimate alert burden is no worse than the locked permissible budget, on independent holdouts. A lower false-alert burden without additional catches may be a separately reported tradeoff, not proof of superior attack detection. If any comparator lacks equivalence or the oracle cannot independently verify success, no primary superiority claim.

## Trial isolation and safety

Generate trial IDs before dispatch and correlate native CRS audits, AI scores and oracle snapshots by these IDs, canonical request hashes and image digests. Ensure source of oracle does not consult the AI/CRS verdict. Restore application state between sessions and inspect reset success independently. Retain all failed and inconclusive runs, not only successful samples. Run normal and adversarial interactions only against self-hosted fixtures. Keep CTX-1 AI in shadow mode; no autonomous remediation.

## Before scored execution: hard registration gate

1. Commit and hash final CTX-1 protocol and every deviation, sample-size/cluster plan, partition manifest, exact model and threshold, signed claim trust roots, replay-cache implementation, comparator OCI digests and CRS configuration.
2. Prove dev/calibration/holdout identity/resource/time/source separation; test feature extraction against response/outcome leakage.
3. Demonstrate independent issuer authorization for ownership claims, replay rejection, expiration and fail-to-abstain tests.
4. Demonstrate exact paired request hashes and independent oracle interpretation on **unscored dry runs**.
5. Obtain an external, immutable timestamp for the scored registration bundle before any holdout labels or scores are inspected. Any change after this point is a dated deviation and requires fresh untouched holdouts for confirmatory claims.
6. Publish raw artifacts (subject to privacy scrubbing), cryptographic checksums, all denominator counts and missingness, negative results, and a reviewer reproduction procedure.

## Open blockers on registration date

No new independent authenticated live data cohort; no real-app verified signed-claim issuer; no proven nonce replay store; no finalized independent-group statistical size; no CTX-1 calibrated artifact or full paired execution. **All are open and none is implicitly completed by this protocol.**

Related: issue #231; draft PR #232 CTX-0; draft PR #230 CRAPI-BOLA-1; draft PR #229 VA-CMDI-1.
