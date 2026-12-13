# Registered context-aware model development protocol CTX-0 (2026-12-02)

**Registration point:** Commit containing this document must precede implementation runs. This is a limited **engineering feasibility study**, not an efficacy claim or an independent live-attack confirmation.

## Scientific question
Can a separate, trainable, context-aware anomaly model be implemented without access to exploit-outcome labels at decision time, without training on any prior Experiment B test examples, and with honest abstention where trustworthy context is missing?

Prior measured results remain held-out historical **diagnostic evidence**, and must not be loaded as training, calibration or model-selection inputs:
- AUTH-2: frozen request model alerted 32/36 legitimate actions.
- VA-CMDI-1: frozen request model alerted 12/12 legitimate actions while CRS blocked 3/3 verified exploits.
- CRAPI-BOLA-1: frozen request score was 10.0 for both 2 verified unauthorized and 2 legitimate owner requests.

## Independent development and holdout plan
- Generate **separate, self-contained simulated workflow histories** from abstract fictional user/resource IDs; do not use crAPI seeded identities, real location records, test request hashes, observed results or original frozen model scores.
- Development identities: `dev-u00` through `dev-u07`, each with 2 unique fictional resources; 12 ordered legitimate visits per identity, 96 records total.
- Calibration identities: `cal-u00` through `cal-u03`, 2 resources per identity, 12 legitimate visits each, 48 records total, no identity overlap with development.
- Prospective synthetic test identities: `test-u00` through `test-u03`, 2 resources per identity, 12 legitimate visits each plus 2 unauthorized probe interactions per identity. 48 legitimate and 8 unauthorized synthetic records.
- All identities and resources disjoint across splits. Test samples are not used to set thresholds or train.
- These are **synthetic behavior labels**, not externally verified exploits. Test unauthorized intent cannot be counted in VEDR or ΔAI.
- Every record must include `role`, `method`, `endpoint_family`, `time_delta_s`, `known_session`, `known_resource_from_prior_authorized_history`, `prior_success_rate`, `resource_access_frequency`, and a separate declared `is_synthetic_probe` label that must NEVER enter predictor feature vector.
- `known_resource_from_prior_authorized_history` is derived strictly from authorized *past* events (not a live target's post-request effect, not oracle feedback). It may be unavailable for unseen users and then model **abstains**. This is an anomaly feature, **not authoritative ownership or access permission**; application-level authorization must be enforced independently.
- Pre-register an IsolationForest-based unsupervised anomaly model with `n_estimators=100`, `contamination=auto`, `random_state=20261202`. Input feature set is fixed before scoring. One-hot category mappings and normalizers fit **only development**. Threshold is 95th percentile of calibration negative anomaly scores; no synthetic probe access during calibration.
- Compare trivial frozen-context feature extractor (input completeness), trained context score, and authoritative policy baseline requiring known authorization. Do not call policy baseline an AI result. Assess false alerts on 48 synthetic legitimate holdout cases and anomaly alert rates on 8 synthetic probes as **simulation**; do not claim trained model superiority.
- Predefined safety policy: `known_session=false` or missing trusted prior authorization history -> `abstain_and_review`. A model anomaly score alone NEVER triggers an automatic block, profile promotion, or authorization grant.
- Hash data splits and model artifact; assert disjoint identities, no test labels in features, and no training/calibration samples from prior experiments.
- Mandatory negative/poisoning tests: untrusted `X-Forwarded-For`, `X-Resource-Owner`, etc. cannot populate trusted features; input missing previous trusted state -> abstain. Never infer ownership directly from an unauthenticated request parameter.
- No external live-app detection claims until a **new separate preregistered** crAPI/VulnerableApp campaign uses legitimate owner/nonowner ground truth and compares context AI versus CRS and independent deterministic authorization rules at a fixed benign-alert budget.

## Reporting
Output model SHA256, development/calibration/holdout counts, benign false alerts k/48, synthetic probe alerts k/8, abstentions, and exact provenance. Keep simulation rates separate from actual verified exploits and label them *synthetic only*. No tuning after seeing synthetic test results.
