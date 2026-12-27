# Actual OWASP Juice Shop release comparison, 2026-11-29

**Physically executed:** [GitHub Actions #46311657485](https://github.com/katlaang/predict-shield/actions/runs/46311657485), SUCCESS.
Artifact ID `15329983686`, SHA-256 `fe184c90c71232014d66e0df2bf991a9c31a8c108a2bcec81ada81731d9ffe67`.

Compared two officially released versions (`v19.2.1` and `v20.0.0`), each started in a fresh local Docker container. Each image was pulled by the published version tag and resolved to its concrete registry digest before starting the application. The digests, server logs, and 12 actual HTTP response records are archived.

Exactly **one of six** exercised endpoints had a detected response JSON schema difference:
- Endpoint: `GET /api/Challenges/`.
- Version 20.0.0 newly included `data[].ChallengeDependencies` compared with version 19.2.1 in the inspected responses.
- Both endpoint responses returned HTTP 200.
- Other five tested endpoints had no detected response-key additions, removals, or status changes under this deliberately limited surface comparison.

**Interpretation:** This is evidence of an actual application response-schema difference across two published versions. It does **not** prove that the trained behavioral detector experiences benign drift, that the difference affects request input fields, or that adaptation restores operational performance. No model was trained or updated on this release comparison. The signed-profile smoke test in the separate inline laboratory used an explicitly *simulated* release contract, not this measured application delta.

Further work required: prospectively register input/schema changes and multi-user journeys, capture authentic release-specific benign interaction streams, compare frozen and candidate models, and validate signed promotion with independent holdout and attack-preservation checks.
