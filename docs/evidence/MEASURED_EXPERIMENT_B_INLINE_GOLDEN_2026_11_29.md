# MEASURED: Experiment B inline golden-trial laboratory, 2026-11-29

**Result:** GitHub Actions [#46308892884](https://github.com/katlaang/predict-shield/actions/runs/46308892884) **completed successfully**. This is a physically executed integration smoke on isolated self-hosted OWASP Juice Shop 19.2.1, **not** a statistically meaningful attack-detection experiment.

## Provenance
- GitHub artifact `15328508751`, archive SHA256 `a7fe5db0104c6b13b6a036e9a42181e0747ccc1a40bc21aa4eed7d865996e652`.
- Pinned at runtime, then used by both equivalent arms: Juice Shop `bkimminich/juice-shop@sha256:b3450d951d98b607805b21a4b9b4da7451b334c804ad93a79fcee490b3a7c5ad`.
- CRS `owasp/modsecurity-crs@sha256:74f1f18c20d3d3bdf968db8a957ac798c9c24d15144751ae12d4c0e9b9270d9f`, measured CRS version 4.31.0, configuration PL1 and inbound block threshold 5.
- Verified frozen Juice Shop **request-only** PREDICT-SHIELD model freeze `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`. The full four-component model was **not** used; this is not a test of the complete AI system.
- Ledger had four immutable rows, chain verified: head SHA256 `e22326fa0c7067ad6b093c04631cf3bf1a389b0160fb185f4d8c2c92ca883a0c`.
- Exported JSONL SHA256 `335dead50d9476ed29e51da6e9a4a9f3b4836601d5715e81fba7cd9c9046ea6f`.
- Separate per-trial CRS transaction evidence in `crs-control.json` and `crs-experimental.json`, joined by `X-Trial-ID`.
- `oracle-proofs.jsonl` stores before/after challenge snapshots and SHA256 of returned authentication token, **not the raw token**. SHA256 of each canonical proof was recalculated and verified to match the ledger's independent-oracle evidence digest.

## Golden trial: two paired requests

| Trial | Control native CRS On | Experimental CRS DetectionOnly + frozen field model |
|---|---|---|
| Benign GET /rest/products/search?q=apple | HTTP 200, CRS rules [], score unavailable/not triggered | HTTP 200, CRS rules [], request novelty 0.0, score unavailable/not triggered |
| Controlled login-injection POST /rest/user/login | HTTP **403**, CRS **5.0**, rules **942100**, **949110** | HTTP **200**, CRS **5.0**, same rules, request novelty **9.700439718141093**; independently recorded challenge transition plus authentication response |

Both arms had **identical canonical request SHA256** within each trial:
- benign `012fc9e4af2199f078f850566f77bb3b9db9dcf24260c9f0f7b9fcfaa22840a3`;
- controlled login attempt `339bce45365bf41ba1cc52c095d9651718b0fe28135b1b6861c663166f401447`.

Oracle status: experimental login `verified_success` (isolated challenge transition plus authentication token evidence); control login `inconclusive` (blocked by CRS, but no independent exploit-effect proof). Benign requests `not_applicable`.

## Honest limitations
1. Only two deterministic trial cases, not population-level evidence. We cannot calculate meaningful VEDR, FPR or incremental AI benefit.
2. Application replicas are fresh and isolated but no full session-state equivalence or reset-per-trial validation is in place for diverse workflows.
3. The gateway reports request-only novelty. It does not run the full fused host/response/IsolationForest model or perform adaptive drift updates.
4. For requests below the rule threshold, a **numeric CRS anomaly score is unavailable in audit**; treat it as null, not zero. The login total is directly present in `949110` audit message.
5. The CI first passed in run 46308520271, followed by corrections for mismatched Host headers, audit score extraction and a proof artifact. Several intermediate commits failed due to Python syntax errors in correction edits; they did not change the frozen detector or benchmark outcomes.
6. This is an internal application challenge/oracle with response evidence, not a separate external validator. The exact attribution assumes isolated single-request trial windows. The proof can be reproduced within this lab but is not a comprehensive general exploit-verification method.
7. OCI digests are resolved from published version tags **at the start of each run**; the exact digest is recorded and used thereafter, rather than declared as a preregistered constant before any future run.

## Next work
- Add full AI fusion with controlled host/response telemetry and independent scoring without data leakage.
- Add libinjection and a policy verdict layer with enforced/observed decisions.
- Expand independent oracle cases to VulnerableApp and crAPI and implement controlled replay/reset.
- Run a preregistered paired attack/benign campaign with larger independent application and attack-family holdouts.
- Separate adaptive benign drift and slow-poisoning trials with signed profile-promotion policies.

**Do not merge the lab integration counts into Paper 1 detector-effectiveness denominators.**
