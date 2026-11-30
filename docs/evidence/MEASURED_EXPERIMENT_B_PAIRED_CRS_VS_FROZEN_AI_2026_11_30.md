# MEASURED: Experiment B preregistered paired CRS vs frozen request-AI study

**Protocol locked before trial execution:** `experiment-b/inline-oracle-lab/paired_protocol_v1.md` registered at commit `e62fc46e7c47f4ae94c687be97a5e1bcff8997c1`, protocol SHA-256 `d6231d3861f45bf75916612286c945e2063ce761eb98842acc856f829627440f`.

**Physical experiment:** [GitHub Actions #46370581440](https://github.com/katlaang/predict-shield/actions/runs/46370581440), **SUCCESS**, 17 unit tests passed. Artifact ID `15353674595`; immutable GitHub artifact archive SHA-256 `5332439e91edc6d40e489bb33bda70adafc6b7e724dda5b638c458730acb0b1f`.

## Experiment configuration

- OWASP Juice Shop v19.2.1, actual OCI digest `bkimminich/juice-shop@sha256:b3450d951d98b607805b21a4b9b4da7451b334c804ad93a79fcee490b3a7c5ad`.
- OWASP CRS/ModSecurity actual OCI digest `owasp/modsecurity-crs@sha256:74f1f18c20d3d3bdf968db8a957ac798c9c24d15144751ae12d4c0e9b9270d9f`; CRS PL1 / inbound threshold 5. Control path CRS On, experimental path CRS DetectionOnly.
- Original verified frozen Juice Shop model `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`. Pre-request frozen **request-novelty component only** counted as AI. Experimental gateway remained observe-only; no profile updates or training.
- Four fresh application reset sessions. Arm request order alternated between sessions.
- Exactly 64 paired cases / **128 actual HTTP requests**: 56 scripted benign searches, four deliberately invalid-credential negative login probes, four controlled SQL injection login attempts (same payload repeated in fresh sessions).
- For each session: 16 paired cases, 32 append-only events. All four trial ledgers verified, all four paired-request hash sets matched, and the archived per-trial independent oracle proofs were checked by recomputing their canonical SHA-256 values.
- Each experimental login attack had a separate unsolved-to-solved challenge transition and authentication-token response proof; four `verified_success` outcomes. CRS-control HTTP 403 was **not mislabeled** as verified failure.

## Registered results

| Metric | Inline CRS actual block | Frozen AI shadow alert | libinjection shadow | CRS OR AI shadow hybrid |
|---|---:|---:|---:|---:|
| Verified successful login SQLi exploits identified | **4/4** | **4/4** | **4/4** | **4/4** |
| Scripted benign search alerts | **0/56** | **0/56** | **0/56** | **0/56** |
| Intentionally invalid credential negative probes flagged | **0/4** | **4/4** | **0/4** | **4/4** |

- **CRS-missed verified exploits:** **0/4**.
- **Incremental AI benefit over CRS:** `0 / 0`, rate **undefined (null)** because the denominator of CRS-missed independently verified exploit successes is zero. This cannot support a positive AI superiority claim.
- **Counterfactual hybrid's added verified exploit identifications:** **0**.
- **Counterfactual hybrid's additional benign *search* alerts:** **0**.
- **Counterfactual hybrid's additional negative-probe alerts:** **4/4** (all invalid-credential attempts). These probes are not registered as definitely benign, so they remain outside the benign rate, but illustrate an important operational alert burden concern.
- The descriptive Wilson 95% interval for 4/4 is approximately **[0.5101, 1]** and for 0/56 approximately **[0, 0.06419]**. These intervals treat requests as independent and **do not** correct for session dependence; the study has only four independent fresh application sessions, with a single repeated exploit template.

## Interpretation and evidentiary boundaries

**No demonstrated incremental AI detection.** Both the CRS baseline and the frozen request-novelty detector identified all four confirmed SQLi successes. The AI did flag four failed login probes that neither CRS nor libinjection flagged, even while its scripted search burden was zero. The negative probes must not be concealed by reporting only 0/56 scripted benign alerts.

This is a **single-target, one-attack-family preliminary efficacy experiment**, not held-out attack-family generalization, cross-application AI efficacy, production alert performance, or real critical infrastructure validation. The hybrid classification is derived from simultaneously recorded native CRS blocks and frozen model shadow alerts; it was **not physically enforced as a hybrid**. Post-response four-component fusion is excluded from preventive comparisons as registered. No new tuning was performed.

## Independently retained artifacts

Artifact includes: `comparison-results.json`, `protocol.sha256`, `registration-commit.txt`, `images.json`, four `paired.sqlite3` databases, four JSONL event exports, four per-session paired score reports, eight raw ModSecurity JSON audit files, per-arm challenge state and token-hash oracle proofs, and four Docker Compose logs.

Cross-check outside GitHub: all four 32-row evidence hash chains, all 64 canonical pair hashes and all eight independently hashed oracle proof records were recomputed from the downloaded artifact and matched.

## Next registered scientific challenge

To test incremental AI detection beyond CRS, use independently authorized and controlled applications with **at least two held-out attack families** and application-state oracles, preserve enough confirmed CRS misses to make `ΔAI` estimable, and evaluate legitimate authentication journeys as benign traffic. **Do not choose future attack cases after seeing AI's scores to ensure an AI win.** No statistical superiority claim from this four-session confirmation.
