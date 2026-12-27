# MEASURED: Paper 1 frozen-v3 DVWA physical campaign (29 November 2026)

**Status:** Completed in GitHub Actions run [46236690153](https://github.com/katlaang/predict-shield/actions/runs/46236690153), conclusion **success**. Workflow artifact ID **15300382588**, archive SHA-256 `6e0c18cf047fab2e150bf7de4c85e5a5fb8cbae666e67f2bb16a9d0cb9698d6a`. The actual artifact contains `report.json`, three `summary-*.json` and three `rows-*.jsonl`. Full raw row counts, oracle-success flags and detector alerts were independently re-tallied against the report. All 1,680 rows matched the recorded summaries, and each request was physically sent to the pinned, isolated DVWA laboratory.

## Provenance and design
- Protocol committed at `145484318ecf5a819c982dc2230736778b47de69` **before** code and workflow execution; campaign code committed at `a50681e3843792bd619b7989464ccca8aab6a09a`, workflow at `ad53cf7f6fa1a6a46e93235048ed5c1b835fed52`.
- Run uses unmodified `experiment-b/dvwa-correlation-v3/model_v3.py`, original runtime and original frozen `model.pkl` verified against `freeze_sha256=7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a`.
- Three fresh, separately initialized DVWA sessions; seeds `2026112901`, `2026112902`, `2026112903`.
- Each session: 200 familiar synthetic benign inputs; 100 unfamiliar but valid value strings; 100 original benign requests with a synthetic extra `ui_locale` parameter ignored by DVWA; 40 attempted attacks in each of four previously tested families (160 attempts). Repeated payload patterns across sessions are **not independent attack-family replication**.
- Oracle: original independent response and loopback canary outcome checks, not model labels.
- No new model training, threshold selection or post-test tuning.

## Measured outcomes (all three sessions)
| Condition or outcome | Frozen full four-way fusion | Frozen request novelty only | Denominator |
|---|---:|---:|---:|
| Verified successful attacks detected | **450** | **450** | **450 verified successes** |
| Familiar benign alerts | **35 (5.83%)** | **0 (0%)** | 600 |
| Unfamiliar legitimate value alerts | **230 (76.67%)** | **230 (76.67%)** | 300 |
| New ignored query-parameter benign alerts | **300 (100%)** | **300 (100%)** | 300 |
| Total benign alerts | **565 (47.08%)** | **530 (44.17%)** | 1,200 |

Attack attempts: 480; independently oracle-confirmed successes: 450; unsuccessful attempts: 30 (all in login-SQLi family). The 30 unsuccessful attack attempts are **excluded** from success-detection denominators but retained in raw records.

Per-session familiar benign alerts for fusion were **12/200**, **13/200**, **10/200**. Field-only had **0/200** in every session. Under all attack conditions, both full and field-only detected every oracle-confirmed successful attempt. No statistical superiority is claimed because sessions reuse one application, fixed model and a small, intentionally chosen payload set.

## Ablations
- Three-component fusion without isolation forest: 450/450 verified attacks, 0/600 familiar benign alerts; 230/300 unfamiliar values; 300/300 ignored-parameter benign alerts.
- Host novelty alone: 210/450 verified attacks; 0/1,200 benign alerts (120 command injection + 90 local file inclusion).
- Response shift alone: 120/450 verified attacks; 0/1,200 benign alerts (SQL lookup).
- Isolation forest alone: 120/450 verified attacks; 32/600 familiar benign alerts; zero in other benign cohorts.

## Interpretation and boundaries
This is a **real fresh physical campaign**, using the **genuine frozen Paper 1 detector** and independently measured responses. The full model still supplied no incremental detected successes over field-only in this campaign. The forest increased alerts among familiar synthetic benign traffic. Both detectors reacted strongly to an intentionally unfamiliar benign value set and to an extra benign parameter.

The results **do not** establish unseen attack-family detection, real-world production false-positive rates, superiority over OWASP CRS, or transfer to new applications. Several families reuse previously known attack structures and each session uses the same candidate patterns, so the 450 cases must not be presented as 450 independent attack families or independent model generalization trials. The extra query parameter is ignored by the application, **not an observed software release**. All benign cohorts are synthetic and their alert-rate estimates are specific to this intentionally stressed workload.

**Paper consequence:** report this separately from the earlier registered DVWA v3 test; do not pool denominators. It provides additional evidence of operational drift vulnerability and no demonstrated value from the extra model branches. Do not rewrite the manuscript to claim improved AI sensitivity.
