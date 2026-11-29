# MEASURED: Paper 1 benign-profile adaptation physical evaluation (29 November 2026)

**Run:** [GitHub Actions #46237960216](https://github.com/katlaang/predict-shield/actions/runs/46237960216), completed **success**.

**Raw artifact:** ID `15300404963`, SHA-256 `8f6db8ecb74723fb2effb3f55c00e725b65ca4913e5edee0778e49bce77bb17c`. Contains `candidate.json`, `report.json`, 2 per-session summaries and 2 sets of per-request alert records. Artifact rows and oracle-confirmed outcomes were retallied against the summaries: **both 560-request sessions matched all recorded detector and cohort counts**.

## Design and provenance

- This is an **exploratory follow-up** designed after the earlier confirmed failure of the original detector under benign input drift, **not** an independent blind confirmatory experiment.
- Registration/protocol committed in advance of candidate code and workflow; the baseline frozen model and code were not changed.
- The baseline was checked against frozen SHA-256 `7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a`.
- The candidate added trusted benign field formats and an approved `ui_locale` parameter, then recalibrated a **three-component** fusion (request novelty + host + response) from 800 physical benign development requests, after 400 physical benign profile-development requests. No attacks were used in development.
- Two *new* DVWA physical test sessions, seeds `2026112941` and `2026112942`, 560 requests each: 200 familiar benign, 100 unfamiliar-but-valid-name values (drawn from the **same specified list of approved formats used in development**), 100 benign requests with the known optional parameter, 160 attack attempts in the **same four previously evaluated attack families** per session.
- Attack successes judged by response/canary oracle, not model score.

## Results

| Result | Original four-way fusion | Original field-only | Adapted three-way fusion |
|---|---:|---:|---:|
| Independently verified successful attacks detected | **238/238** | **238/238** | **238/238** |
| Familiar benign alerts | 22/400 | 0/400 | **0/400** |
| Novel value benign alerts | 153/200 | 153/200 | **0/200** |
| Approved optional-parameter benign alerts | 200/200 | 200/200 | **0/200** |
| Total benign alerts | **375/800 (46.875%)** | **353/800 (44.125%)** | **0/800 (0%)** |

There were 320 attack attempts; **238** successes verified by the independent oracle, and **82** attempts without verified success. Unsuccessful attempts remain in request records but are not part of confirmed-success detection denominators.

- Session `2026112941`: 120/120 verified attacks detected by all models; original full fusion 187/400 benign alerts; original field-only 176/400; candidate 0/400.
- Session `2026112942`: 118/118 verified attacks detected by all models; original full fusion 188/400 benign alerts; original field-only 177/400; candidate 0/400.
- All 2,320 physical requests across development and evaluation were executed on separately instantiated disposable DVWA laboratory sessions. This is not 2,320 independent field observations.

## Scientific interpretation

The candidate eliminated alerts in **the specific synthetic benign cohorts anticipated in development**, with no reduction in **verified-success detection** on the tested attack attempts. This is a favorable, directly measured *coverage-adaptation* result. It does **not** show the model will handle *new, unanticipated* legitimate input varieties. Development and test share the same name list, locale families, and formerly known attack mechanisms. The intervention can therefore be viewed as a limited, approved whitelist-like feature coverage expansion, not general benign drift adaptation or autonomous learning of safety.

Only **two sessions on one application** were evaluated. No untested application, external attack family, production false-positive rate, or superiority over OWASP CRS is established. A zero observed alert count on 800 deliberately constructed benign examples does not prove a zero real-world false-positive rate.

The raw data support the claim of reduced alerts on anticipated benign input patterns **without measured loss of detection on these known laboratory attacks only**. The original adverse result remains valid and must not be overwritten or pooled with this follow-up. More demanding out-of-distribution tests are required before using this as the paper's principal generalization result.

## Reproducibility

- Experimental source: `experiment-b/paper1-benign-adaptation/campaign.py`.
- Local Docker Desktop setup: `experiment-b/paper1-benign-adaptation/{Dockerfile,compose.local.yml,run-local.sh,README-LOCAL.md}`.
- The generated candidate is identified by SHA-256 `bf918402d9297ad30ab3524d5277dd6787216ea3f2c15b9735d458f7c436e031`.
- `report.json` SHA-256 `dc44fe586c3c723e86211f3ae17751efb4dc7912689037f5edf1864fc15963b5`.
