# PREDICT-SHIELD public-data contextual detection: study protocol candidate

**Status (13 December 2026): data provenance verified and data partition fixed; no model trained, nothing scored.** No full authentication corpus has been acquired, no model has been trained, and no scored result or AI superiority claim is established. This study is NOT CTX-1, which evaluates authorized application-owner context and independently verified BOLA attacks.

## Sources and constraints

Primary: A. D. Kent, Comprehensive, Multi-Source Cyber-Security Events (2015), LANL, DOI 10.17021/1179829, https://csr.lanl.gov/data/cyber1/ . Fifty-eight days of anonymized enterprise authentication, process, DNS, flow and documented red-team data. The publisher requests an email and intended purpose before download. The ~7.2GB compressed authentication corpus is NOT fetched by this PR.

Third-party research mirror, not official LANL: https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/ . Its claimed SHA256 for lanl-2015/redteam.txt.gz is 606635837c684ad11e464075ecf97bc5df325ff7d7f64614d2d8c8af18051669. A matching mirror hash does NOT independently verify equality to the original LANL archive absent a publisher checksum.

DARPA Transparent Computing E3: https://github.com/darpa-i2o/Transparent-Computing/blob/master/README-E3.md . This is a separate provenance-event corpus with different schema and attack outcomes. A cross-source evaluation requires a separately reviewed data acquisition and frozen mapping; it is not a direct second test of LANL-native features.

## Research question

Can contextual anomaly AI rank documented LANL red-team authentication activity ahead of request-only AI and a strong deterministic contextual-history rule at an equivalent workload on NOT-POSITIVELY-LABELED observations?

LANL red-team event records identify a subset of positively labeled activity; they do NOT establish that all other authentication events are benign. Report *sensitivity to publisher-documented red-team events* and *alert burden on unlabeled events*. Without independent negative adjudication, do not report true false-positive rate, precision or specificity. Matching key: (time, user@domain, source_computer, destination_computer). Report unmatched, ambiguous, multiply matched and missing source records; do not quietly discard them.

## Data provenance (verified 13 December 2026)

The study author downloaded the official files from LANL and recorded their SHA-256 values in `OFFICIAL_LANL_SHA256.txt`. CI run 49160111293 streamed the third-party mirror copies, and all five are byte-identical to the official files:

| File | Events |
|---|---|
| auth.txt.gz | 1,051,430,459 |
| proc.txt.gz | 426,045,096 |
| flows.txt.gz | 129,977,412 |
| dns.txt.gz | 40,821,591 |
| redteam.txt.gz | 749 |

The mirror is therefore used as the transport for the official data. Cite Kent (2015) as LANL requests.

## Data partition, to freeze before scoring

Day = floor((time - 1) / 86400) + 1. The same run counted red-team events per day, totals only, with no users or hosts inspected. Every red-team event falls on days 2 to 30, and there are none on days 31 to 58. The earlier candidate split, which used days 38 to 58 as the holdout, therefore had no positives and is withdrawn.

| Window | Role | Red-team events | Authentication events |
|---|---|---|---|
| Days 1 to 12 | Development: features, models, debugging. Labels may be inspected | 338 | 198,793,449 |
| Days 10 to 12 | Alert thresholds, set from alert volume on unlabeled events only | (within development) | |
| Days 13 to 30 | Untouched test, scored once | 411 | 310,060,857 |
| Days 31 to 58 | Not used for scoring (no labels); not used for training, so time only runs forward | 0 | 542,576,153 |

The red-team events are bursty: day 9 has 273 and day 13 has 209. They form a few campaigns, not independent cases. Uncertainty is therefore estimated by a cluster bootstrap over red-team source user and source computer, and results are also reported day by day. These boundaries are fixed now, from the per-day totals above, and are not moved after any model is run.

## Unit, budget and methods (fixed before any feature was computed)

**Unit.** A user-day: one de-identified person account (`U` followed by digits) on one day. Computer accounts, ANONYMOUS LOGON and built-in service accounts are not scored. A user-day is positive if the red-team file lists that user on that day. Positives with no eligible authentication that day count as misses for every method and are reported.

**Alert budget.** Each method flags its top K user-days per day. The primary budget is K = 10, which is ten accounts for an analyst to review per day. Secondary budgets are K = 1, 5, 25 and 50. Ties are broken by a fixed hash of day and user. Because the budget is fixed per day, no threshold is fitted and days 10 to 12 need no calibration step.

**Features** (`lanl_features.py`, one streaming pass, no labels; each event uses only earlier events):
- **Volume:** events, failures, distinct destinations, distinct sources, authentication types, logon types, share of events in hours 0 to 5.
- **Novelty:** (user, destination), (user, source) and (source, destination) edges never seen before.
- **Request rarity:** negative log frequency of the (auth type, logon type, orientation, outcome) combination among all earlier eligible events.
- **Own history:** days the user was active before, and today's distinct destinations relative to the user's past daily mean.

**Methods** (`lanl_eval.py`):

| Method | What it is |
|---|---|
| M0 rule | New (user, destination) edges that day; ties by new (source, destination), then new (user, source) |
| M1 request-only | The day's highest request rarity |
| M2 volume ML | Isolation Forest on volume features only |
| M3 contextual ML | Isolation Forest on volume, novelty, request rarity and own-history features |

Both Isolation Forests use 300 trees, 256 samples per tree, `random_state` 20261213, and log1p-transformed counts. They are unsupervised and never see a label.

**Fitting windows.** Days 1 and 2 only build history. The development check fits on days 3 to 9 and evaluates days 10 to 12, reading no label after day 12. The scored test fits on days 3 to 12 and evaluates days 13 to 30.

## Hypotheses (test days 13 to 30, scored once, K = 10)

The measure is recall of positive user-days. The paired cluster bootstrap resamples red-team users, with 10,000 resamples and seed 2026121302. A hypothesis is supported if the one-sided 95% lower bound of the difference is above 0.

- **H1 (primary):** M3 contextual ML beats M0, the rule.
- **H2:** M3 beats M2. Context adds value within ML.
- **H3:** M3 beats M1, request-only.

**Reported regardless:** event-level recall (the share of red-team events whose user-day was flagged), every secondary budget, results day by day, the share of alerts that land on labelled red-team user-days, and unmatched positives. Unlabelled user-days are not verified benign, so no false-positive rate or precision is claimed.

**Changes after the development check.** Only a fix for a demonstrated bug may be made, and it is recorded here as a dated amendment before the lock. The test window's labels are read only by the `score` stage, after `lanl_lock.py verify` passes.

## Development check and lock (13 December 2026)

- **Features:** run 49163025150 read 508,854,307 authentication events (days 1 to 30); the streamed file matched the official SHA-256. It wrote 301,462 user-day rows. The features file SHA-256 is recorded in `FEATURES_SHA256.txt`.
- **Development check:** run 49164494033 fitted on days 3 to 9 (70,990 user-days) and evaluated days 10 to 12 (21,095 user-days). That window holds one positive user-day (15 events), and it matched an eligible feature row. At K = 10, M0 and M3 flagged it; M1 and M2 did not. One positive cannot compare methods. The check shows the pipeline runs end to end.
- **No bug was found, and no method, feature or parameter was changed.** The protocol and code are locked as they stood before the development check (first lock `935d6cc1…`).
- **Amendment, 13 December 2026: void score run 49164902674.** The score job failed at its file-integrity step before downloading the red-team labels. The features run had recorded the runner's absolute path in `features.sha256`, so `sha256sum -c` could not find the downloaded copy. No test label was read and no method was evaluated. The only change is that step of `.github/workflows/lanl-study.yml`, which now checks the downloaded file directly against `FEATURES_SHA256.txt`. Methods, features, parameters, windows and hypotheses are unchanged. The lock is re-created over the same file list, and the void run is kept on record.

## Required evaluation gates

A. Unscored source preflight: GitHub Actions downloads only the small redteam.txt.gz via third-party mirror, validates mirror-published SHA256, gzip, four-column schema and aggregate count. No training, holdout scoring or output of identities/timestamps/attack outcomes. Failure must block progression.

B. Data acquisition: obtain the official LANL archive, or a separately justified reproducible mirror, in persistent **hosted** storage. Do not put a multi-GB corpus in short-lived PR runner artifacts. Record source SHA256, licensing/access, full streaming coverage, duplicate/time ordering and processing bounds.

C. Independent registration lock: reviewer approval of complete model/rule code, feature provenance and leakage controls, sample-size/cluster uncertainty, thresholds, eligibility, label-join ambiguity and full host/storage manifests. Externally timestamp before opening holdout outcomes. All post-lock changes are dated amendments; new confirmatory tests need untouched data.

D. Hosted scored analysis: run paired methods over identical event streams with only pre-event context. Archive input hashes, positive-label matches and exclusions, unlabeled alerts, all null/negative results and resource use. No automatic remediation.

E. DARPA E3: independently validate source availability, ground truth and source schema; preregister compatible features and a distinct transfer estimand before evaluating. Do not represent the two corpora as interchangeable.

The source-preflight PR is **not** a dataset benchmark, AI detection result, deployment, critical-infrastructure pilot, or demonstration of improved defense. Production safety issues #244 and #245 remain separate blockers.

## Review checklist

Verify schema and time mapping against LANL; mirror versus publisher provenance; no early exposure of holdout labels; leakage-free pre-event features; strong same-context deterministic baseline; unlabeled traffic never mislabeled as benign; explicit zero-positive and unmatched-label handling; frozen tests before scoring; separation from existing CTX-1 experiments.

Official LANL: https://csr.lanl.gov/data/cyber1/
LANL DOI: https://doi.org/10.17021/1179829
Mirror listing: https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/blob/main/lanl-2015/redteam.txt.gz
DARPA E3: https://github.com/darpa-i2o/Transparent-Computing/blob/master/README-E3.md
