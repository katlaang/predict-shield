# PREDICT-SHIELD public-data contextual detection: study protocol candidate

**Status (13 December 2026): source-provenance feasibility and prospective-analysis design only.** No full authentication corpus has been acquired, no model has been trained, and no scored result or AI superiority claim is established. This study is NOT CTX-1, which evaluates authorized application-owner context and independently verified BOLA attacks.

## Sources and constraints

Primary: A. D. Kent, Comprehensive, Multi-Source Cyber-Security Events (2015), LANL, DOI 10.17021/1179829, https://csr.lanl.gov/data/cyber1/ . Fifty-eight days of anonymized enterprise authentication, process, DNS, flow and documented red-team data. The publisher requests an email and intended purpose before download. The ~7.2GB compressed authentication corpus is NOT fetched by this PR.

Third-party research mirror, not official LANL: https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/ . Its claimed SHA256 for lanl-2015/redteam.txt.gz is 606635837c684ad11e464075ecf97bc5df325ff7d7f64614d2d8c8af18051669. A matching mirror hash does NOT independently verify equality to the original LANL archive absent a publisher checksum.

DARPA Transparent Computing E3: https://github.com/darpa-i2o/Transparent-Computing/blob/master/README-E3.md . This is a separate provenance-event corpus with different schema and attack outcomes. A cross-source evaluation requires a separately reviewed data acquisition and frozen mapping; it is not a direct second test of LANL-native features.

## Research question

Can contextual anomaly AI rank documented LANL red-team authentication activity ahead of request-only AI and a strong deterministic contextual-history rule at an equivalent workload on NOT-POSITIVELY-LABELED observations?

LANL red-team event records identify a subset of positively labeled activity; they do NOT establish that all other authentication events are benign. Report *sensitivity to publisher-documented red-team events* and *alert burden on unlabeled events*. Without independent negative adjudication, do not report true false-positive rate, precision or specificity. Matching key: (time, user@domain, source_computer, destination_computer). Report unmatched, ambiguous, multiply matched and missing source records; do not quietly discard them.

## Candidate data partition, to freeze before scoring

Publisher timestamps start at second 1; define day = floor((timestamp - 1)/86400) + 1. Days 1–28 development, days 29–37 calibration, days 38–58 untouched holdout. Do NOT move split dates after examining label outcomes; if holdout has zero matched positive events, declare the primary endpoint undefined. An openly published retrospective corpus is NOT literally a prospective trial; registration describes analytical blinding by this team before first holdout scoring. Audit recurring users/hosts across temporal partitions and make no unwarranted independence claims.

## Candidate primary methods and fair baselines

1. Frozen request-only IsolationForest using auth type, logon type, direction, status and event-time hour, with deterministic preprocessing, sample and seed.
2. Frozen contextual IsolationForest using the same event features plus strictly prior historical user-destination, user-source, host-host and account-session aggregates. Only data observable before each event is permitted; never the future, red-team membership or oracle result.
3. Strong deterministic contextual-history detector using first-seen host/account edges, rarity, and prior failures with matched information. This must be competitive, not merely a trivial novelty rule.
4. Context-feature ablations, separately documented.

Select one allowable alert count per 10,000 unlabeled calibration observations in advance. Fit each model threshold only on calibration, with fixed tie-breaking and abstention handling. Never choose cutoffs from holdout outcomes. Report raw labeled-event coverage and actual unlabeled alert counts at every stage, including failures and unknowns.

Primary paired effect: recall of matched documented red-team authentication events, contextual AI minus strongest frozen deterministic contextual baseline, conditional on meeting the locked unlabeled-alert budget. Include request-only AI comparator. Use group-aware uncertainty over relevant user/source/destination groups and report day-wise results. Do not treat billions of requests or repeated events as independent trials. A red-team authentication label is not automatically proof of a successful attack or improved protection.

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
