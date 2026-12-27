# DARPA process-link ablation

This exploratory experiment compares a fixed rule and Isolation Forest variants using the same process-hour candidates, chronological split and review budget. It uses the processed E3 tables and labels described in [the external benchmark](../darpa-external/README.md). It is a process-link experiment, not a reproduction of UNICORN, KAIROS or SHIELD.

## Representation and controls

The local features are the same seven log-count features used in the external benchmark. The one-hop variant adds whether a prior directed fork/clone link exists and whether its source had an execute, connect or unlink event in the 24 hours before the link. These events are markers, not ground-truth malicious actions. The three-hop variant additionally includes whether a marker was found farther back and the depth reached. Links follow the processed event's source to destination and are traversed in reverse, with strictly decreasing timestamps. This is a proxy for ancestry. We have not independently verified the raw capture's direction or all process identities. If multiple incoming links exist, the most recent eligible link is used. Links older than 24 hours relative to the scoring boundary and cycles are excluded.

Both variants and the local forest use the same training rows and parameters. The fixed rule and review budget match the external benchmark. Unlike the previous script, this script retains chronological row order when fitting, so the forest results should be compared within this experiment. The split is at 25% of the observed time span. Up to 100,000 training rows are sampled with seed 42 if needed. The test budget is ten process-hours per hour. Coverage is distinct labeled process UUIDs selected divided by labeled process UUIDs appearing in test candidates. Unlabeled processes are unknown.

The synthetic controls test directed traversal, time ordering, expiry, irrelevant links, a Parquet join and a planted case where an uncommon parent marker distinguishes otherwise identical local observations. These controls do not prove that the real-world links or markers identify attacks.

## Boundary correction

The first run allowed only links before the start of each hour, even though local features use the entire hour. We found this after examining results. Only 524 of 70,888 THEIA and 1,167 of 174,897 CADETS test windows had a parent under that restriction. The hour-end variant includes links strictly before the end of the scored hour, when the full local window is available. Both outputs are retained. This change was made after inspecting the data, so the comparison is exploratory.

At hour end, 64,901 THEIA and 171,914 CADETS test windows had a parent. The marker was present in 40,051 and 28,032 windows respectively.

## Hour-end results

| Dataset | Rule | Local forest | One-hop forest | Three-hop forest |
| --- | ---: | ---: | ---: | ---: |
| THEIA | 4/115 (3.48%) | 4/115 (3.48%) | 4/115 (3.48%) | 4/115 (3.48%) |
| CADETS | 142/1,428 (9.94%) | 139/1,428 (9.73%) | 121/1,428 (8.47%) | 83/1,428 (5.81%) |

Each method reviewed 887 THEIA and 1,970 CADETS process-hours. These counts do not establish superiority. The process labels do not identify the precise malicious hour, and process coverage cannot be compared directly to event or window F1. This experiment does not measure precision or false-positive rates. Training and test can share process UUIDs. A stronger study needs independently labeled attack windows, an independently held-out corpus, verified graph semantics and comparable baselines.

## Reproduce

From the repository root, install `experiment-b/darpa-external/requirements.txt` and fetch the pinned data as described in the external benchmark. Then run

```bash
python -m unittest discover -s experiment-b/darpa-ancestry -p 'test_*.py'
python experiment-b/darpa-ancestry/ancestry.py --data /tmp/darpa-data --boundary hour-start --output /tmp/hour-start.json
python experiment-b/darpa-ancestry/ancestry.py --data /tmp/darpa-data --boundary hour-end --output /tmp/hour-end.json
```

The checked-in JSON records input hashes, versions, boundaries and counts. Two local hour-end runs produced identical JSON. The GitHub Actions workflow is configured to run both boundaries and upload results after a pull request or manual dispatch. Hosted execution has not yet been verified.

## Post hoc scoring audit

After observing the ablation, we inspected the relationship between the parent marker and process labels. This is exploratory analysis of the same test data. The marker-boosted rule adds 100 to the fixed score when the parent marker is present. Its weight was chosen after examining the data. It is not a validated improvement.

On CADETS, the parent marker appeared in 855/1,720 labeled process-hours (49.71%) and 27,177/173,177 unlabeled process-hours (15.69%). One-hop forest window-label proxy AUC was 0.9567 versus 0.9531 for the local forest, while distinct labeled-process coverage was 121/1,428 versus 139/1,428. AUC uses process membership as a proxy label for every hour and is not attack-event AUC. The marker-boosted rule selected 184 distinct labeled processes on CADETS versus 142 for the fixed rule. On THEIA it selected 1 versus 4 for the fixed rule. These results do not justify a general improvement claim.

Run the audit with

```bash
python experiment-b/darpa-ancestry/ancestry.py --data /tmp/darpa-data --boundary hour-end --audit --output /tmp/audit.json
```

The audit does not alter the original model fitting. Its extra diagnostic ranking and metrics are written separately under `diagnostics` and `results`. The original hour-end results remain in `results-hour-end.json`.
