# External DARPA E3 process ranking

This exploratory benchmark evaluates a process-hour adapter on two public, third-party processed DARPA Transparent Computing E3 datasets. It does not evaluate the event-level implementation in `../provenance-temporal` directly. It performs read-only offline ranking and never executes a response.

## Sources and attribution

- DARPA, [Transparent Computing E3 release](https://github.com/darpa-i2o/Transparent-Computing/blob/master/README-E3.md). DARPA describes the release as public domain and provided as-is.
- Lorenzo Guerra, Thomas Chapuis, Guillaume Duc, Pavlo Mozharovskyi and Van-Tam Nguyen, [Theseus](https://github.com/lorenzo9uerra/theseus), accompanying [paper](https://arxiv.org/abs/2608.01454). Their [processed data](https://doi.org/10.5281/zenodo.18450778) is listed under CC BY 4.0. We select event and process Parquet tables from that archive without changing their contents.
- The attack labels come from the authors' [pinned ground-truth directory](https://github.com/lorenzo9uerra/theseus/tree/7477463476bb01a810d7724d9593bbe1d536d4f9/ground_truth/reapr-ground-truth/darpa-tc-engagement3). The Theseus README attributes these labels to REAPr at commit `e726c01` and describes a Cadets attack-chain identifier normalization. We use the published CSVs unchanged.

The downloader requests only the selected ZIP members using HTTP range requests. It checks ZIP CRC and length and checks each extracted file against `manifest.json` SHA-256. The full 17,923,292,432-byte archive was not downloaded or independently hashed. The manifest pins the exact processed inputs used here. Raw DARPA logs were not independently reprocessed.

## Protocol

Each candidate is a source process with at least one outgoing event during a UTC-aligned hour. All events in an hour are available only when the hour closes. Only source indices present in the process table are candidates. Split each dataset at the hour one quarter of the way through its observed time span. Fit the two Isolation Forests only on earlier process-hours, using at most 100,000 rows selected by a deterministic hash. This is an offline split based on the full observed time span. No labels enter fitting or scoring.

Compare three rankings at a budget of ten process-hours per hour, or all candidates when fewer exist. Ties are broken by source index.

- Fixed rule uses weighted log counts of execute, write, connect and unlink events and the number of destinations.
- Local Isolation Forest uses outgoing event count, destination and operation diversity, and the four operation counts.
- Graph-context Isolation Forest adds cumulative prior outgoing event counts and summed prior hourly destination counts, plus incoming event and distinct source counts from the immediately preceding hour. The summed destination counts are not a count of globally unique destinations.

Both forests use 100 trees, up to 256 samples per tree and seed 42. The rule weights and features are illustrative and were not tuned against the reported labels. The study is exploratory and was not prospectively registered.

The primary descriptive measure is the number of distinct labeled process UUIDs selected at least once divided by the number of distinct labeled process UUIDs appearing in test candidates. A selected window involving a labeled process is not necessarily an attack event. Unlabeled processes are unknown, so the number of unlabeled selections is workload, not a false-positive count. These labels cannot establish precision, false-positive rate or attack-time detection latency.

## Reproduce

Use Python 3.12 and run from the repository root.

```bash
python -m pip install -r experiment-b/darpa-external/requirements.txt
python experiment-b/darpa-external/fetch_data.py --data /tmp/darpa-data
python experiment-b/darpa-external/fetch_data.py --data /tmp/darpa-data --verify-only
python experiment-b/darpa-external/evaluate.py --data /tmp/darpa-data --temp /tmp/darpa-temp --output /tmp/darpa-results.json
python -m unittest discover -s experiment-b/darpa-external -p 'test_*.py'
```

The selected input files total approximately 1.6 GB. Allow additional space for temporary database files. Downloads require access to Zenodo and GitHub raw content. The GitHub Actions workflow runs on relevant pull requests or manual dispatch and uploads the result JSON. A hosted run must be checked separately after the branch is pushed.

## Observed results

The committed `results.json` contains input hashes, environment versions, split boundaries and counts. Two executions on the same machine produced identical JSON. This is not independent hosted verification.

| Dataset | Event rows | Test labeled processes | Fixed rule | Local forest | Graph-context forest |
| --- | ---: | ---: | ---: | ---: | ---: |
| THEIA | 44,408,090 | 115 | 4/115 (3.48%) | 4/115 (3.48%) | 1/115 (0.87%) |
| CADETS | 36,485,145 | 1,428 | 142/1,428 (9.94%) | 150/1,428 (10.50%) | 59/1,428 (4.13%) |

All methods reviewed 887 THEIA process-hours and 1,970 CADETS process-hours. The graph-context forest covered fewer labeled processes than the fixed rule on both datasets. The local forest tied the rule in coverage on THEIA and covered eight more labeled processes on CADETS. No statistical superiority is claimed.

## Limits

These are processed datasets from one engagement, not production deployments or an evaluation of the port testbed. Process labels may cover multiple hours and attack chains may be correlated. The test set can contain processes seen during training. This experiment does not compare against the Theseus model or reproduce its published results. The graph-context adapter differs from the event-level prototype and its result cannot be attributed to that prototype. A stronger follow-up would evaluate the original event-level pipeline against published baselines with attack-chain-aware timing and a separately held-out dataset.
