# Provenance and temporal detection experiment

Read-only, local experiment for ranking suspicious system events. It compares a
fixed context rule, an Isolation Forest on event-local features, and an
Isolation Forest with rolling graph features. No model can authorize changes.
The code and tests do not establish a detection improvement.

## Data and representation

The reader accepts JSONL records in DARPA Transparent Computing CDM18 form,
including the Avro UUID union representation. See the
[official E3 release](https://github.com/darpa-i2o/Transparent-Computing/blob/master/README-E3.md)
for the source collection and its limitations. CDM versions other than 18
are refused. Non-event records and events lacking a subject or first predicate
object are counted as skipped. Validate the mapping and coverage separately
for each CADETS or THEIA release before scoring. No dataset is bundled or
downloaded by this tool.

Events form host-scoped subject-to-object edges. Features use only strictly
earlier timestamps in a bounded rolling window. Equal-time events do not
see one another. Counts, degrees, pair novelty, event-type novelty and a
reverse two-hop bridge count describe recorded associations. They do not
establish information flow or causal attribution. The graph does not join
hosts or resolve subject/object metadata. The report includes the event UUID
and up to five earlier related UUIDs plus observed feature values for review.
These values explain available evidence, not the forest's feature attribution.

Use only authorized source data. Input and report UUIDs can be sensitive.
Keep them in restricted local storage. The tool checks file hashes, not
publisher identity or reviewer authority.

## Evaluation

Choose and freeze the source cohort, exact hashes, windows, alert budget and
review procedure before examining held-out labels. The input is sorted by
timestamp and UUID. Training uses events before `train-end-ns`, calibration
uses the next interval, and testing begins at `test-start-ns`. Boundaries must
align to review buckets. The forests fit only on training events, which may
contain unknown attacks. Calibration is descriptive and does not tune the
models. Graph history carries forward from earlier observations.

Each method selects the same maximum K events per time bucket, with UUID
tie-breaking. Ranking is performed at the end of each bucket, so reported
review delay includes that wait. The report measures labeled-event recall,
incident and stage coverage, counts of unknown alerts and the flag rate on
adjudicated benign events. Stage coverage means a labeled stage was flagged.
It does not mean the system classified the stage correctly. The paired
incident bootstrap is descriptive and assumes exchangeable incidents.
Dependence across campaigns can make intervals optimistic. Incomplete or
selectively reviewed labels cannot establish population precision or FPR.

The separate label JSONL contains one row per adjudicated test event, for
example:

```json
{"event_id":"00000000-0000-0000-0000-000000000010","label":"confirmed_attack","incident_id":"reviewed-incident-1","stage":"discovery","review_ref":"restricted-review-record-1"}
```

Allowed labels are `confirmed_attack`, `confirmed_benign`, and `unknown`.
A review reference is required for each row and an incident ID for attacks.
Missing labels remain unknown. A string reference alone does not authenticate
a review. Do not treat unmarked DARPA events as benign or use test labels to
select features. A reviewed label mapping is needed for event-level scoring.

## Run

Install the repository's `experiment-b/requirements-ml.txt`. From this directory:

```bash
python -m unittest -v
python provenance_temporal.py \
  --events /private/cohort.jsonl --events-sha256 ACTUAL_SHA256 \
  --labels /private/reviewed-test-labels.jsonl --labels-sha256 ACTUAL_SHA256 \
  --train-end-ns TRAIN_END --test-start-ns TEST_START \
  --window-seconds 300 --bucket-seconds 3600 --k 10 \
  --max-events 200000 --max-active-edges 100000 \
  --output /private/new-report.json
```

The event cap applies to eligible events. The active edge cap applies to
observations retained in the rolling window. Both fail rather than silently
truncate. The tool loads the bounded cohort into memory. It refuses to
overwrite an output. Select a cohort by a documented method without looking
at test outcomes. Record any selection and skipped records.

## Study status

Synthetic unit tests cover parsing, time boundaries, budget ties, unknown
labels, host isolation, hashes and a model smoke run. No CADETS or THEIA
performance result has been produced by this experiment. Existing LANL
results remain separate. A fresh labeled cohort and a locked protocol are
needed before making a comparative detection claim. This experiment does
not generate LLM explanations, deploy a virtual network function, or execute
a response. Its evidence records can support later investigation and
verification work.
