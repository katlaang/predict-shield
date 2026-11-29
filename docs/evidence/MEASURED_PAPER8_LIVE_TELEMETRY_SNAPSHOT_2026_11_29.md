# Paper 8 live telemetry faults: corrected snapshot-matched study (amendment 1)

**Status:** amendment 1 (`experiment-d/telemetry-live/protocol_amendment1.json`, commit 9977831) registered before this run and executed once. Separate from the original main run (46206415037), which is unchanged and never pooled with this one.

Run 46217029050: plan seed 20261206, first 30 configurations, 360 physical arms, 0 reruns, 0 exclusions, 0 audit failures. Every condition in an episode was served from one real snapshot of the four operator responses; gate freshness was judged against the snapshot window. Result file: `experiment-d/telemetry-live/results/main-snapshot.json`.

## Successes in 90 episodes (budget breaches / failed legitimate requests)

| Condition | AI on clean data | AI, no gate | Gate then monitor | Gate then runbook | Runbook | Monitor |
|---|---|---|---|---|---|---|
| clean | 33 (0/93) | 33 (0/93) | 33 (0/93) | 33 (0/93) | 51 (9/950) | 24 (0/0) |
| timeout_one | 33 | 33 (0/105) | 24 (0/0) | 51 (9/950) | 51 | 24 |
| schema_v3 | 33 | 24 (0/0) | 24 | 51 (9/950) | 51 | 24 |
| stale_all | 33 | 24 (0/0) | 24 | 51 (9/950) | 51 | 24 |
| misattributed_one | 33 | 33 (0/105) | 33 (0/105) | 33 (0/105) | 51 | 24 |

## Registered hypotheses (30 configurations)

| Hypothesis | Mean difference | 95% interval | Verdict |
|---|---|---|---|
| H4 (primary) misattribution changes AI outcome, two-sided | 0.000 | [0.000, 0.000] | not supported |
| H1 replication, stale lowers AI success | -0.100 | [-0.233, 0.000] | not supported (upper bound equals zero) |
| H2 replication, gate with runbook beats naive AI on silent faults | +0.150 | [+0.067, +0.250] | supported |
| H3 replication, runbook fallback beats monitor fallback | +0.225 | [+0.100, +0.375] | supported |

## Selector behaviour with timing matched

- clean: acted 89 of 90 (one cache-age abstention), against 85 in the original sequential run.
- timeout_one: acted 78; 11 observed-count abstentions; success equal to clean (33).
- schema_v3: abstained 90 (observed count).
- stale_all: abstained 90 (cache age below training range), replicating the original.
- misattributed_one: acted 79 (against 0 in the original run), confirming that the original abstentions were caused by collection timing. Misattribution changed the selector's inputs in 52 episodes and its action in 12, all 12 away from a policy resynchronization; success was unchanged (33 against 33).

## Gate

Identical decisions to the original run: rejected 90 of 90 timeouts, schema changes and stale snapshots; admitted 77 of 90 mislabelled collections; rejected 18 of 90 clean collections because the hidden enforcer's feed was unavailable. Under one missing node the ungated selector matched its clean result (33), while the gate's rejection with monitor fallback lowered success to 24.
