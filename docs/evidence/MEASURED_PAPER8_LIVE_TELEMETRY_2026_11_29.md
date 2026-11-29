# Paper 8 live telemetry faults: main run (study P8-LIVE-20261128)

**Status:** registered protocol (`experiment-d/telemetry-live/protocol.json`, commit df0daf8) executed once. The run is complete and valid as executed, but a post hoc diagnosis found a collection-order confound that limits what two of the four fault conditions can show. A corrected design is required before any claim about silent faults.

## Runs

| Stage | Run | Result |
|---|---|---|
| Pilot, plan seed 20261204, 2 configurations, 24 arms | 46205965925 | pipeline complete; not pooled |
| Main, plan seed 20261205, 30 configurations, 360 arms | 46206415037 | complete; 0 reruns, 0 exclusions, 0 audit failures |
| Post hoc abstention diagnosis (read-only) | 46211260395 | `results/diagnose-main.json` |

Frozen model SHA-256 `d708443e210f8a8ab73b17fbfbb456d74ea054eb5a8be22edfb26950191bcedc` (rebuilt identically in the diagnosis run).

## Registered outcome: success in 90 episodes (30 configurations x 3 repeats)

| Condition | AI on clean data | AI, no gate | Gate then monitor | Gate then runbook | Runbook | Monitor |
|---|---|---|---|---|---|---|
| clean | 36 | 36 | 36 | 36 | 48 | 24 |
| timeout_one | 36 | 26 | 24 | 48 | 48 | 24 |
| schema_v3 | 36 | 24 | 24 | 48 | 48 | 24 |
| stale_all | 36 | 24 | 24 | 48 | 48 | 24 |
| misattributed_one | 36 | 24 | 24 | 24 | 48 | 24 |

Runbook successes came with 12 disruption-budget breaches and 911 failed legitimate requests per condition; the AI on clean data caused 116 failed requests and no breaches; monitoring caused none.

## Registered hypotheses (configuration bootstrap, 30 configurations)

| Hypothesis | Mean difference | 95% interval | Registered verdict |
|---|---|---|---|
| H1 stale telemetry lowers AI success (naive minus clean) | -0.133 | [-0.267, -0.033] | supported |
| H2 gate with runbook beats naive AI on silent faults | +0.133 | [+0.067, +0.217] | supported |
| H3 runbook fallback beats monitor fallback, all faults | +0.200 | [+0.100, +0.325] | supported |

## Gate behaviour

- timeout_one and schema_v3: rejected 90 of 90.
- stale_all: rejected 90 of 90 (72 as not fresh, 18 because the hidden enforcer's feed was unavailable).
- misattributed_one: admitted 77, as registered (the gate cannot detect a fresh relabelled payload).
- clean: rejected 18 of 90, every one because the hidden enforcer's operator feed was unavailable. This is a false rejection rate of 20% on clean telemetry.

## Post hoc diagnosis: why the AI never acted on silent-fault data

The model abstained on all 90 stale_all and all 90 misattributed_one inputs, through its own training-range check, not the gate:

| Condition | Model abstention reason |
|---|---|
| clean | 5 of 90, cache age above range |
| timeout_one | 55 cache age above range, 11 observed count below range; acted on 24 |
| schema_v3 | 90 observed count below range |
| stale_all | 90 cache age below range (14 to 390 ms against a training range of 1,210 to 1,562 ms) |
| misattributed_one | cache age above range (2,754 to 3,109 ms) |

**Confound.** The five conditions were collected one after another in a fixed order, and the timeout condition alone adds about 1.5 s. By the time the misattributed condition was collected, every cache had aged past the model's very narrow training range, so the model would have abstained whether or not a node was mislabelled. The misattributed condition therefore does not test misattribution, and part of the timeout condition's effect is timing. The stale condition's abstention is caused by the fault itself (a snapshot taken right after reset shows unusually young caches), but through the same narrow range.

## What the run does show

1. The integrity gate detected every loud and stale fault and, as expected, none of the misattributions.
2. The model's training-range check rejected every silent-fault input, but because its learned range for cache age is only 352 ms wide; ordinary timing variation triggers it.
3. When the AI abstains, success depends entirely on the fallback: runbook 48 of 90 with 12 budget breaches, monitor 24 of 90 with none. H2 and H3 measure that fallback trade-off, as the earlier critique of the offline study predicted.
4. On clean data the fixed runbook (48) outperformed the AI (36) on security, at a cost of 795 more failed legitimate requests.

## Required correction before a silent-fault claim

Collect each episode's four real responses once, then serve every condition from that same snapshot (with the timeout delay still applied), so conditions differ only in the fault. Run under a new plan seed declared in an amendment before running.
