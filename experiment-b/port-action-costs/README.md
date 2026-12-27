# Measured action costs from the port testbed

**Status: a table of measurements, not a model. No graph, no fitted weights, no assumed topology.**

Four remediation actions, priced from one completed campaign. Every number is
read out of the scored run; nothing here is estimated or inferred.

| Action | Clean containment | Tanks kept | Cranes kept | Spoiled | Reefer out-of-band |
|---|---|---|---|---|---|
| `monitor_only` | 0 of 32 | 1.0000 | 1.0000 | 0 | 0.0 min |
| `isolate_and_restart` | 18 of 32 | 0.9093 | 0.9265 | 14 | 1528.8 min |
| `isolate_and_restart_scoped` | 16 of 32 | 1.0000 | 1.0000 | 18 | 675.6 min |
| `isolate_and_restart_misscoped` | 0 of 32 | 0.9093 | 0.9265 | 18 | 675.6 min |

Read across one row at a time. Correct scoping keeps the whole of the
untampered side of the plant and costs two configurations of clean
containment against the unscoped action. Mis-scoping pays the same service
cost as the unscoped action and contains nothing at all.

The collateral columns are totals across all 32 arms of an action, and they are
reported rather than folded into a score. Spoilage and reefer minutes move in
opposite directions between scoped and unscoped, which is a real trade-off and
not something this table resolves for you.

## Provenance

Port testbed Stage 6C, protocol `9e4f0a931b36`, plan `abfc3ce53c5b`, governance
`GOV-POL-OVERRIDE-VERIFIED`, 128 of 128 arms,
[Actions run 50702994606](https://github.com/katlaang/port-testbed/actions/runs/50702994606).
The scored output it was built from is committed alongside the builder, and the
builder refuses to run against any other protocol, plan, or incomplete
campaign.

The campaign reproduced bit for bit across two independent CI runs, so these
figures are reproducible rather than a single observation.

## What this does not support, and why

The campaign ran **one** topology: two service groups, tanks and cranes, with
no shared service and no dependency chain. That is enough to price these
actions in this plant and not enough for anything structural.

A dependency-graph predictor claims cost varies with *which services depend on
the target*. Telling that apart from "cost varies with which action you chose"
requires more than one dependency structure. With one, the two models are
indistinguishable by construction, and an earlier attempt to calibrate a graph
against this same data confirmed it: graph and action-identity models produced
identical mean absolute error, 1.38 percentage points each. The fix is not a
better fit, it is more topologies.

This table also asserts no exchange rate between residual risk and service
loss. Nothing in the campaign measures how much containment is worth how much
throughput, so the two stay in separate columns and the tests fail if a weight
or combined score appears.

## Rebuild

```bash
python build_action_costs.py --scored stage6c_scored_run_50702994606.json \
    --out port_action_costs.json
```

## Unit tests

```bash
python -m unittest discover -s experiment-b/port-action-costs -p "test_*.py" -v
```

17 tests: the provenance guard refuses a mismatched protocol, plan, incomplete
campaign or excluded configuration; each measured value is pinned to what the
campaign reported; and the scope block must keep disclaiming graph validation
and any risk-to-service exchange rate.

## What would extend this

Port configurations with a service both groups depend on, or a chain where
acting on one target takes out something downstream. Then cost-by-structure and
cost-by-action diverge, a graph predictor has something to predict that action
identity does not already fix, and the calibration becomes a real test rather
than a curve fit. That needs a new campaign and its own registration.
