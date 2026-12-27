# Port disruption calibration

This offline, retrospective experiment checks a graph exposure proxy against measured untampered-service throughput loss. It uses the Stage 6C observations and source manifest in [port-selector](../port-selector/README.md). It does not modify the production selector, gate, or executor.

## Method

The fixture assumes two services, tanks and cranes. A scoped action touches the supplied target's service and its declared dependents. An unscoped action touches both services. The fixture has no declared cross-service dependencies. The actual port dependency graph was not measured, so this is an explicit assumption. The code uses the existing dependency graph closure to calculate binary exposure for the other service.

Observed loss is max(0, 1 minus action throughput divided by matched control throughput). Repeats are averaged per configuration and action. The existing grouped split has 8 training, 4 calibration and 4 test configurations. The test split was inspected in the earlier study and is not a new confirmatory holdout.

For each exposure value, the estimator takes the training mean loss and adds the mean calibration residual for that value. It reports mean absolute error and mean squared error against raw binary exposure, zero prediction, and an action-only estimate. In this fixture exposure and action identity coincide, so the experiment cannot establish that graph information adds predictive value.

For policy comparisons, the existing forest predicts clean outcome using the supplied target and action. One minus that prediction is a proxy for failure, including envelope violations. The experiment compares lexicographic ranking with illustrative weighted scores and fixed actions. The weights are sensitivity settings. They are not an operator-approved exchange rate. The test reports clean outcome and throughput loss separately.

## Boundaries

Only untampered-service throughput is measured here. Throughput fractions cannot be substituted for the production gate's additional failed-request budgets. No uncertainty bound or complete topology is established. The supplied target is not inferred. Stage 6B is not used as a comparable source of per-action throughput labels.

The existing [production selector](../../engine/predict_shield/selector.py) already uses a weighted risk and disruption score after policy screening. This experiment neither replaces that score nor establishes production readiness.

## Reproduce

From the repository root, using Python 3.12:

```bash
python -m pip install -r experiment-b/port-selector/requirements.txt
python -m unittest discover -s experiment-b/port-disruption-calibration -p 'test_*.py'
python experiment-b/port-disruption-calibration/calibrate.py --out /tmp/port-disruption-results.json
```

[Recorded results](results.json) include split IDs, input and graph fingerprints, errors and per-configuration selections. The input fingerprint uses canonical JSON serialization.
