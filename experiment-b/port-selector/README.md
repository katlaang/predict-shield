# Port response selector research

This offline experiment tests a learned choice between scoped and unscoped responses using the Stage 6C simulator records. It does not dispatch actions or certify that an action is safe.

## Data and assumptions

The [source manifest](source-manifest.json) identifies the eight raw artifacts from [run 50702994606](https://github.com/katlaang/port-testbed/actions/runs/50702994606), including their SHA-256 hashes and executed commit. The [observations](observations.json) contain 16 configurations with two repeats each. Only the two response policies and their matched monitor controls are extracted.

The simulator supplied the correct target. The model uses that supplied target and the proposed action as features. It does not predict target identity. Cargo level is used only to stratify the split. The clean label requires both containment and an intact safety envelope. Service loss is max(0, 1 minus action output divided by matched control output), computed within the same service and repeat. Tank output is in cubic metres and crane output in lifts. The resulting fractions are dimensionless.

The split groups all repeats and actions from a configuration together. Within each target and cargo stratum, a fixed hash order assigns two configurations to training, one to calibration and one to testing. The forest predicts clean outcome and fractional loss. Calibration adds the mean residual for each action using only calibration configurations. The selector minimizes predicted failure plus predicted loss with weight 1. This is an exploratory choice of weight, not an operator-approved exchange rate.

## Results and limits

The [recorded result](results.json) uses 8 training, 4 calibration and 4 test configurations. On the four test configurations, all three policies had mean clean outcome 0.5. Mean service loss was 0 for fixed scoped, 0.0256 for learned and 0.0788 for fixed unscoped. The learned selector did not improve on the fixed scoped baseline. These are retrospective results on a small simulator campaign with a supplied correct target. They do not establish generalization, live safety or superiority over a runbook. The test set has already been inspected.

Mean residual correction does not provide a safety bound. The research function accepts only externally permitted actions, but is not connected to the production policy gate. A future prospective study needs independently observed target estimates, additional configurations, pre-registered utility and budgets, and independent outcome measurements. Do not treat predicted loss as an authorization or substitute for service error-budget units.

## Reproduce

From this directory with Python 3.12:

```bash
python -m pip install -r requirements.txt
python -m unittest -v
python selector.py --out /tmp/port-selector-results.json
```

To rebuild the observations, download the eight named ZIP artifacts from the linked Actions run into one directory. The extractor verifies their recorded hashes.

```bash
python extract.py /path/to/artifacts --out /tmp/observations.json
```
