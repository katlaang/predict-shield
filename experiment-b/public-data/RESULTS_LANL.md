# LANL contextual detection study: results

Scored once on 13 December 2026, in run 49165376472, under lock `ed12e1df…`. The run verified the lock, the features file (SHA-256 `76290562…`) and the official red-team file before evaluating. One earlier score run, 49164902674, is void: it stopped at a file-check bug before reading any label (see the protocol's amendment). The full output is in `results/lanl-test-result.json`.

## Test window

| | |
|---|---|
| Fitting rows (days 3 to 12) | 92,085 user-days |
| Evaluated rows (days 13 to 30) | 187,108 user-days |
| Positive user-days | 122, from 85 red-team accounts |
| Red-team events in those user-days | 411 |
| Positives without an eligible feature row | 0 |

Positive user-days by day: 39 on day 13, 22 on day 14, 13 on day 15, 14 on day 16, 1 to 3 on days 21 to 23, 19 on day 27, and 6, 2 and 3 on days 28 to 30.

## Primary budget: 10 flagged accounts per day (180 alerts over 18 days)

| Method | Positive user-days caught | Red-team events covered |
|---|---|---|
| M0 rule (new user-to-host edges) | 4 of 122 (3.3%) | 20.7% |
| M1 request-only rarity | 1 of 122 (0.8%) | 1.5% |
| M2 volume ML | 5 of 122 (4.1%) | 20.0% |
| M3 contextual ML | 7 of 122 (5.7%) | 20.2% |

## Hypotheses

| | Comparison | Estimate | One-sided 95% lower bound | Supported |
|---|---|---|---|---|
| H1 (primary) | M3 minus M0 | +2.5 points | -2.6 | No |
| H2 | M3 minus M2 | +1.6 points | -2.6 | No |
| H3 | M3 minus M1 | +4.9 points | 0.0 | No (the bound must be above 0) |

None of the three hypotheses is supported. At ten alerts a day, the contextual model caught slightly more red-team accounts than the rule, but the difference is within the uncertainty.

## Other budgets (pre-specified, descriptive)

| Alerts per day | M0 rule | M1 request-only | M2 volume ML | M3 contextual ML |
|---|---|---|---|---|
| 1 | 0.0% | 0.8% | 0.0% | 1.6% |
| 5 | 2.5% | 0.8% | 4.1% | 2.5% |
| 10 | 3.3% | 0.8% | 4.1% | 5.7% |
| 25 | 4.1% | 2.5% | 12.3% | 13.1% |
| 50 | 8.2% | 4.9% | 17.2% | 23.8% |

Share of red-team events covered at 50 alerts per day: M0 34.3%, M1 4.9%, M2 31.6%, M3 51.1%.

At 25 and 50 alerts per day, both machine-learning methods caught roughly two to three times as many red-team accounts as the rule, and the contextual model was highest. These budgets were pre-specified, but no hypothesis was registered for them, so they are reported as observations. Confirming them needs a new registered test on data this study has not used.

## What this shows

- The red team used 85 accounts on 122 account-days. Most of those account-days look ordinary, and finding them among roughly 10,400 active accounts a day within ten alerts is hard for every method tested.
- The rule built on new user-to-host edges, a common baseline on this dataset, caught 3.3% of compromised account-days at ten alerts a day.
- Request fields alone (M1) carried almost no signal.
- Unlabelled account-days are not verified benign, so these results contain no false-positive rate or precision.

## Next steps (further research)

1. A registered replication of the larger-budget pattern on an independent labelled dataset: AIT Log Data Set V2.0, then DARPA OpTC.
2. Per-account scoring across several days rather than per day, since the red team reused accounts.
