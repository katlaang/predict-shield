# Forecasting next month's KEV additions, against EPSS (2026-11-28)

> **Audit notice (added 2026-12-17).** A post-hoc timing audit on the same date found that the archived EPSS files used for this report were generated after each prediction time, and that one feature (industrial-control-system advisory membership) was not reconstructed historically. With both corrected, the model with EPSS placed **19** additions against **4** for EPSS alone, a difference of **1.25 percentage points** in precision at 100 (95% date-bootstrap interval 0.42 to 2.08). That reanalysis is exploratory: the holdout had already been viewed. The registered result below is kept unchanged, and any citation should report both. Audit details: [`experiment-c/exploit-prediction/audits/POSTHOC_TIMING_ICS_RESULTS_20261128.md`](../../experiment-c/exploit-prediction/audits/POSTHOC_TIMING_ICS_RESULTS_20261128.md). The first prospective forecast, committed before its window opened: [`experiment-c/exploit-prediction/forecasts/2026-12-01.json`](../../experiment-c/exploit-prediction/forecasts/2026-12-01.json).

**Outcome: on the registered holdout, the model with EPSS as an input placed 20 of 165 future KEV additions in its monthly top 100, against 4 for EPSS alone.** The difference in precision at 100 was 1.3 points (95% interval 0.6 to 2.2), so the model adds information beyond EPSS (H2). Without EPSS, the model placed 12; its advantage over EPSS (H1, +0.7 points) has an interval that touches zero, so it is not established. Every method missed most additions: the best caught 13% of them.

- **Question:** using only what was public on the prediction date, which open CVEs will CISA add to the Known Exploited Vulnerabilities (KEV) catalog in the next 30 days? This forecasts KEV listing, not first exploitation.
- **Protocol:** `experiment-c/exploit-prediction/protocol.json`, registered before any outcome was read.
- **Point-in-time data:** each CVE record as it stood in the official cvelistV5 history at the last commit before each prediction date (feasibility run 46170667292). Dataset run 46181290354; KEV snapshot SHA-256 `05be4bfc…`.
- **Model choice:** three configurations were listed in code before selection. Selection on January to September 2025 chose structured features without text (12 of 97 hits, against 4 for each text variant).
- **Freeze:** `73d3c08c`, committed before the holdout was read. Single test run 46184710169.

## Holdout: 12 monthly forecasts, October 2025 to September 2026

About 295,000 to 365,000 eligible CVEs per date; 165 KEV additions in total.

| Model | Hits in the top 100 per month | Precision at 100 | Recall at 100 | Average precision | Flagged before listing (median lead) |
|---|---|---|---|---|---|
| **AI with EPSS** | **20 / 165** | **1.67%** | **12.9%** | **0.021** | 29 (23 days) |
| AI without EPSS | 12 / 165 | 1.00% | 6.9% | 0.010 | 17 (23 days) |
| Logistic regression | 11 / 165 | 0.92% | 7.6% | 0.006 | 18 (16 days) |
| EPSS | 4 / 165 | 0.33% | 1.4% | 0.002 | 6 (92 days) |
| CVSS | 0 / 165 | 0.00% | 0.0% | 0.0004 | 0 |

- **H2 (AI with EPSS minus EPSS):** +1.33 points of precision at 100; 95% bootstrap interval over dates 0.58 to 2.17. Adds information beyond EPSS.
- **H1 (AI without EPSS minus EPSS):** +0.67 points; interval 0.00 to 1.33. Not established.
- **Gradient boosting against logistic regression:** without EPSS, the gradient-boosted model (12 hits) did not clearly beat the simple logistic regression (11 hits).

## By group (each group ranked on its own, top 100)

| Group | Additions | AI with EPSS | AI without EPSS | EPSS | CVSS |
|---|---|---|---|---|---|
| New CVEs (published in the prior 30 days) | 39 | 16 | 10 | 12 | 10 |
| Long-standing CVEs | 126 | 9 | 8 | 4 | 0 |
| In CISA industrial-control-system advisories | 13 | 1 | 1 | 2 | 0 |
| Under EPSS v2025.03.14 (9 dates) | 118 | 14 | 10 | 4 | 0 |
| Under EPSS v2026.06.15 (3 dates) | 47 | 6 | 2 | 0 | 0 |

- **No advantage on industrial-control-system CVEs:** with 13 additions, EPSS placed 2 and the model 1. The earlier expectation that this subset would favour the model was wrong.
- **Long-standing CVEs:** most additions (126 of 165) are old CVEs. No method anticipates them well, but the model did better than EPSS here (9 against 4).

## Limits

- **KEV is not exploitation:** KEV under-counts exploitation, and its date is the listing date.
- **Timing slightly favours EPSS:** each date uses that day's EPSS file, generated around 12:00 UTC, while the prediction time is 00:00 UTC.
- **Same-day predictions:** the CVE record was taken as it stood before midnight, so a CVE published and listed on the same day cannot be predicted by any method.
- **Precision is low for every method:** at 1.67%, an analyst working the model's top 100 would find about 1 to 2 future KEV additions a month.
- **Prospective test still to come:** forecasts for December 2026 to February 2027 will be frozen before each month opens.
