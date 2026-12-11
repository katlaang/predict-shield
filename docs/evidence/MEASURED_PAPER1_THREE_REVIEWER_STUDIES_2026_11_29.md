# Paper 1 reviewer-directed three-study package: measured results (2026-11-29)

## Provenance
Protocol committed before study scripts/workflow in `439918d217e38728378496b582253e60213f33e7`. It is an **exploratory** follow-up motivated by previously inspected data, not independent pre-registration of the research program.

**Study A, independent application:** [run 46295535249](https://github.com/katlaang/predict-shield/actions/runs/46295535249), success; artifact `15324315452`, archive sha256 `b1975e542fe5a6a4d5805969e1426fcc102717f16f9f6c204b0417547e441733`. Pinned OWASP Juice Shop v19.2.1. Frozen DVWA model sha256 `7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a`; frozen Juice Shop model sha256 `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`. All 730 raw per-request model decisions retallied against the summary, matched.

| Juice Shop cohort | DVWA full zero-shot | DVWA field zero-shot | Juice Shop trained Cauchy fusion | Juice Shop trained field-only |
|---|---:|---:|---:|---:|
| Familiar benign | 450/450 | 450/450 | 28/450 | 3/450 |
| New valid benign values | 100/100 | 100/100 | 88/100 | 88/100 |
| New ignored optional field | 100/100 | 100/100 | 100/100 | 100/100 |
| Attack *probes*, successes NOT verified | 80/80 | 80/80 | 80/80 | 80/80 |

Figures are alerts/total. **No successful attack-detection percentage can be calculated from this study**, because the probes were not independently verified as effective exploits. It is useful chiefly as a cross-application transfer and benign-alert test.

**Studies B/C, DVWA frozen baselines and governed drift:** [run 46295646800](https://github.com/katlaang/predict-shield/actions/runs/46295646800), success; artifact `15324311215`, ZIP sha256 `0599574e8fa314704056172f0b22200e3ef85a204d3d73aeb7c4a8feb85843db`. Raw `decisions.jsonl` (600 rows) audited against `report.json` for **every cohort and every oracle-confirmed attack family for all six models**, all counters matched. Original DVWA frozen model verified. OWASP CRS image `owasp/modsecurity-crs@sha256:74f1f18c20d3d3bdf968db8a957ac798c9c24d15144751ae12d4c0e9b9270d9f`, paranoia level 1, native anomaly threshold 5. Python libinjection 1.1.6 and sklearn 1.7.2. Supervised logistic on separately generated labelled development data, independent benign calibration; it has access to attack labels unlike the proposed benign-only model.

| Configuration | Oracle-verified successful attacks detected / 123 | Legitimate alerts / 440 |
|---|---:|---:|
| Original four-way fusion | 123 | 235 |
| Original request-only | 123 | 233 |
| Independently generated attack-labelled supervised reference | 123 | 25 |
| OWASP CRS PL1, native threshold | 100 | 7 |
| libinjection SQL tokenizer | 41 | 0 |
| Frozen request-only with *explicitly approved* benign profile | 123 | 120 |

The 123 verified successes comprise 36 SQL lookup, 32 command injection, 29 file inclusion, and 26 login SQLi out of 160 attempts. Unsuccessful attempts remain archived and are excluded from the detection denominator. The original field-only detector had 0/200 familiar benign alerts but 113/120 approved legitimate changes and 120/120 unapproved changes. The approved profile (without any forest refit) had 0/120 approved changes but retained 120/120 on unapproved changes.

## Specific caution on baseline equivalence
CRS was sent the **same method, path and query/body parameters**, but through a CRS service terminating at a separate **static backend**, not the vulnerable DVWA itself. This tests native rule-screening decisions rather than an end-to-end production WAF configuration, and any response-dependent blocking behavior is not represented. The original detector used real DVWA request/response/host telemetry. The supervised model was built from attack-labelled **generated** development payloads from previously used families; these are not independent novel attack-family examples. libinjection is specialized to SQLi, and its zero alerts for cmdi/LFI must not be presented as a universal IDS failure.

## Specific caution on the drift study
The profile after approval was constructed from the same approved formats used in the evaluation cohort. The "before" and "after" decisions were both **offline rescoring of one fresh physically captured test session**. There was **no second post-approval HTTP replay**, and no general learned drift algorithm. The stated protocol's 'adapted candidate' wording was implemented as profile expansion of the original frozen request-only method, not as reuse of the prior separately calibrated three-component v4 artifact. This is a documented protocol deviation, and such a comparison is exploratory only.

## Conclusion relevant to manuscript
- **Transfer:** directly transferring the DVWA-trained model to a different real application caused alerts on every legitimate test request, including familiar shopper behavior.
- **Model complexity:** in one further DVWA experiment the full fusion caught no additional oracle-confirmed successful attacks compared with field-only, but generated additional alerts.
- **Baselines:** a supervised attack-labelled text model and native CRS PL1 showed materially different alert/attack-detection trade-offs in this narrow lab setting. Strong deployment-level comparisons still need common application context and independent attack-campaign labels.
- **Drift:** approved profile maintenance works on known safe values; new unapproved benign changes still fail completely under request-only novelty.
- None of the 80 Juice Shop probes are called confirmed exploits. None of these studies establishes production operational false-positive rates, new-family zero-day detection, application-agnostic behavior, or statistically significant superiority.
