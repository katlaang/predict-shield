# Forecasting Future CISA KEV Catalog Additions with Time-Indexed Vulnerability Intelligence: An Evaluation Against EPSS

**Status:** Manuscript draft (28 November 2026). Not submitted. The recorded holdout requires timing-corrected sensitivity checks before a strong superiority claim. No experiment has been rerun or replaced for this manuscript.

**Authors:** To be confirmed.

## Abstract

**Background.** Vulnerability prioritization requires triaging large numbers of known flaws with limited analyst capacity. The Exploit Prediction Scoring System (EPSS) estimates a 30-day probability of observed exploitation, whereas the Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) catalog records confirmed-exploitation entries at its own publication dates. We examine whether machine learning with dated vulnerability features can improve anticipation of future KEV *catalog additions*, a narrower target than first exploitation.

**Methods.** On the first day of each month, each method ranks published CVEs that are not yet in KEV. We compare EPSS, CVSS base severity, regularized logistic regression, gradient-boosted learning without EPSS, and gradient-boosted learning with EPSS among its predictors. Separate development, selection, and single historical holdout periods were registered. The primary measure is precision among the top 100 vulnerabilities selected each month.

**Recorded results.** Over 12 monthly dates from October 2025 through September 2026, the frozen test report contained 165 positive CVE-month outcomes. Across 1,200 selected slots, the AI model incorporating EPSS recorded 20 hits, compared with 4 for EPSS alone, 12 for an AI model without EPSS, 11 for logistic regression, and 0 for the implemented CVSS tie-break procedure. The AI-with-EPSS minus EPSS difference in mean monthly precision@100 was +1.33 percentage points, with a reported date-bootstrap 95% interval of +0.58 to +2.17 percentage points. However, the historical pipeline used same-date EPSS files issued after the declared midnight forecasting cutoff and an ICS feature built from a later advisory snapshot. The CVSS comparator also has material tie-handling concerns. Accordingly, these are *provisional historical findings*, not a fully timing-validated performance claim.

**Conclusion.** The frozen record suggests that selected public vulnerability features may add useful KEV-listing ranking information beyond EPSS. Demonstration of leakage-free superiority, prediction of actual exploitation, and independent field utility remains outstanding.

**Keywords:** predictive cybersecurity; exploitation intelligence; CISA KEV; EPSS; vulnerability ranking; temporal machine learning; evaluation validity.

## 1. Introduction

A published vulnerability does not have the same urgency in every operational setting. Vulnerability severity, evidence of exploitation, forecasted exploitation likelihood, and expected impact represent different questions. CVSS characterizes technical severity, FIRST's EPSS estimates exploitation activity over the following 30 days [1,2], and the CISA KEV catalog records vulnerabilities for which CISA reports evidence of exploitation [3]. KEV dateAdded is the date the catalog recorded an entry, not necessarily the date exploitation first occurred. Neither CVSS nor EPSS by itself determines an individual organization's realized risk.

This study asks a restricted, reproducible question: **on a particular monthly prediction date, which already published and not-yet-listed CVEs will enter KEV in the next 30 days?** We compare the public daily EPSS ranking to supervised models trained using information recorded in vulnerability histories. Of particular interest is the marginal contribution of learned features when EPSS is already an input, rather than a misleading claim that the research replaces EPSS.

The main research outputs are (a) an all-eligible-CVE monthly target rather than publication-day-only evaluation, (b) a point-in-time reconstruction pipeline with model and data hashes, (c) a frozen five-method historical comparison, (d) failure and sensitivity disclosures, and (e) a prospective evaluation protocol. A forecast of catalog entry must never be represented as predicting first observed attack.

## 2. Related work

Jacobs et al. described EPSS as a data-driven system for predicting vulnerability exploitation [1]. FIRST describes the current system as a daily updated estimate for the next 30 days, drawing on substantially richer exploitation evidence than ordinary public CVE fields [2]. It is therefore a serious machine-learning benchmark. A fair common-target comparison uses rankings, not a calibration test of EPSS's exploitation probability against an unrelated KEV-inclusion label.

CISA maintains KEV entries based on evidence of exploitation [3]. Catalog coverage and latency create an ascertainment bias: lack of a KEV listing does not mean a vulnerability was never exploited. The official CVE List V5 history allows recovery of past record versions [4], but the publication-time availability of each feature must still be checked.

NIST has discussed the limits of exploiting KEV and exploitation-likelihood proxy data for vulnerability forecasting [5]. This paper differs from simple severity comparisons by tracking historical revisions and explicitly separating full-universe monthly selection from its future catalog outcomes. The observed improvement must nevertheless be treated as provisional until the feature-timing concerns are addressed.

## 3. Forecast problem and preregistered hypotheses

Let t denote 00:00 UTC on the first day of a calendar month. Define E(t) as the set of published, non-rejected CVEs already publicly available by t and absent from KEV at t. For eligible CVE c, define Y(c,t) = 1 if its KEV dateAdded is in [t,t+30 days), and zero otherwise. A zero signifies no observed KEV addition within the window, **not confirmed lack of exploitation**.

Five models produce descending rankings on the same E(t). Analyst capacity is fixed at 100 CVEs per monthly prediction.

- **H1:** AI without EPSS has higher mean monthly precision@100 than EPSS alone.
- **H2:** AI with EPSS features has higher mean monthly precision@100 than EPSS alone.

Secondary outcomes comprise recall@100, average precision, detection lead time, CVEs published within the preceding 30 days, longer-standing CVEs, an industrial-control-system advisory group, and EPSS version-specific results. Group-specific top-100 rankings are evaluated separately and therefore are not additive with the all-CVE rankings.

## 4. Data, models, and experimental protocol

### 4.1 Data provenance

The pipeline uses the official CVE List V5 Git history [4], FIRST daily EPSS score archives [2], and CISA KEV [3]. The original structure-only history analysis is recorded at https://github.com/katlaang/predict-shield/actions/runs/46170667292 and dataset preparation at https://github.com/katlaang/predict-shield/actions/runs/46181290354.

At each prediction date, the dataset builder recovers the CVE record as it stood at the latest repository commit before the cutoff. It extracts affected product, vendor, assigning organization, available CVSS properties, references, dated CVE age and update features, and historical KEV counts for related entities. The builder stores features and future outcome labels in distinct date-indexed files. Training and selection stages are restricted to their respective label partitions.

The structure-only feasibility run observed 4,357 unparsed publication-date records among its selected material. We must therefore audit data exclusion and publication-state coverage before claiming comprehensive historical reconstruction.

### 4.2 Models

1. **EPSS:** Historical EPSS score as a rank, never scored as though its raw number were a KEV probability.
2. **CVSS:** Highest available base severity score; currently sorts tied scores by CVE ID, an unresolved comparator weakness.
3. **Logistic regression:** Regularized supervised model using the selected structured features without EPSS.
4. **AI without EPSS:** Gradient-boosted trees on the selected non-EPSS features.
5. **AI with EPSS:** Gradient-boosted trees on the same features plus historical EPSS score and percentile.

Three candidate feature variants were preregistered. The chosen configuration, A-structured, excludes the optional text embedding columns. Therefore **the recorded result does not demonstrate added value from large language models or text embeddings**. The learned signal arises in the structured features. Training used negative sampling with weighting, so the primary endpoint is ranking quality rather than the unadjusted output probability.

### 4.3 Time separation

| Partition | Monthly prediction dates | Role |
|---|---|---|
| Development | May 2023 to December 2024 | Modeling |
| Selection | January to September 2025 | Choose one feature configuration |
| Historical holdout | October 2025 to September 2026 | Single reported frozen-model evaluation |
| Prospective | December 2026, January 2027, February 2027 | Forecasts frozen before outcomes |

Registered protocol: https://github.com/katlaang/predict-shield/blob/feat/exploit-prediction/experiment-c/exploit-prediction/protocol.json

Frozen model and dataset record: https://github.com/katlaang/predict-shield/blob/feat/exploit-prediction/experiment-c/exploit-prediction/frozen/freeze.json

The model-freeze record has SHA-256 73d3c08ca777dbbb2cbfab391363f5683c158537261cba2c58570dbe31f278c3. The single historical test was recorded in GitHub Actions run 46184710169.

**Important time-cutoff discrepancy:** The historical data builder selects the *same calendar day's* EPSS score when it is available, even though this daily file is published after 00:00 UTC. Thus the original holdout is not fully consistent with its midnight-information restriction. A separately labeled sensitivity analysis with the last file demonstrably available *before* the cutoff is needed. The same correction must be applied fairly to EPSS and to AI with EPSS.

**Second time-cutoff discrepancy:** The industrial-control-system advisory indicator was assembled using a later snapshot of the public CISA CSAF repository, not membership reconstructed as of each historical date. Its predictive use is potentially future-informed. This should be corrected with date-indexed advisory history or addressed through a separately recorded exclusion/refit sensitivity. The originally frozen result must not be overwritten.

### 4.4 Evaluation

For each model and month, precision@100 equals the number of future KEV additions among the top 100 divided by 100. Mean monthly precision@100 averages across the 12 holdout months. The preregistered uncertainty estimator resamples 12 dates with replacement 10,000 times to produce a paired percentile bootstrap interval.

Because twelve dates are a small set of potentially related observations, this interval alone may not support generalization across other future periods. We should additionally report individual monthly differences, sensitivity to serial dependence, and the consequences of two primary hypothesis tests. Monthly mean recall and pooled hits divided by positive examples are different statistics and must be labeled distinctly.

## 5. Frozen historical results

The original test record (not independently replicated) is at https://github.com/katlaang/predict-shield/blob/feat/exploit-prediction/experiment-c/exploit-prediction/frozen/test-report.json

| Method | Hits across monthly top-100 lists | Mean monthly precision@100 | Mean monthly recall@100 |
|---|---:|---:|---:|
| AI with EPSS | 20 | 1.67% | 12.9% |
| AI without EPSS | 12 | 1.00% | 6.9% |
| Logistic regression | 11 | 0.92% | 7.6% |
| EPSS | 4 | 0.33% | 1.4% |
| CVSS, lexical tiebreak | 0 | 0.00% | 0.0% |

Across 12 months, the evaluated top-100 budget contains 12 × 100 = 1,200 ranked slots. Therefore 20/1,200 = 1.67% for AI with EPSS and 4/1,200 = 0.33% for EPSS. The H2 paired mean difference is 16/1,200 = **1.33 percentage points**. The reported 95% date-bootstrap interval is **0.58 to 2.17 percentage points**. H1's reported interval starts essentially at zero, so the AI-without-EPSS superiority claim was not established under its registered test. The model without EPSS had 12 hits against 11 for the simpler logistic regression, which is not compelling evidence of added complexity value.

There were 165 positive CVE-month outcomes over the evaluated dates, against approximately 295,000 to 365,000 eligible CVEs per date. The hybrid's 20/165 = 12.1% pooled recall is distinct from the mean of monthly recalls reported in the table, 12.9%. In absolute terms, the strongest ranked list still contained only around one to two future KEV additions in each 100-CVE monthly workload.

**New and long-standing CVEs:** The report records 39 positive newly published CVEs and 126 positive long-standing ones. On separately ranked subgroup top-100 lists, the hybrid identified 16 new and 9 long-standing positives, while the EPSS ranking identified 12 and 4. These cannot be summed to infer all-CVE ranking performance because they use independently allocated subgroup budgets.

**Industrial-control-system subset:** The separately evaluated 13 positive ICS-group entries yielded one hit for the hybrid and two for EPSS. No advantage for the hybrid appears here, and the retrospective ICS membership feature needs the temporal correction described above.

**Lead time:** The report records 29 positive CVEs appearing on an AI-with-EPSS top-100 list at some point before KEV entry and a median first-warning-to-listing interval of 23 days. This counts earlier monthly watchlist appearances, and is not equivalent to 29 correct 30-day forecast hits.

## 6. Discussion

The original result is a useful starting observation: structured public vulnerability features may reorder some EPSS-based rankings in ways that improve prediction of future KEV *catalog additions*. But we cannot presently attribute that difference to a specific feature, and the timeline inconsistencies prevent the strongest causal or leakage-free interpretation.

Five follow-up analyses are required before treating the paper as ready for external scientific review:

1. **EPSS availability sensitivity:** Rescore EPSS and the frozen hybrid model with the last historically available prior-day file. Preserve the originally registered result as a separate analysis.
2. **ICS chronology sensitivity:** Replace the future-derived ICS feature with dated membership or retrain explicitly labeled alternative models; do not describe this as the original confirmatory model.
3. **CVSS tie-handling analysis:** Quantify the share of tied CVSS values and report a prespecified alternative tiebreak or tie-aware expected precision; never silently replace the published zero-hit result.
4. **Dependence, missingness and ablation:** Audit missing EPSS, repeated CVEs, overlaps between 30-day forecast windows, feature-family contribution, version transitions, and more conservative temporal uncertainty.
5. **Prospective observation:** Preserve timestamped model outputs and score future KEV additions after each observation period closes.

The December 2026 ranking was committed on November 28 with 412,357 eligible CVEs. It uses a snapshot more than two days before December 1; this lag must be disclosed rather than implying a forecast taken at midnight. January and February 2027 have a scheduled GitHub workflow on the default branch, with dates and fail-closed guards. Future execution and outcomes have not yet occurred.

## 7. Validity and limitations

**Construct:** KEV listing is a dated catalog confirmation, not the exploitation onset. Unlisted vulnerabilities may still have been exploited. EPSS's native probability target cannot be scored as a KEV probability without a separate calibration model.

**Temporal:** Same-day EPSS files and later ICS membership violate a strict point-in-time claim in the original holdout. Git repository revisions alone cannot establish that every historical record was publicly available at the chosen time.

**Statistical:** The bootstrap uses only twelve monthly clusters. The two primary hypotheses and any later sensitivity analyses require transparent multiplicity and interpretation. Rankings from overlapping monthly candidate universes are not wholly independent.

**Comparator:** CVSS score ties were resolved lexically by CVE ID. Missing scores were treated differently from observed scores. EPSS v5 began on 15 June 2026 [2], requiring interpretation by model version.

**External:** These are public catalog outcomes, not telemetry of attacks on specific assets. There is no evidence here of cyber-physical system protection, zero-day prediction, field-deployed predictive quality, or mitigation success.

**Reproducibility:** Historical artifact archives may expire; model files and data snapshots require durable archival arrangements. Prediction outputs use recorded hashes, but the December prediction pipeline was amended after the original model freeze and needs an explicit source-change provenance table.

## 8. Conclusion

The existing twelve-month holdout records higher top-100 yield for a learned model augmented with EPSS than for EPSS alone, but the result requires a point-in-time correction and independent review. A future KEV-listing ranking is not a forecast of the first exploitation event. Our contribution at this stage is an explicitly specified forecasting task and auditable experiment with preserved positive and negative observations, not an established field-effectiveness claim.

## References

[1] Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I., and Roytman, M. (2021). *Exploit Prediction Scoring System (EPSS).* ACM Digital Threats: Research and Practice. https://doi.org/10.1145/3436242

[2] FIRST. *Exploit Prediction Scoring System: methodology and historical data.* https://www.first.org/epss/ ; https://www.first.org/epss/data ; https://www.first.org/epss/how-it-works

[3] Cybersecurity and Infrastructure Security Agency (CISA). *Known Exploited Vulnerabilities Catalog.* https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; dataset https://github.com/cisagov/kev-data

[4] CVE Program. *CVE List V5 data repository.* https://github.com/CVEProject/cvelistV5

[5] National Institute of Standards and Technology (NIST). *Likely Exploited Vulnerabilities: A Proposed Metric for Vulnerability Exploitation Probability.* https://www.nist.gov/publications/likely-exploited-vulnerabilities-proposed-metric-vulnerability-exploitation-probability

## Reproducibility status

The original registered experiment is in [PR #208](https://github.com/katlaang/predict-shield/pull/208); the separate default-branch schedule is [PR #209](https://github.com/katlaang/predict-shield/pull/209). This draft does not change either frozen report or frozen prediction.
