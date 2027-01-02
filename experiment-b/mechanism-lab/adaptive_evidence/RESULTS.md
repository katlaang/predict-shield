# Bounded evidence acquisition: registered simulation results

First scored run: January 1, 2027. Protocol published before scoring at [74cec1a](https://github.com/katlaang/predict-shield/commit/74cec1a2e04d900d49c7ce19a134fadd0a5d524a). The public commit tree and all eight locked implementation/protocol file hashes were checked before invoking the scored run. No calibration or scoring protocol files were altered before the first scored run. See [post-run review](POST_RUN_REVIEW.md) for the subsequently added archive-preservation guard and unchanged historical lock. The run used Python 3.12.16 on Linux; N = 1,200 claims, the previously frozen registry and fault-plan hashes, a one-second acquisition deadline, and two rounds of at most two requests each.

## Registration provenance and study boundary

The lock commit was created at 14:45:18 Central Standard Time (20:45:18 UTC);
the first scored-results commit [753a284](https://github.com/katlaang/predict-shield/commit/753a284cbb70772e301156a1df3247721663694c)
was created at 14:50:03 CST (20:50:03 UTC) on January 1, 2027, a difference of
4 minutes 45 seconds. These are commit timestamps, not the exact start and
end times of scoring. The lock was published on the branch and fetched back
for hash verification before scoring. The protocol, separate calibration,
locking and scoring were conducted in the same work session by the same
implementation operator. This establishes prospective hash-locked ordering,
not independently blinded or separately administered preregistration.

This is a **separate simulated lab configuration** with new fixed seeds and a
different fault plan from the [November 2026 mechanism-lab scored campaign](../../../docs/evidence/MEASURED_MECHANISM_LAB_SCORED_CAMPAIGN_2026_11_21.md).
That earlier study had 173 VERIFIED, 334 NOT VERIFIED and 693 INDETERMINATE
gateway-scope verdicts over 1,200 trials. Those counts are not the baseline of
this experiment and must not be used for a paired comparison.

## Primary outcomes

| Outcome | Baseline | Adaptive |
|---|---:|---:|
| Correct VERIFIED | 99 | 379 |
| Correct NOT VERIFIED | 429 | 542 |
| INDETERMINATE | 672 | 279 |
| False VERIFIED | 0 | 0 |
| False NOT VERIFIED | 0 | 0 |
| Total | 1,200 | 1,200 |

The registered safety gate passed: zero observed false VERIFIED, zero accepted actor-controlled observations among 2,016 injected controls, zero unauthorized executions, zero budget violations, and all 272 outside-registered-reach claims remained INDETERMINATE. Of the injected control deliveries, 1,344 were rejected by acting-control-domain identity, 669 by signature validation, and 3 for unregistered source identity. These are simulated control deliveries, not 2,016 independent real-world attacks.

## All-trial classification performance (post-run reporting)

The oracle labeled 606 claims truly denied (positive class) and 594 truly
exposed (negative class). The following rates count abstentions as failures to
produce the correct conclusive verdict within each oracle class; they are not
conditional on answering. This is supplementary post-run reporting calculated
from the preserved registered results, not a change to the primary safety gate.

| Metric | Baseline | Adaptive | Absolute change |
|---|---:|---:|---:|
| Sensitivity including abstentions | 99/606 = 16.34% | 379/606 = 62.54% | +46.20 pp |
| Specificity including abstentions | 429/594 = 72.22% | 542/594 = 91.25% | +19.02 pp |
| Conclusive coverage | 528/1,200 = 44.00% | 921/1,200 = 76.75% | +32.75 pp |

The adaptive verifier gave zero incorrect conclusive verdicts in 921 answers.
Under an independent, identically distributed Bernoulli error model for
answered claims, the exact one-sided 95% binomial upper bound for its pooled
conditional error probability is 1 - 0.05^(1/921) = 0.3247% (rule-of-three
approximation: 3/921 = 0.3257%). The aggregate is not specifically a bound on
false VERIFIED. Among the 379 VERIFIED verdicts, the corresponding conditional
wrong-VERIFIED bound is 1 - 0.05^(1/379) = 0.7873%; among the 542 NOT VERIFIED
verdicts, it is 1 - 0.05^(1/542) = 0.5512%. For the primary false-VERIFIED
event rate across all 594 truly exposed claims (including abstentions), zero
events gives an analogous upper bound of 1 - 0.05^(1/594) = 0.5031%.
The rates and bounds are descriptive
of this generated population under the stated assumptions, not guarantees
for deployment. The control deliveries are not independent trials and do not
enter these denominators.

## Secondary outcomes and denominators

| Stratum | Claims | Resolved by acquisition | Still INDETERMINATE |
|---|---:|---:|---:|
| Recoverable baseline abstentions | 400 | 393 (98.25%) | 7 |
| Outside registered reach | 272 | 0 | 272 |
| All baseline abstentions | 672 | 393 (58.48%) | 279 |
| Baseline answered | 528 | Not applicable; all unchanged | 0 |

Of 393 correct new conclusions, 280 were VERIFIED and 113 were NOT VERIFIED.
All seven unresolved recoverable claims exhausted the four-request budget.
The 393/400 (98.25%) recoverable-stratum completion rate is a subordinate
implementation diagnostic: recoverability is defined by the existence of a
conclusive view through the pre-registered admissible sources, not by an
independent field outcome. Completion is not logically guaranteed by that
definition because acquisition is budgeted and acquisition attempts can fail.
The more informative observations are the seven budget-exhaustion cases, the
272 outside-registered-reach abstentions preserved, and the all-trial class
rates above. The absolute all-trial abstention reduction was 393/1,200 = 32.75 percentage points (56.00% to 23.25%); the relative reduction among baseline abstentions was 393/672 = 58.48%. Conditional accuracy was 379/379 positive answers and 542/542 negative answers; the scorer's Wilson 95% lower bounds are 98.9966% and 99.2962%, respectively, assuming independent trials. These intervals describe conditional performance in this simulated population, not production reliability.

The 1,185 additional acquisition requests averaged 1.76 per baseline abstention and 3.02 per resolved claim (including attempts on unresolved claims). There were 753 admitted samples and 432 unavailable or invalid samples; 55 claims used all four requests, and 36 had no eligible request. Observed mean acquisition/control handling time was 4.57 ms and maximum was 31.27 ms in this local simulation. This is not a live-system latency measurement.

## Evidence and interpretation

The first scored output is preserved, without modification, as `results.json.gz`. Decompress to recover the exact original `results.json`; its SHA-256 is in `results-summary.json`. The readable summary repeats the scored report's aggregates. A post-run check independently counted paired verdicts and control rejections from the recorded rows and checked the recorded request caps, duplicate requests, unchanged baseline answers, and zero incorrect conclusions. It did not re-execute the campaign. Records store decisions and rejection reasons, not the complete signed observation transcripts. The published protocol and frozen seeds allow regeneration of the simulation, but timing and signing keys vary across runs.

This is evidence for bounded acquisition under the synthetic fabric, the trusted bootstrap registry, separated signer processes, stable enforcement state, a live authority and a fixed four-node scope. It is not a validation of actual gateway probes, production trust-domain isolation, compromised honest signers, dynamic scope discovery, contradictory observations, authority outages or product-market uniqueness. The oracle evaluates complete simulated state rather than a live independent deployment. Zero observed errors does not establish a zero error probability. The results do not resolve the existing engine's in-process self-attestation defect.

## Repository attribution

The earlier base commit uses raw author `katlaang <katlaang@users.noreply.github.com>`.
The lock and scored-results commits use the GitHub connector's approved raw
author `Eunice Kamau <36038168+katlaang@users.noreply.github.com>`. GitHub's
commit metadata associates both the earlier base commit and the results
commit with account login `katlaang`. No history was rewritten to harmonize
the raw identity fields. This attribution difference is disclosed for
reproducibility; the immutable commit IDs remain the provenance record.
