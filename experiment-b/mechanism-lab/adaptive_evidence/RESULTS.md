# Bounded evidence acquisition: registered simulation results

First scored run: January 1, 2027. Protocol published before scoring at [74cec1a](https://github.com/katlaang/predict-shield/commit/74cec1a2e04d900d49c7ce19a134fadd0a5d524a). The public commit tree and all eight locked implementation/protocol file hashes were checked before invoking the scored run. No calibration or scoring protocol files were altered. The run used Python 3.12.16 on Linux; N = 1,200 claims, the previously frozen registry and fault-plan hashes, a one-second acquisition deadline, and two rounds of at most two requests each.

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

## Secondary outcomes and denominators

| Stratum | Claims | Resolved by acquisition | Still INDETERMINATE |
|---|---:|---:|---:|
| Recoverable baseline abstentions | 400 | 393 (98.25%) | 7 |
| Outside registered reach | 272 | 0 | 272 |
| All baseline abstentions | 672 | 393 (58.48%) | 279 |
| Baseline answered | 528 | Not applicable; all unchanged | 0 |

Of 393 correct new conclusions, 280 were VERIFIED and 113 were NOT VERIFIED. All seven unresolved recoverable claims exhausted the four-request budget. The absolute all-trial abstention reduction was 393/1,200 = 32.75 percentage points (56.00% to 23.25%); the relative reduction among baseline abstentions was 393/672 = 58.48%. The oracle labeled 606 truly denied and 594 truly exposed. Conditional accuracy was 379/379 positive answers and 542/542 negative answers; the scorer's Wilson 95% lower bounds are 98.9966% and 99.2962%, respectively, assuming independent trials. These intervals describe conditional performance in this simulated population, not production reliability.

The 1,185 additional acquisition requests averaged 1.76 per baseline abstention and 3.02 per resolved claim (including attempts on unresolved claims). There were 753 admitted samples and 432 unavailable or invalid samples; 55 claims used all four requests, and 36 had no eligible request. Observed mean acquisition/control handling time was 4.57 ms and maximum was 31.27 ms in this local simulation. This is not a live-system latency measurement.

## Evidence and interpretation

The first scored output is preserved, without modification, as `results.json.gz`. Decompress to recover the exact original `results.json`; its SHA-256 is in `results-summary.json`. The readable summary repeats the scored report's aggregates. A post-run check independently counted paired verdicts and control rejections from the recorded rows and checked the recorded request caps, duplicate requests, unchanged baseline answers, and zero incorrect conclusions. It did not re-execute the campaign. Records store decisions and rejection reasons, not the complete signed observation transcripts. The published protocol and frozen seeds allow regeneration of the simulation, but timing and signing keys vary across runs.

This is evidence for bounded acquisition under the synthetic fabric, the trusted bootstrap registry, separated signer processes, stable enforcement state, a live authority and a fixed four-node scope. It is not a validation of actual gateway probes, production trust-domain isolation, compromised honest signers, dynamic scope discovery, contradictory observations, authority outages or product-market uniqueness. The oracle evaluates complete simulated state rather than a live independent deployment. Zero observed errors does not establish a zero error probability. The results do not resolve the existing engine's in-process self-attestation defect.
