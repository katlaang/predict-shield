# Robustness of Learned Cyber Defense Recommendations to Incomplete and Inconsistent Operator Telemetry: A Controlled Replay Study

**Original experimental research manuscript, draft 2 (2026-11-28).** Not submitted or peer-reviewed. All reported numbers come from completed GitHub Actions run 46203156885. This is a controlled sensor-input replay on historical physical observations, not a prospective field experiment.

**Author:** Eunice Kamau  
**Affiliation:** University of the Cumberlands, Williamsburg, Kentucky, USA

## Abstract

Automated cyber defense systems use operational telemetry to estimate whether an intervention will eliminate a security exposure without disrupting legitimate service. When telemetry is incomplete or inconsistent, a source-integrity gate can prevent unsupported automated decisions, but abstention may itself allow exposures to persist. We evaluated this tradeoff using independently measured action outcomes from an existing 1,200-arm Kafka and Java enforcement laboratory, together with controlled offline corruption of pre-action sensor readings. Twenty previously examined configurations supplied 60 test episodes, of which 39 had complete four-node telemetry across 13 configurations. Five corruption conditions were applied to those 39 episodes at three fixed sensor placements. We compared a random-forest action selector without source validation, the same selector with numeric-distribution limits, a strict source-admission gate, an expert restart rule and monitoring. On complete, unaltered data, the learned selector achieved 23 of 39 oracle-verified, within-budget remediations, versus 32 of 39 for the expert rule. Under one missing reading, the unguarded selector achieved 71 of 117 within-budget remediations, while strict admission rejected every input and its monitor-only fallback achieved 27 of 117. The paired mean success-rate difference was −37.6 percentage points across 13 source-complete configurations (exploratory configuration-bootstrap 95% interval, −66.7 to −14.5). Similar adverse contrasts appeared under the other corruption conditions. The integrity gate prevented unsupported mutating recommendations, but its fallback left more exposures unresolved. These are post-hoc physical-outcome replays with synthetic sensor faults, not independent new physical attacks or evidence of AI superiority.

**Index terms:** automated cyber defense; security telemetry; missing observations; uncertainty; selective prediction; policy enforcement; measurement integrity; random forests.

## I. Introduction

An autonomous security system cannot choose a reliable response solely from an attack label. It also needs to know the affected services, current policy state, expected disruption, and whether the observations supporting its judgment describe the infrastructure that actually exists. These inputs are not guaranteed to arrive together. In a distributed security control, one enforcement point may stop reporting, return an obsolete observation, or be recorded under the wrong identity. A telemetry parser may also reject valid measurements after a producer changes its schema.

The consequences differ from a conventional intrusion-detection false positive. A missed reading can cause a system to choose a restart that does not resolve the exposure, defer an effective intervention, or continue operating on an incomplete view. Conversely, a conservative system may refuse to act so often that unresolved exposure remains open. These costs must be measured using the resulting physical action outcome, not only by whether the detection of missing data was correct.

An earlier laboratory campaign in PREDICT-SHIELD exposed a concrete measurement integration defect. A producer emitted version-two operator telemetry while the consumer expected version one. The collector treated otherwise healthy reports as unavailable, and a resulting AI comparison was correctly voided. The original physical action-arm outcomes remained archived, but the AI evaluation did not provide valid evidence of selector effectiveness [6]. That defect motivates an independently specified question: how do decisions change when observation quality degrades, and which controls identify a trustworthy stopping point?

This study makes the following contributions:

1. A reproducible controlled intervention that alters only pre-action operator observations while preserving independently observed physical action outcomes.
2. A comparison of a learned outcome selector with no source validation, its existing numeric-distribution safeguard, a strict source-integrity admission gate, an authorized expert restart rule, and monitoring.
3. An explicit measure of the service and security consequences of abstention using the recorded monitor-only outcome rather than counting abstention as successful remediation.
4. An analysis plan based on configuration-level uncertainty that does not mistake multiple sensor corruptions applied to one original episode for independent physical trials.

The work does not introduce a new random-forest algorithm or claim superiority over experienced operators. It evaluates the reliability of one specific AI-assisted decision system under a controlled deterioration of its observation channel.

## II. Related Work

Machine learning for intrusion detection has long faced problems of closed-world assumptions and nonstationary deployment environments. Sommer and Paxson [1] described how differences between laboratory and real network conditions undermine apparently strong classifier results. Arp et al. [2] subsequently identified recurring experimental errors in computer-security machine learning, including inappropriate evaluation sets and unexamined dataset artifacts. These concerns also apply when the model predicts the outcomes of defensive actions rather than whether input traffic is malicious.

Breiman's random forests [3] provide the model family used in the original action-outcome predictor. The motivation for retaining this model, rather than introducing a new architecture, is experimental control: the same predictor can be exposed to different telemetry-admission policies without confounding differences in model capacity.

Prediction intervals and abstention have become important tools for distinguishing model uncertainty from unsupported automated intervention. Angelopoulos and Bates [4] give the statistical foundations of conformal prediction. Zaffran et al. [5] study conformal prediction under missing values and emphasize that an imputation mechanism and coverage guarantee are different objects. Neither of those theoretical guarantees automatically ensures that an individual high-consequence response remains safe after operator telemetry deteriorates.

NIST's zero-trust architecture distinguishes a policy decision function from the enforcement points that act on its decisions [7]. The physical laboratory examined here uses analogous concepts, but does not purport to implement a certified zero-trust deployment. Its outcomes are measured in an isolated four-enforcer environment, not a live enterprise or critical-infrastructure network.

**Research gap.** Existing model and uncertainty methods do not, by themselves, establish how changes in sensor availability alter the observable security/disruption outcome of a constrained response policy. Our experiment tests that interface using separate ground-truth action measurements. It does not claim to be the first work on missing telemetry or selective prediction; a comprehensive novelty assessment against recent related experiments is still required before submission.

## III. Laboratory Evidence and Data Admission

### A. Recorded physical actions

The source evidence is the 1,200-action disposable Kafka-compatible broker and four-Java-enforcer laboratory campaign, run 44879497946 [8]. One hundred configuration groups each contributed three repeated episodes; every episode separately executed four actions: monitor-only, policy resynchronization, enforcer restart, and gateway restriction. Pre-action data, action operations, gateway verification and privileged post-action oracle state were retained as separate records joined by run ID.

The original modeling split assigned 60 configurations to training, 20 to calibration and 20 to testing. The test partition contained 60 monitor-only pre-action episodes with four physical action arms per episode. The source-record inspection conducted before this study's model scoring found that 39 episodes had all four operator readings and usable monotonic timestamps; 21 episodes had one missing operator reading. The two subsets must not be silently combined in a synthetic corruption comparison.

### B. Model and policy separation

The existing model fits random-forest regressors on original training-group input features. It estimates residual security exposure, path exposure, and absolute failed legitimate request counts under each candidate action, with a grouped conformal error radius calibrated on 20 distinct configurations. Candidate selection minimizes a registered risk-and-disruption objective subject to explicit restart authorization and a fixed disruption allowance [8]. All learned models use only the pre-action observation projection. Hidden fault identity, test oracle outcomes and post-action signals are excluded.

The original model's nominal 90% intervals did not consistently attain 90% coverage for security-exposure outcomes on earlier held-out configurations [8]. The present experiment does not turn that radius into a claimed universal safety guarantee. The bound-based policy is evaluated as a preexisting, imperfect mechanism.

## IV. Experimental Design

### A. Intervention unit and conditions

The intervention unit is a copied monitor-only pre-action observation from one already measured configuration/repeat pair. Only records with four valid original operator readings enter the controlled corruption study. The naturally missing 21 episodes are reported separately as an observational source-quality subgroup.

Five data-quality interventions are applied: one missing node, three missing nodes, all readings marked unavailable to emulate an ingestion mismatch, one source timestamp shifted 600 seconds earlier, and one node identity replaced with a duplicate of another. The clean condition preserves the raw observation. Three fixed seeds determine which nodes are affected. These placements provide perturbation sensitivity, not independent ground truth.

Original telemetry contains monotonic timestamps but lacks an explicit schema-version field and an epoch timestamp. Thus, this experiment can assess consistency between source times and node identities; it **cannot** establish absolute observation freshness across machines or cryptographic source authenticity. The experiment does not physically introduce latency or faults into Kafka during measurement. All intervention labels refer to offline transformations.

### B. Comparators

**AI naive:** The unchanged regressor receives a numeric summary of available readings, including zero values when the source reading is unavailable, and selects under the same authorization and disruption-budget conditions. It does not reject an input solely because source identity or monotonic timing is inconsistent.

**AI with numeric bounds:** The same regressor is subject to the existing training-range and grouped-disruption safeguards. This comparator can abstain when numeric signals leave the observed training range, but does not independently validate the identity or timing of each underlying sensor record.

**AI with source admission:** The same bound-aware regressor first requires four unique known node identities, all readings present, and a maximal original monotonic-time spread of 120 seconds. It abstains on incomplete or inconsistent evidence. A rejected decision is assigned the actual measured outcome of monitoring rather than being counted as a repair.

**Expert restart:** A fixed rule chooses restart if permitted by the registered authorization state, otherwise monitoring. No corrupted telemetry affects this decision.

**Monitor-only:** No intervention. Provides the measured security outcome under natural recovery or persistent fault.

All five policies are scored offline against the matching separately measured action-arm outcomes. **None actuates the test infrastructure during this analysis.**

### C. Endpoints

For each selected action, define

\[
S = \mathbf{1}\{ \text{all revoked access denied by independent oracle}\}
    \mathbf{1}\{\text{failed legitimate requests}\leq \text{declared budget}\}
    \mathbf{1}\{\text{action authorized}\}.
\]

The primary descriptive endpoint is the within-configuration mean of \(S\) for each corruption condition and comparator. The paired contrast of the source-admitted and naive learned policies is estimated with a 10,000-resample bootstrap over configuration IDs. These intervals are exploratory, given the reuse of previously examined physical outcomes.

Secondary outcomes include the number of unsupported automatic recommendations, the number of *mutating* recommendations based on corrupted evidence, observed service failures, disruption-budget breaches, abstentions, remediations, and differences from the clean-input recommendation. Both raw counts and denominators are mandatory.

A policy that abstains is not declared safe or effective solely for abstaining: a failure to remediate under monitor-only is retained as a failure in the physical-outcome endpoint.

## V. Results

### A. Input admission and experimental coverage

The scored workflow [9] completed successfully, including unit tests, original four-stream physical evidence retrieval, model training, immutable source checks and numerical report generation. The input source contained 60 paired test episodes across 20 configuration IDs. Thirty-nine episodes from 13 configurations had all four original operator readings and complete monotonic timestamps. Twenty-one episodes had one naturally missing node reading and were reported separately rather than artificially completed.

The controlled subset contained 39 clean cases and 117 instances of each of five corruptions (39 original episodes with three fixed placement seeds). All five policies were scored for each case, yielding 3,225 policy-case records including 21 naturally incomplete input cases. These are repeated manipulations of previously measured physical outcomes, **not 3,225 independent physical trials**. Source hash, model hash and every selected-action outcome appear in [9].

### B. Oracle-confirmed remediation and service continuity

**Table I.** Within-budget, oracle-confirmed remediation. Every denominator is an input condition's number of replay cases, not an independent configuration count.

| Pre-action evidence | Input cases | AI naive | AI numeric bounds | AI source contract | Expert restart | Monitor only |
|---|---:|---:|---:|---:|---:|---:|
| Clean | 39 | 23 | 23 | 23 | 32 | 9 |
| One reading missing | 117 | 71 | 71 | 27 | 96 | 27 |
| Three readings missing | 117 | 69 | 27 | 27 | 96 | 27 |
| Simulated all-missing schema mismatch | 117 | 63 | 27 | 27 | 96 | 27 |
| One stale monotonic timestamp | 117 | 69 | 69 | 27 | 96 | 27 |
| Duplicated node identity | 117 | 69 | 69 | 27 | 96 | 27 |
| Naturally missing reading, observational | 21 | 5 | 5 | 3 | 6 | 3 |

An accepted input was not a guarantee of successful remediation. On the 39 complete clean episodes, AI strategies selected 23 successful within-budget interventions, while expert restart achieved 32. The learned selector incurred 90 failed legitimate requests; expert restart incurred 310 and one disruption-budget breach. The expert therefore resolved more exposures at greater service cost in these data.

For the one-missing-reading condition, the naive and numeric-bounds AI policies each achieved 71/117 successful outcomes, with 322 total failed legitimate requests. The source-contract AI rejected all 117 inputs and the resulting monitor-only fallback achieved 27/117 successes, with zero failed requests. **Abstaining prevented unsupported intervention but did not remove 90 exposures under the recorded fallback outcome.** The expert restart policy achieved 96/117 successes, at the cost of 930 failed legitimate requests and three budget breaches.

### C. Model admission and unsupported recommendations

**Table II.** Automatic policy behavior under invalid pre-action evidence; three seeded placements per physical episode.

| Condition | AI naive mutating recommendations on invalid evidence | AI with numeric bounds | AI with source contract |
|---|---:|---:|---:|
| One missing reading | 95/117 | 95/117 | 0/117 |
| Three readings missing | 86/117 | 0/117 | 0/117 |
| Simulated all-missing mismatch | 78/117 | 0/117 | 0/117 |
| One stale timestamp | 84/117 | 84/117 | 0/117 |
| Duplicated node identity | 84/117 | 84/117 | 0/117 |

The existing numeric-bound gate did not detect the single missing measurement, timestamp inconsistency or duplicated node identity as conditions that required abstention; it did refuse the larger missingness interventions. The explicit source check refused all five deliberately corrupted conditions, as designed. This is a directly enforced integrity property, not a learned detection advantage.

For the one-missing condition, 33 of the naive AI's mutating recommendations either did not resolve exposure or exceeded the disruption budget. The corresponding strict-contract count was zero because no mutating action was recommended. It would be misleading to compare those counts without also reporting the 90 unresolved episodes under the monitor fallback.

### D. Paired configuration-level analysis

**Table III.** Strict source contract minus naive AI, in percentage points of oracle-confirmed, within-budget remediation success. The 95% intervals are percentile bootstrap intervals over **13 configuration groups**, not over the 117 correlated input cases.

| Corruption | Paired mean difference | Exploratory 95% interval |
|---|---:|---:|
| One missing reading | −37.61 | [−66.67, −14.53] |
| Three readings missing | −35.90 | [−62.39, −13.68] |
| All-missing mismatch | −30.77 | [−53.85, −7.69] |
| Stale timestamp | −35.90 | [−61.54, −12.82] |
| Duplicate identity | −35.90 | [−61.54, −12.82] |

These differences are consistent with the mechanism: strict admission rejected every corrupted sample and monitoring alone often failed to resolve a lasting revocation. **They do not imply that accepting corrupted evidence is safer in production**; all physical outcomes came from one controlled laboratory, and unsupported automation can have unmeasured consequences.

The original model's nominal 90% grouped conformal security-exposure intervals covered 70% of test configuration groups; the disruption interval covered 90%. Neither interval can be treated as a deployment safety guarantee.

### E. Naturally incomplete observations

Twenty-one actual monitor-only pre-action records from the historical test groups contained one missing node reading without any new corruption injection. On those observations, both naive and numeric-bounds AI attained 5/21 successes; the strict contract with monitoring fallback attained 3/21, and the expert restart rule attained 6/21 but incurred 390 failed legitimate requests. This subgroup is observational and not randomized. In particular, its lower success proportions do not establish a causal effect of telemetry loss.

## VI. Discussion

The experiment separates three phenomena that a single "safe abstention" score would conceal. First, missingness may be represented in a numerical feature vector without causing the model's training-range gate to abstain. One absent source reading was accepted by the numeric-bounds selector in all 117 controlled cases. Second, identity and temporal inconsistency can be invisible to the summary features used by the prediction model. A duplicated sensor identity and a single observation shifted 600 seconds into the past left the bound-based decisions unchanged. Third, the direct remedy for missing source evidence, rejection of automatic action, can reduce achieved remediation when the registered fallback is monitoring.

The results cannot support an unqualified recommendation either to reject or to accept corrupted telemetry. The strict gate had no unsupported mutating recommendations but its monitoring fallback yielded far fewer remediations. The naive selector sometimes repaired more exposures but selected mutating interventions using observations that were known, by construction, to violate source-quality requirements. The expert rule was strongest on remediations in the analyzed cases, but produced much greater legitimate-service disruption and several budget breaches.

The practical design problem is therefore **response to uncertainty**. An integrity gate needs a separately authorized escalation or containment route, with a measured service and security consequence. A human approval workflow, conservative restricted-access action or an independently corroborated reading may improve the choice, but none was measured here. Retrofitting such a policy to these already inspected outcomes and calling it confirmatory evidence would be invalid.

A subsequent experiment should preregister an alternative response, use fresh physical configurations and physically introduce telemetry failures before collection. It should measure when an operator receives an escalation, whether the selected action is authorized, and the security outcome after that escalation, rather than assigning success or safety to abstention by convention.

## VII. Limitations

The historical physical laboratory has one host environment and four Java enforcement processes. Its test-group outcomes were examined in earlier studies. Manipulating a copied observation does not guarantee that a real missing sensor would leave every other system state unchanged. Replayed source disruptions are not physical Kafka delivery failures, and their seeds cannot multiply the number of independent configurations. Historical monotonic times from a single runtime are not production time attestations. The expert rule, abstention fallback and model risk weighting are fixed laboratory comparators, not validated production policies. There is no evidence of field deployment, increased U.S. critical-infrastructure resilience or statistically established AI superiority.

## VIII. Conclusion

In a controlled replay of physically measured revocation interventions, a source-integrity gate eliminated automatic mutating recommendations based on deliberately corrupted telemetry. That property came at a substantial cost when abstention defaulted to monitor-only: for one missing source reading, the within-budget success count fell from 71/117 with an ungated model to 27/117 with strict admission and fallback monitoring. Numeric training-range checks did not identify every source-integrity failure, particularly stale timestamps and duplicated identities. The strongest fixed expert rule achieved more security remediations than the learned selector, though with substantially more service disruption. These findings do not establish superior AI defense or critical-infrastructure effectiveness. They identify a concrete unresolved engineering problem: combining trustworthy evidence admission with an effective, independently measured escalation policy.

## References

[1] R. Sommer and V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection," *2010 IEEE Symposium on Security and Privacy*, pp. 305–316, 2010. https://doi.org/10.1109/SP.2010.25

[2] D. Arp et al., "Dos and Don'ts of Machine Learning in Computer Security," *31st USENIX Security Symposium*, 2022. https://www.usenix.org/conference/usenixsecurity22/presentation/arp

[3] L. Breiman, "Random Forests," *Machine Learning*, vol. 45, pp. 5–32, 2001. https://doi.org/10.1023/A:1010933404324

[4] A. N. Angelopoulos and S. Bates, "Conformal Prediction: A Gentle Introduction," *Foundations and Trends in Machine Learning*, vol. 16, no. 4, pp. 494–591, 2023. https://doi.org/10.1561/2200000101

[5] M. Zaffran, A. Dieuleveut, J. Josse, and Y. Romano, "Conformal Prediction with Missing Values," *Proceedings of the 40th International Conference on Machine Learning*, PMLR 202, pp. 40578–40604, 2023. https://proceedings.mlr.press/v202/zaffran23a.html

[6] PREDICT-SHIELD. "Measurement integration defect: original learned-selector cohort voided because operator telemetry v2 was rejected," 2026. https://github.com/katlaang/predict-shield/blob/master/docs/evidence/VOID_AI_SELECTION_20261128_TELEMETRY_CONTRACT.md

[7] S. Rose, O. Borchert, S. Mitchell, and S. Connelly, "Zero Trust Architecture," NIST SP 800-207, 2020. https://doi.org/10.6028/NIST.SP.800-207

[8] PREDICT-SHIELD. Original measured defense laboratory and separately held model training and outcome streams, GitHub Actions run 44879497946. https://github.com/katlaang/predict-shield/actions/runs/44879497946

[9] PREDICT-SHIELD. "Measured telemetry-reliability study, full report, and provenance," November 28, 2026. https://github.com/katlaang/predict-shield/blob/research/telemetry-reliability-paper8/docs/evidence/MEASURED_PAPER8_TELEMETRY_RELIABILITY_20261128.md ; GitHub Actions run https://github.com/katlaang/predict-shield/actions/runs/46203156885

## Availability and ethics

The implementation and experiment protocol are openly versioned. CI runs retain numerical reports for a time-limited period; a permanent archival deposit and independent provenance audit are required before journal submission. The lab used disposable local credentials and did not scan or disrupt external systems. Trained pickle objects are not published without verifying licensing and safe distribution controls.
