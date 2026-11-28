# Robustness of Learned Cyber Defense Recommendations to Incomplete and Inconsistent Operator Telemetry: A Controlled Replay Study

**Original experimental research manuscript, draft 1.** Not submitted. Numerical results below are limited to explicitly verified input counts; the results section is held open pending the first registered study report. Do not describe this work as a field evaluation or a new prospective physical attack experiment.

**Author:** Eunice Kamau  
**Affiliation:** University of the Cumberlands, Williamsburg, Kentucky, USA

## Abstract

Security automation depends on the quality of observations available before an intervention. A learned defense selector may infer that a particular action will reduce exposure and service disruption, but its recommendation can become unreliable if telemetry is missing, stale, or wrongly attributed to another enforcement point. We investigate this failure mode by modifying copies of operator observations obtained during an earlier physical policy-revocation experiment. The intervention changes the *decision input* while preserving the original independently measured physical action outcomes, allowing paired comparisons without fabricating remediation labels. We study a random-forest outcome predictor under three admission policies (no telemetry validation, numeric distribution bounds, and explicit source-integrity admission) and compare it with a fixed expert restart rule and monitor-only policy. The experiment contains six predeclared observation conditions and three deterministic placements per corruption type, with evaluation clustered by original configuration. The first source audit found 60 test episodes, 39 with four valid sensor readings and 21 with an existing missing reading. **Outcome results and conclusions will be inserted only after the registered experiment completes and its evidence report has been independently checked.** This paper distinguishes avoiding unsupported automatic recommendations from achieving actual remediation and reports the operational cost of abstention.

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

**Pending first registered execution.** This section will be completed only from the immutable GitHub Actions report generated by the committed protocol and code. Planned tables:

- Table I: Original source completeness and admission by configuration.
- Table II: Verified-success, abstention and service failure counts for all policies and all six conditions.
- Table III: Paired configuration-level effects with 95% bootstrap intervals.
- Figure 1: Telemetry admission and outcome evaluation architecture.
- Figure 2: Matched security-success and intervention-coverage tradeoff.
- Figure 3: Distributions of decisions under corrupted inputs, with naturally incomplete cases shown separately.

Do not insert numerical performance values from a simulated example or unrelated experiment.

## VI. Discussion

The primary research interpretation is conditional. If a source-admission gate reduces unsupported mutating recommendations at the cost of additional unresolved exposures, that is an evidence-quality and intervention-coverage tradeoff. If the learned model's existing numeric missingness and out-of-distribution handling performs equally well, the extra admission contract may offer limited operational benefit in this laboratory. If a transparent expert restart rule produces more successful, within-budget remediations, the added learned decision complexity is not supported on this sample. All three outcomes are scientifically informative when reported without selection.

A future independent experiment should inject telemetry loss and mismatch *physically* while recording delivery times and consumer health, then freeze model and source contract before the first new outcome is observed. External operator data would require authorization, independently adjudicated outcomes and privacy review.

## VII. Limitations

The historical physical laboratory has one host environment and four Java enforcement processes. Its test-group outcomes were examined in earlier studies. Manipulating a copied observation does not guarantee that a real missing sensor would leave every other system state unchanged. Replayed source disruptions are not physical Kafka delivery failures, and their seeds cannot multiply the number of independent configurations. Historical monotonic times from a single runtime are not production time attestations. The expert rule, abstention fallback and model risk weighting are fixed laboratory comparators, not validated production policies. There is no evidence of field deployment, increased U.S. critical-infrastructure resilience or statistically established AI superiority.

## VIII. Conclusion

**To be written after experiment completion and independent audit.** The conclusion must match the observed results, including negative or inconclusive findings.

## References

[1] R. Sommer and V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection," *2010 IEEE Symposium on Security and Privacy*, pp. 305–316, 2010. https://doi.org/10.1109/SP.2010.25

[2] D. Arp et al., "Dos and Don'ts of Machine Learning in Computer Security," *31st USENIX Security Symposium*, 2022. https://www.usenix.org/conference/usenixsecurity22/presentation/arp

[3] L. Breiman, "Random Forests," *Machine Learning*, vol. 45, pp. 5–32, 2001. https://doi.org/10.1023/A:1010933404324

[4] A. N. Angelopoulos and S. Bates, "Conformal Prediction: A Gentle Introduction," *Foundations and Trends in Machine Learning*, vol. 16, no. 4, pp. 494–591, 2023. https://doi.org/10.1561/2200000101

[5] M. Zaffran, A. Dieuleveut, J. Josse, and Y. Romano, "Conformal Prediction with Missing Values," *Proceedings of the 40th International Conference on Machine Learning*, PMLR 202, pp. 40578–40604, 2023. https://proceedings.mlr.press/v202/zaffran23a.html

[6] PREDICT-SHIELD. "Measurement integration defect: original learned-selector cohort voided because operator telemetry v2 was rejected," 2026. https://github.com/katlaang/predict-shield/blob/master/docs/evidence/VOID_AI_SELECTION_20261128_TELEMETRY_CONTRACT.md

[7] S. Rose, O. Borchert, S. Mitchell, and S. Connelly, "Zero Trust Architecture," NIST SP 800-207, 2020. https://doi.org/10.6028/NIST.SP.800-207

[8] PREDICT-SHIELD. Original measured defense laboratory and separately held model training and outcome streams, GitHub Actions run 44879497946. https://github.com/katlaang/predict-shield/actions/runs/44879497946

## Availability and ethics

The implementation and experiment protocol are openly versioned. CI runs retain numerical reports for a time-limited period; a permanent archival deposit and independent provenance audit are required before journal submission. The lab used disposable local credentials and did not scan or disrupt external systems. Trained pickle objects are not published without verifying licensing and safe distribution controls.
