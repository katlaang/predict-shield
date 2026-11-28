# Research Paper Portfolio: Distinct Experimental Contributions

**Editorial planning document, 28 November 2026.** This document is a publication roadmap, not a claim of completed experiments. Each paper must have a distinct hypothesis, protocol, experimental unit, outcome and comparison. No paper may recycle results as if they were an independent study.

## Paper 1: Benign-Only Web Attack Detection

**Working title:** *Benign-Only Web Attack Detection Under Application Distribution Shift: Benchmarks, Production Logs and Independent Alert Review*

**Research question:** Does a detector trained on benign web input behavior identify malicious inputs on unfamiliar web applications, and how do the results compare with OWASP CRS, libinjection and supervised baselines?

**Distinct experimental unit:** HTTP requests and web input contexts; not CVE forecasting dates.

**Evidence already in the project:** Superviz26 controlled benchmark results, several comparison methods, Indonesian organization log analysis and the failed v3.2 external-validity test. The original manuscript source is not yet integrated into this repository. See [measured real web logs](https://github.com/katlaang/predict-shield/blob/master/docs/evidence/MEASURED_REAL_WEB_LOGS_2026_11_27.md) and the [separate external-validity manuscript insert](https://github.com/katlaang/predict-shield/blob/master/docs/publications/REAL_WEB_LOGS_EXTERNAL_VALIDITY_MANUSCRIPT_SECTION_20261127.md).

**Essential limitations:** Rule agreement is not independently adjudicated truth; detector alerts cannot be used as their own labels; performance on novel real attack families, benign traffic shift and unseen sites must be independently evaluated. The negative v3.2 result must remain visible.

**Planned paper sections:** motivation; benign-only model and training; controlled datasets; rule baselines; real-log distribution shifts; independently verified labels; failure analysis; deployment limitations; reproducibility.

**Current draft status:** existing manuscript and section insert; complete final source integration and original-paper revision outstanding.

## Paper 2: KEV Listing Forecasts

**Working title:** *Forecasting Future CISA KEV Catalog Additions with Time-Indexed Vulnerability Intelligence: An Evaluation Against EPSS*

**Research question:** Does a learned ranking based on dated public vulnerability intelligence improve top-100 forecasting of future CISA KEV catalog additions over EPSS, and does it add information beyond EPSS as an input?

**Distinct experimental unit:** CVE-month prediction, with a fixed 30-day future catalog-addition label, not measured attack attempts.

**Evidence:** original registered protocol, frozen historical model and report, dated prospective December forecast. See [manuscript draft](PAPER_2_KEV_FORECASTING_MANUSCRIPT_DRAFT_20261128.md) and [PR #208](https://github.com/katlaang/predict-shield/pull/208).

**Publication blocker:** historical EPSS availability violates the stated midnight information cutoff; ICS indicator may be future-derived; CVSS tie-handling and temporal uncertainty require transparent sensitivity analyses. The original report must be preserved.

**Current draft status:** complete initial manuscript draft, explicitly provisional.

## Paper 3: Automated Contextual Cybersecurity Risk Assessment

**Working title:** *Graph-Aware AI Risk Prioritization for Distributed Services Under Incomplete Asset and Vulnerability Evidence*

**Research question:** Given a known asset inventory and dated vulnerability intelligence, does a learned graph-aware risk ranker better prioritize *independently observed consequences* than CVSS-only, EPSS-only and predefined risk aggregation?

**Distinct experimental unit:** asset-vulnerability-time records with asset exposure and independently adjudicated consequences. Do not reuse KEV-listing outcomes as though they were asset-level incidents.

**Proposed protocol:**
1. Build a reproducible authorized network inventory and graph with running workloads, dependencies, reachability and dated SBOM-to-asset mappings.
2. Define independent future risk outcomes: exploitation exposure, verified exploit path, or measured impact in a controlled fault-injection/sandbox exercise. Keep those distinct and report which endpoint was tested.
3. Compare CVSS, EPSS, EPSS plus explicit exposure, rule-based prioritization, a simple supervised reference, and the proposed graph-aware model.
4. Use temporal and asset/site holdouts. Hide future graph edges and remediation outcomes from prediction-time inputs.
5. Report precision/recall under equal intervention budget, ranking utility, calibration, coverage under missing inventory, and uncertainty.

**Research novelty to test, not assert:** Whether learned network relationships add measurable value beyond vulnerability-only scores, and whether uncertainty-aware abstention is safer when assets are unobserved.

**Existing basis:** prototype risk-evidence work and physical ISP graph explorations; these do not yet establish an independently held-out asset-risk prediction result.

**Paper structure:** introduction; prior graph-based risk prioritization; formal asset-risk labels; graph construction; models and ablations; held-out topology experiment; uncertainty; limitations.

**Status:** protocol and data preparation required; no publication-ready result.

## Paper 4: Policy-Constrained AI Defense Selection

**Working title:** *Evaluating Learned Cyber Defense Selection Under Independently Enforced Safety and Service-Disruption Constraints*

**Research question:** Does an AI defense selector choose interventions that achieve better independently measured security outcomes than a registered expert ladder and fixed policies without violating operational disruption budgets?

**Distinct experimental unit:** physical intervention opportunity across prespecified fault configurations and independent resets; not web attack detection or a KEV ranking.

**Proposed outcomes:** confirmed remediation, unauthorized-access exposure, legitimate request failures, escalation correctness, and verifier status. False VERIFIED must be treated separately from uncertainty and from operational availability.

**Required baselines:** preregistered expert policy, simpler deterministic heuristics, no-action and other eligible intervention policies, scored with identical observable evidence and safety thresholds. Do not allow the AI to choose a different difficulty distribution.

**Research safeguards:** preserve registered 16-configuration pilot and the one confirmatory main cohort as different samples, never count duplicate seeded runs as independent data, separately report missing telemetry, enforce independent policy guard, and perform confirmatory analysis only on valid observed trials.

**Existing basis:** registered physical experiments and open work around [PR #196](https://github.com/katlaang/predict-shield/pull/196). Prior exploratory results cannot establish AI superiority; main confirmatory results must be verified before manuscript conclusions.

**Paper structure:** constrained decision problem; intervention options; independent authorization; baselines; protocol and physical infrastructure; causal outcome metrics; confirmatory results; uncertainty and negative outcomes.

**Status:** manuscript methods draft only until registered confirmatory results are available.

## Paper 5: Independent Outcome Verification

**Working title:** *When the Policy Authority Is Unavailable: Evidence-Scoped Verification of Automated Cyber Defenses Under Partial Failure*

**Research question:** Can scope-bound, authority-aware verification avoid falsely labeling incomplete physical evidence as successful remediation across controlled partial failures?

**Distinct experimental unit:** authority-outage observation, targeted witness, verification record, and independently recorded physical action/restart.

**Evidence:** two repeated four-action physical batches in one configuration, an exact-scope witness campaign, three clean authority restarts, and synthetic torn-write tests. [Full manuscript draft](PAPER_5_INDEPENDENT_VERIFICATION_MANUSCRIPT_DRAFT_20261128.md).

**Publication blocker:** confirmatory multi-fault validation, independent source authentication and source-observation coverage; current evidence does not justify claims of comprehensive outage safety.

**Status:** complete initial manuscript draft grounded in measured lab events, with explicitly identified follow-up study.

## Paper 6: Critical-Infrastructure Network Application

**Working title:** *AI-Assisted Threat Detection, Risk Forecasting and Policy-Governed Defense in an Emulated Broadband Operator Network*

**Research question:** How do different security mechanisms behave when deployed across realistic ISP network components, under controlled link, routing, policy and service-availability failures?

**Distinct experimental unit:** an independently reset scenario in a network topology, not the synthetic HTTP benchmark or generic distributed policy lab.

**Proposed testbed:** authorized isolated virtual routers, simulated customer access infrastructure, service endpoints, observable telemetry, network event transport, inventory and policy points. BGP routing and DDoS traffic should be simulated only within permitted lab address space. SNMPv3 or gNMI collection, topology changes, physical ingress paths and denial-of-service controls require their own validated ingestion contracts.

**Planned baselines:** conventional routing/ACL response, detection-engineering rules, CVSS/EPSS-based triage for known vulnerabilities, expert policy and AI model. Independent observer measures packet delivery, service continuity, unauthorized reachability and response effects.

**Required caution:** A virtual ISP network is a lab, not proof of real utility or resilience for US critical-infrastructure operators. Public-sector or commercial utility claims require operator-grounded validation.

**Status:** sector-specific evaluation design only. No completed real ISP or energy-sector field trial established.

## Cross-paper publication safeguards

- Separate data units, hypotheses, source provenance and evaluation outcomes for each paper.
- Label exploratory trials, valid holdouts, invalid telemetry and prospective results separately.
- No cherry-picking or retraining on confirmatory holdout outcomes.
- Publish negative findings and exact baselines, not just attractive headline accuracy.
- Resolve source licensing, permission, privacy and reproducibility before public artifact release.
- If studies reuse shared software infrastructure, identify that shared apparatus explicitly without duplicating experimental results as new evidence.
- Keep every manuscript independently reviewable. A later integration paper should test cross-module benefits using a separately registered experiment, not merely aggregate results from these six papers.

## Suggested drafting sequence

1. Complete Paper 2 point-in-time sensitivity and obtain prospective observations.
2. Advance Paper 5 from the recorded mechanism evidence into a larger, preregistered verification study.
3. Revise the existing Paper 1 manuscript using external adjudication, especially around proxy disagreement.
4. Write Paper 4 results only after the physical confirmatory protocol completes and is independently audited.
5. Build Paper 3's asset-level outcome dataset and sector-specific Paper 6's authorized testbed.

As of 28 November 2026, **AI decision superiority and real critical-infrastructure effectiveness remain unproven.**
