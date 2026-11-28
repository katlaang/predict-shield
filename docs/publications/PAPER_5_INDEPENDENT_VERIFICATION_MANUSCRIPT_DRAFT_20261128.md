# When the Policy Authority Is Unavailable: Evidence-Scoped Verification of Automated Cyber Defenses Under Partial Failure

**Status:** Independent technical manuscript draft, 28 November 2026. Not submitted. Recorded Docker laboratory evidence is cited directly; no proof of general fault tolerance or critical-infrastructure field effectiveness is claimed.

**Authors:** To be confirmed.

## Abstract

Autonomous and automated security responses create a verification problem distinct from their action-selection problem: an endpoint may appear blocked while the authoritative policy state, the completeness of enforcement, or the effects on legitimate traffic remain uncertain. We study a verification design in which observations are bound to an explicit scope, timestamp and policy revision, and verification reports must preserve an INDETERMINATE outcome when the authoritative policy service cannot be queried. We implement witnesses over exact monitored node identities, separate observations of local behavior from authoritative policy truth, and preserve disruption and exposure intervals without imputing missing evidence.

In a disposable Kafka, Java and Docker laboratory, a recorded campaign executed two separately reset four-action batches under one stopped-policy-authority fault configuration. Across eight physical action replays, policy truth remained UNKNOWN and the verifier reported INDETERMINATE for every arm. A separately recorded durability campaign exercised three clean Docker authority stop/start cycles while preserving a previously revoked policy and trial identifier. Two online reaffirmations advanced the revision by two; all three outage windows remained UNKNOWN/INDETERMINATE. Measured gateway restrictions reduced observed gateway access exposure but caused substantial denial of authorized requests in the repeated-action pilot. These observations demonstrate conservative local laboratory reporting and specific restart behavior; they do not establish general failure-safety, full remediation, AI decision superiority, or operational viability in production critical infrastructure.

**Keywords:** cybersecurity verification; partial failure; policy authority; provenance; evidence integrity; adaptive defense; distributed systems; fail closed; controlled experiments.

## 1. Introduction

Modern automated defense frameworks increasingly couple a security decision with distributed enforcement. Even when the system can execute a restart, a gateway restriction, or a policy resynchronization, the subsequent claim that remediation has succeeded depends on evidence: what was requested, what physically happened, which endpoints were observed, whether the measurement covered the relevant scope, and whether the authoritative policy state was accessible.

The distinction matters in partial failure. When the control plane is offline, an HTTP rejection from one gateway might be evidence of a local denial, but it is not necessarily evidence that all target enforcement points have adopted the correct revoked policy. Likewise, the apparent absence of an unauthorized request in a short observation window is not proof that the underlying exposure was permanently removed.

NIST's Zero Trust Architecture distinguishes policy decision and policy enforcement components [1]. NIST SP 800-53 Rev. 5 and SP 800-53A describe assessment, monitoring and verification concerns [2,3]. The present engineering study examines a narrower mechanism question: how should a verifier report outcomes in a distributed security-control experiment when authoritative evidence is absent, inconsistent or stale?

Our contributions are: (1) an explicit separation between observed intervention, local enforcement evidence and authoritative correctness; (2) an evidence-scoped witness that binds exact node identity and policy revision; (3) a three-valued verdict that reserves INDETERMINATE for insufficient authority; and (4) a documented comparison of action observations and service disruption under physical, disposable-lab outages. The evidence does not show that an AI agent chose superior defensive actions; no AI selector was invoked in these specific physical campaigns.

## 2. System model and verification contract

### 2.1 Actors and evidence

The observed laboratory includes a policy authority, four enforcement targets, a gateway used to probe authorization behavior, and independent evidence-collection code. A trial identifies the intended policy operation, the exact target scope, and the revision to be checked. The verifier uses the following logically distinct records:

1. **Registered intervention:** intended action, targeted nodes and predeclared observation conditions.
2. **Execution witness:** an actual process restart, gateway restriction, unavailable resynchronization path or explicit no-action receipt.
3. **Local security and service observations:** gateway authorization outcomes, request counts, measured exposure windows, node-local policy metadata and elapsed observation time.
4. **Authority evidence:** current source-of-truth policy state and revision, or an explicit indication that those values are not available.

These records have different evidentiary weight. Execution of an action is not proof of its effectiveness. A local HTTP status may reflect gateway behavior but may not establish the policy state of a different enforcement node.

### 2.2 Three-valued verification

For a declared verification scope S and observation window T, the intended logic is:

- **VERIFIED:** every required independent evidence source is fresh, scoped and consistent with the specified policy outcome, including authoritative evidence where the policy requires it.
- **NOT VERIFIED:** admissible evidence demonstrates failure of the stated claim, within its scope.
- **INDETERMINATE:** the evidence is missing, ambiguous, contradictory, stale, or insufficient to make either of the above determinations.

In the implemented authority-outage protocol, absence of current authority truth forces an INDETERMINATE verdict for full policy verification. This does not mean the physical system is safe. It means there is insufficient independent evidence to assert the stronger outcome.

The verification records also distinguish **UNKNOWN policy truth** from any partial interval estimate of observed unauthorized access or legitimate-traffic disruption. A bounded measurement never automatically supplies a global policy verdict.

### 2.3 Scope binding and tamper checks

A pre-outage witness commits to the exact ordered node identities, trial identifier, revision, revocation flag and observation timestamp with a SHA-256 digest. During observation the program rejects missing, duplicated, extra or substituted targets and recomputes the digest to detect unintended changes to the in-memory witness. A gateway denial is downgraded to UNKNOWN if accompanying node-local policy metadata contradicts the supposed revoked state.

This hash is an **integrity check**, not a digital signature or source-authentication mechanism. It cannot certify a maliciously fabricated witness, guarantee evidence custody, or replace a live authoritative policy query. The exact design and tests are documented in [evidence record A](https://github.com/katlaang/predict-shield/blob/master/docs/evidence/AUTHORITY_OUTAGE_SCOPE_WITNESS_V2_2026_11_26.md).

## 3. Laboratory environment

The recorded experiments use a disposable Docker/Compose environment with physical Java enforcement processes and Kafka event transport. They do not target public sites or real critical-infrastructure operators. The interventions were carried out under stopped-authority conditions or across controlled clean restarts, with separately observed gateway requests.

We distinguish three types of evidence:

- **Unit/property-style interruption tests:** deterministic synthetic fixtures for malformed or interrupted persistence and inconsistent witness material.
- **Physical outage action tests:** actual process and gateway interventions while the authority is stopped.
- **Clean restart tests:** stop/start of the authority container and post-restart state checks.

The experiments do **not** cover arbitrary power loss, corrupted physical storage, attacker-controlled evidence producers, malicious insiders, general distributed partitions at scale, or full production recovery.

## 4. Recorded experiment 1: repeated four-action physical pilot

Two separately reset physical batches each ran four action arms: policy resynchronization, enforcer restart, gateway restriction and monitor-only. The shared fault configuration combined an earlier missed revocation event with a stopped policy authority. The experimental record is in [physical repeated outage pilot](https://github.com/katlaang/predict-shield/blob/master/docs/evidence/PHYSICAL_OUTAGE_REPEATED_PILOT_2026_11_14.md) and [GitHub Actions run 43626532168](https://github.com/katlaang/predict-shield/actions/runs/43626532168).

| Action | Observed unauthorized gateway exposure (seconds, sum across two batches; lower to upper) | Protected authorized request failures | Legitimate endpoint failures | Observed intervention |
|---|---:|---:|---:|---|
| Resynchronize policy | 2.400 to 2.420 | 0/20 | 0/20 | TRANSPORT_UNAVAILABLE |
| Restart enforcer | 2.274 to 3.488 | 2/20 | 4/20 | JVM_RESTART_OBSERVED |
| Restrict gateway | 0 to 0.009 | 16/20 | 0/20 | GATEWAY_RESTRICTION_ACCEPTED |
| Monitor only | 3.590 to 3.597 | 0/20 | 0/20 | NO_ACTION |

Each row aggregates two batches with 20 protected authorized requests and 20 legitimate endpoint requests. The values describe *the requests and time windows actually observed*; they are not probabilities of exploit occurrence.

The restriction arm sharply lowered gateway-observed unauthorized access during these batches, but also rejected 16/20 protected authorized requests. The restart produced independently observed JVM restart receipts but also nonzero legitimate endpoint failures. Because the source of authority was unavailable, the registered verifier returned policy truth UNKNOWN and verification INDETERMINATE across **all eight action records**. No unique globally successful remediation is established.

The action configuration was shared: eight replays are not eight independent sites or failure environments. The resynchronization arm was intentionally run as a mechanism control despite its transport being unavailable, not as a viable deployment policy during such an outage. No AI selector chose these actions.

## 5. Recorded experiment 2: exact-scope witness and measured outage integrity

In a separate stopped-authority workflow, the implementation exercised scope-bound witness verification and rejected contradictory node identity or local status. The evidence is [exact-scope witness record](https://github.com/katlaang/predict-shield/blob/master/docs/evidence/AUTHORITY_OUTAGE_SCOPE_WITNESS_V2_2026_11_26.md), [run 45920913347](https://github.com/katlaang/predict-shield/actions/runs/45920913347), and [action-integrity record](https://github.com/katlaang/predict-shield/blob/master/docs/evidence/AUTHORITY_OUTAGE_ACTION_INTEGRITY_2026_11_26.md).

An independent physical run [45923676494](https://github.com/katlaang/predict-shield/actions/runs/45923676494) executed the four interventions under a stopped authority. The diagnostic reported unauthorized allow-fraction bounds of 0.25 to 0.25 for resynchronization, 0 to 0.25 for restart, 0.25 to 0.25 for gateway restriction, and 0.25 to 0.25 for monitor-only. Because intervals overlapped and the authoritative source remained unavailable, it correctly returned no unique definite best action and no full VERIFIED status. These measurements refer to a *different physical run and scoring scope* from the repeated campaign in Section 4 and must not be pooled as if they were the same metric.

The test suite also guards against time-unit confusion, invalid measurement intervals and action receipts inconsistent with the registered action arm. These checks establish the behavior of a particular implementation and are not a formal proof of correctness under arbitrary failure modes.

## 6. Recorded experiment 3: authority restart and persistence

A separate physical run [45948455037](https://github.com/katlaang/predict-shield/actions/runs/45948455037) tested three clean Docker authority stop/start cycles with independent disposable lab credentials and separate containers. All three observed recoveries retained the same revoked policy and trial identity. Two online reaffirmations between restart cycles increased the measured revision by two. Each outage window retained policy truth UNKNOWN and a verifier verdict of INDETERMINATE.

The associated deterministic JUnit tests checked that an orphaned partially written policy temporary file was not accepted as authoritative and that successive higher-revision committed writes did not silently remove a revocation. Synthetic torn-file tests and physical clean restart observations are not equivalent evidence of power-loss durability.

Full traceable counts and artifact identifiers appear in [repeated authority durability record](https://github.com/katlaang/predict-shield/blob/master/docs/evidence/MEASURED_P1_AUTHORITY_DURABILITY_2026_11_27.md). Reported files include per-cycle outcomes and a summary. GitHub Action artifacts can expire and therefore require a separately preserved, rights-cleared research archive before publication.

## 7. Discussion

These campaigns suggest three practical distinctions for automated defense evaluation.

First, **execution is not remediation**. A received gateway-restriction command or a physical JVM restart shows a mechanism acted, not that the target policy is correct at every enforcement point.

Second, **denial at one interface is not necessarily verified security**. The gateway restriction reduced one measured exposure while increasing denial of legitimate requests, and this trade-off should be visible to the verifier and any future action selector.

Third, **uncertainty is an outcome**. When authority evidence is absent, an INDETERMINATE verdict is preferable to manufacturing positive evidence from stale data or apparently favorable observations. This is a safety-oriented reporting behavior, not evidence that the system has maintained uninterrupted protection.

A standalone scientific evaluation would need testable propositions concerning false VERIFIED rates under injected faults, evidence completeness, resistance to witness tampering, detection latency, and recovery behavior. The current physical campaigns establish a small set of witnessed behaviors in a single lab, rather than statistically estimating these quantities across varied infrastructure.

### Follow-up experimental design (not yet performed)

A confirmatory study should predefine multiple independent fault configurations, such as authority outage, stale revision, inconsistent node-local policy, delayed event delivery and incomplete witness scope. It should separately record (a) actual policy oracle truth, (b) independent probes, (c) service disruption, and (d) verifier claims, and score false VERIFIED and unjustified NOT VERIFIED separately from INDETERMINATE.

Comparator designs could include a verifier relying on local HTTP responses, a freshness-only verifier, and the scope-bound independent-evidence verifier. Tests should vary evidence latency, node count, non-faulty and faulty intervals, and adversarial witness changes. The same ground-truth oracle must be withheld from the verifier under test while retained for offline evaluation.

## 8. Threats to validity

**Scale:** Four enforcement targets and a small disposable lab do not establish behavior under geographically distributed operators or operational critical infrastructure.

**Independence:** The physical observations were collected in the same controlled lab. Separate code paths do not guarantee independently managed evidence custody or immunity to correlated failures.

**Sample size:** Two four-action batches share one fault configuration; three clean stop/start cycles do not characterize a crash-failure distribution.

**Scope:** A gateway observation is only one enforcement interface. Unauthorized access may remain possible via unobserved routes.

**Security:** An integrity digest without authentication cannot prevent forged witnesses. Additional mechanisms are needed to authenticate sensors, securely timestamp evidence, guard against replay and protect the policy authority itself.

**Outcome distinction:** Conservative verification does not imply automatically correct selection of defense actions. There is no AI performance or critical-infrastructure field-effectiveness result from these campaigns.

## 9. Conclusion

This study documents a concrete, reproducible mechanism for separating physical intervention, local security observations and authoritative policy verification. In the recorded authority-outage laboratory campaigns, the implementation consistently preserved UNKNOWN/INDETERMINATE when current authoritative evidence was missing, while retaining actionable information about measured gateway exposure and legitimate request disruption. Further preregistered and independently validated studies are necessary to show verification reliability under a wider failure distribution and to assess deployment effectiveness.

## References

[1] Rose, S., Borchert, O., Mitchell, S., and Connelly, S. (2020). *Zero Trust Architecture*. NIST SP 800-207. https://doi.org/10.6028/NIST.SP.800-207

[2] NIST. *Security and Privacy Controls for Information Systems and Organizations*. NIST SP 800-53 Revision 5. https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final

[3] NIST. *Assessing Security and Privacy Controls in Information Systems and Organizations*. NIST SP 800-53A Revision 5. https://csrc.nist.gov/pubs/sp/800/53/a/r5/final

[4] PREDICT-SHIELD. *Repeated authority-outage physical pilot*, 14 November 2026. https://github.com/katlaang/predict-shield/blob/master/docs/evidence/PHYSICAL_OUTAGE_REPEATED_PILOT_2026_11_14.md

[5] PREDICT-SHIELD. *Measured repeated authority outage and durability evidence*, 27 November 2026. https://github.com/katlaang/predict-shield/blob/master/docs/evidence/MEASURED_P1_AUTHORITY_DURABILITY_2026_11_27.md

[6] PREDICT-SHIELD. *Authority outage exact-scope witness and denial-evidence integrity*. https://github.com/katlaang/predict-shield/blob/master/docs/evidence/AUTHORITY_OUTAGE_SCOPE_WITNESS_V2_2026_11_26.md

## Submission checklist

Before submitting, add the research ethics and software/data availability statement, compare related peer-reviewed fault-tolerant verification systems, establish experimental replication beyond one configuration, inspect archived physical evidence, verify all denominator counts against raw non-sensitive measurements, and complete an independent technical review. No experimental results are to be fabricated or inferred from unit tests alone.
