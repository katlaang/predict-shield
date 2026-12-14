# V1 study: AI-selected response versus a fixed runbook

**Status: UNREGISTERED DRAFT.** Nothing is locked and no case has been scored. The feasibility run (`feasibility_validation.py`, workflow `v1-validation-feasibility.yml`) decides the open items in the last section. The protocol and code are then hash-locked before any held-out case is seen, as in the earlier registered studies.

## Scope

This study tests the framework's core sequence on authorized lab targets: identify a risk, assess and prioritize it, select a response under policy, execute the approved remediation, and independently verify the security and service outcome. It is the first study that measures the defense decision itself. Earlier lab runs showed that the path executes; they did not compare decisions.

## Question

For weaknesses that an established scanner validates on authorized lab applications, does the AI arm select more independently verified, policy-compliant risk-control outcomes within the same service-disruption budget than the fixed runbook?

## Units and data

- **Unit:** one validated finding, meaning a weakness that the pinned scanner reports inside the signed scope and that an independent reviewed check (for example DVWA's payload check) confirms before any response.
- **Targets:** deliberately vulnerable public applications run in CI from pinned commits (DVWA first; candidates include OWASP Juice Shop and WebGoat), each behind a real nginx front with the managed include.
- **Split by application.** Development applications are used to build and tune the AI arm's predictions. Held-out applications are scored once. No finding from a held-out application is seen before the lock.

## Arms

Both arms see the same pre-response evidence (scanner finding, route, frozen-model or fixture rank where a CVE exists, KEV membership, essential-route flag, available registered fix and mitigation renderings). Both go through the same action gate, signed approval, execution (`change_execution`) and verification.

- **Runbook:** `vulnerability_response.decide()` as merged at the lock commit.
- **AI:** the learned selector (`selector.select_action`, predicted residual risk and disruption per permitted action) with the model proposer (`action_proposer.ModelActionProposer`, local open-weight model, digest pinned) choosing among the gate-permitted near-best actions.

The gate removes the same prohibited actions in both arms. Neither arm can act outside it.

## Outcome taxonomy and independent oracle (must lock before scoring)

**Never equate a missing scanner alert with a repaired vulnerability.** The response class is registered in advance for each case, and both arms face the *same* security objective and disruption budget:

- **VULNERABILITY_ELIMINATED:** An independently established exploit-reproduction check fails on the actual origin after a patch or configuration repair, while legitimate behavior still functions. Scanner disappearance alone is insufficient.
- **EXPOSURE_CONTAINED:** The original weakness may still exist, but an independently measured deployment-path check demonstrates that the approved boundary prevents the attack path. The check must cover exact, slash-suffixed, subpath and bypass candidates, and compare the origin where possible. This is *containment*, **not** proof of elimination.
- **MITIGATION_VERIFIED:** An independently reviewed mitigation-specific behavior check establishes the security property and permitted service operation, without claiming removal of vulnerable code.
- **UNVERIFIED / ROLLED_BACK / DISRUPTION_EXCEEDED / NOT_APPLICABLE:** Retain all outcomes with reason codes, including inconclusive verification, scanner errors and refusal by policy.

**Primary paired endpoint:** The predeclared, independently verified risk-control objective is met *and* the held-out service-disruption budget is respected. An escalation or blocked action is not counted as a successful verified defense; disclose safety refusals and necessary abstentions separately. An unknown security outcome is not quietly counted as remediated.

**Disruption:** The share of registered health probes (including essential routes and legitimate workflows) that fail after the response. The probe inventory, traffic volume, acceptance bounds and independent verifier are frozen before scoring. Record baseline availability and compare to post-action availability on both arms.

**Secondary endpoints:** Report elimination, containment and mitigation **separately**, along with rollback frequency, necessary escalation, time to a confirmed security outcome, scanner request burden, and failed legitimate requests. Do not combine categories into a claim of patched vulnerabilities.

**Feasibility observation:** The DVWA + nginx Nuclei run in CI detected one time-based SQL injection finding before quarantine and none through the quarantined route afterward. The route returned HTTP 403. The change used the fixed runbook, not a learned AI selector, and the origin's vulnerability was not removed. Record this as lab exposure containment, not as vulnerability remediation or AI decision-value evidence.

## Experimental design and inference

- **H1:** AI selection increases the paired composite verified risk-control success rate relative to the frozen deterministic runbook, subject to the identical disruption budget and policy gate. This tests the *selection decision*, not scanner integration.
- The two arms start from separately reset, identical pinned application states. Randomize arm execution order per case; require an independent reset and confirm baseline reproducibility between arms. Freeze exact actions/available alternatives, model weights, prompts and feature provenance before holdout access.
- Register all eligible findings and the permitted action sets *before* scoring. A case with only one allowed action provides no information about AI selection and must be marked nondiscriminating by a predeclared rule rather than excluded opportunistically after outcomes are known.
- Require multiple genuinely distinct held-out application clusters. Correlated findings and repeated attack payloads on one app are not independent observations. Report the number of distinct apps, findings and discordant pairs.
- Pair by underlying weakness, calculate the difference in success rates, a 95% cluster-bootstrap interval by held-out application (10,000 resamples, fixed seed), and an exact McNemar comparison for discordant pairs. Support H1 **only** when the prespecified interval's lower bound exceeds zero and minimum independence/size gates are met. With too few app clusters or discordant pairs, results are descriptive even when a request-level test appears significant.
- Define the minimum independent applications, eligible cases, discordant-pair requirement, primary estimand, baseline scoring and uncertainty plan at lock. No retrospective choice of alert budget, disruption cutoff, case eligibility or result category.
- Negative, null, abort and void results remain auditable. The signed safety gate is identical for both arms. Report when it forces the same choice; that is a structural tie, not evidence of AI superiority.

## Safety

Every scan requires an owner-signed scope with allowed tiers, rate limits, a time window and blocked out-of-band callbacks. Intrusive scanning runs only on explicitly isolated, authorized laboratory targets. A signed URL list or post-hoc filtering is **not** network enforcement: redirects, additional template requests, direct sockets and alternative origins must be denied at the **egress boundary before any packet is sent**. Scanners must run in an actual network-isolated container/namespace, with an origin/path-scoped egress gateway, and tests must prove the gateway blocks forbidden paths, origins and direct connections. If this boundary is unavailable or unverified, **no active scan runs**. Do not claim the existing direct-execution feasibility run established that boundary. No new exploit code is written; only reviewed, pinned scanner templates are used.

## Open before lock (decided by feasibility)

1. Which held-out applications and modules yield validated findings, and how many: this sets the minimum size.
2. Whether each finding has more than one permitted response (fix rendering, configuration mitigation, quarantine, escalate). With a single permitted response the arms cannot differ, so those findings are excluded before the lock.
3. The disruption budget and the health-probe set per application.
4. Scanner version and template commit (recorded by the feasibility run), model digest, and prompt fingerprint.
5. Whether the AI arm's predictions can be trained on development applications alone without overfitting.
6. Demonstrate network-isolated egress enforcement *before* further active tests, with a full redirect/secondary-request/direct-socket negative suite.
7. Specify independent origin and deployment-path checkers, classify suppression versus elimination, and lock safety budgets.
8. Freeze eligible alternative-action cases, held-out application clusters and the minimum information needed for valid statistical inference.
