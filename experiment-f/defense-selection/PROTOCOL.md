# V1 study: AI-selected response versus a fixed runbook

**Status: UNREGISTERED DRAFT.** Nothing is locked and no case has been scored. The feasibility run (`feasibility_validation.py`, workflow `v1-validation-feasibility.yml`) decides the open items in the last section. The protocol and code are then hash-locked before any held-out case is seen, as in the earlier registered studies.

## Scope

This study tests the framework's core sequence on authorized lab targets: identify a risk, assess and prioritize it, select a response under policy, execute the approved remediation, and independently verify the security and service outcome. It is the first study that measures the defense decision itself. Earlier lab runs showed that the path executes; they did not compare decisions.

## Question

For weaknesses that an established scanner validates on authorized lab applications, does the AI arm produce more verified remediations within the same service-disruption budget than the fixed runbook?

## Units and data

- **Unit:** one validated finding, meaning a weakness that the pinned scanner reports inside the signed scope and that an independent reviewed check (for example DVWA's payload check) confirms before any response.
- **Targets:** deliberately vulnerable public applications run in CI from pinned commits (DVWA first; candidates include OWASP Juice Shop and WebGoat), each behind a real nginx front with the managed include.
- **Split by application.** Development applications are used to build and tune the AI arm's predictions. Held-out applications are scored once. No finding from a held-out application is seen before the lock.

## Arms

Both arms see the same pre-response evidence (scanner finding, route, frozen-model or fixture rank where a CVE exists, KEV membership, essential-route flag, available registered fix and mitigation renderings). Both go through the same action gate, signed approval, execution (`change_execution`) and verification.

- **Runbook:** `vulnerability_response.decide()` as merged at the lock commit.
- **AI:** the learned selector (`selector.select_action`, predicted residual risk and disruption per permitted action) with the model proposer (`action_proposer.ModelActionProposer`, local open-weight model, digest pinned) choosing among the gate-permitted near-best actions.

The gate removes the same prohibited actions in both arms. Neither arm can act outside it.

## Outcomes

- **Verified remediation (primary).** After the response, the scanner retest with the same inputs reports no in-scope finding for that weakness, and the independent reviewed check confirms the weakness no longer works.
- **Disruption.** The share of registered health probes (other application pages and essential routes) that fail after the response. The budget is fixed before the lock.
- **Primary composite:** verified remediation with disruption within budget.
- **Secondary:** rollbacks, escalations to a person, time to verified state, and requests sent by the scanner.

## Hypothesis and analysis

- **H1:** the AI arm's composite success rate exceeds the runbook's on held-out findings.
- Paired by finding. Report the difference in success rates with a 95% interval from a cluster bootstrap over applications (10,000 resamples, seed fixed at lock), plus an exact McNemar test on discordant pairs. H1 is supported only if the interval's lower bound is above zero.
- **Minimum size:** if fewer validated held-out findings exist than the number fixed at lock, results are reported descriptively and no hypothesis is tested.
- Negative and null results are reported. Void runs are kept with their reasons.

## Safety

Every scan runs under an owner-signed scope with an allowed tier list, rate limits, a time window and out-of-band callbacks disabled. Intrusive scanning runs only on lab targets. No exploit code is written for this study; only the scanner's public template library is used.

## Open before lock (decided by feasibility)

1. Which held-out applications and modules yield validated findings, and how many: this sets the minimum size.
2. Whether each finding has more than one permitted response (fix rendering, configuration mitigation, quarantine, escalate). With a single permitted response the arms cannot differ, so those findings are excluded before the lock.
3. The disruption budget and the health-probe set per application.
4. Scanner version and template commit (recorded by the feasibility run), model digest, and prompt fingerprint.
5. Whether the AI arm's predictions can be trained on development applications alone without overfitting.
