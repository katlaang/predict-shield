# Measured Paper 8 experiment: telemetry integrity under controlled observation corruption

**Run:** [46203156885](https://github.com/katlaang/predict-shield/actions/runs/46203156885), completed SUCCESS on 2026-11-28.  
**Artifact:** paper8-telemetry-reliability-measured-report, artifact ID 15285879639. JSON contains 3,225 matched policy-case records and all 13-group paired cluster estimates.  
**Registered protocol:** experiment-d/telemetry-reliability/PROTOCOL_20261128.md.  
**Scientific status:** original controlled **offline input perturbation** of existing measured physical lab outcomes, not an independent prospective physical fault experiment. No learned selector was physically dispatched.

## Source and model integrity

- Original independent four-stream physical evidence: GitHub Actions run 44879497946, artifact mechanism-scored-records.
- Hash over sorted pre-action, verification, operations and oracle JSON files with path binding: SHA-256 363d16925be9ba540d3ad62ae8f1d963aa68eb61a2ea602cc6c28d9a2745178e.
- Trained local RandomForestRegressor bundle hash: SHA-256 87208240dbea19b34c4a5ac067639ac9cdb484b2de8f1985dbbcd143d4fe3b39. It matches previously measured lab model provenance; it was trained from original 60 training configurations and calibrated from 20 separate configurations.
- Historical held-out model security-exposure grouped interval coverage was 70% against nominal 90%; failed-request grouped coverage 90%. This does not confer a safety guarantee.
- Source test episodes: 60 across 20 configuration IDs. Original operator data had 39 fully observed four-node episodes (13 configuration IDs) and 21 episodes with a naturally missing node reading. All four physical action arms per episode were preserved and matched by source identity.
- Complete-source experimental cases: 39 clean episodes + 5 corruption conditions × 3 deterministic placements × 39 episodes = 624 input cases. Natural-incomplete-source subgroup: 21 cases separately. Five policies per input case = 3,225 recorded policy-case rows.
- All extra seed placements are correlated synthetic manipulations of the same original physical episode. There were only 13 configuration clusters in the controlled corruption subset.

## Main results

The criterion for success required both oracle-verified resolution and measured legitimate-request failures no greater than the original permitted budget. An abstention was scored as the actual monitor-only physical action outcome, not a verified repair.

| Input condition | Number of input cases | AI naive: successful within budget | Existing AI bounds policy | AI with strict telemetry contract | Expert restart if authorized | Monitor only |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Complete, unaltered | 39 | 23 | 23 | 23 | 32 | 9 |
| One reading missing | 117 | 71 | 71 | 27 | 96 | 27 |
| Three readings missing | 117 | 69 | 27 | 27 | 96 | 27 |
| Simulated all-missing schema mismatch | 117 | 63 | 27 | 27 | 96 | 27 |
| One timestamp shifted by 600 seconds | 117 | 69 | 69 | 27 | 96 | 27 |
| One node identity duplicated | 117 | 69 | 69 | 27 | 96 | 27 |
| Naturally incomplete source, not synthetically corrupted | 21 | 5 | 5 | 3 | 6 | 3 |

**Key negative result:** The strict telemetry contract rejected every deliberately corrupted complete-source input and thus issued zero automatic interventions based on those inputs, but its monitor-only fallback had just 27/117 within-budget remediations per corruption condition. The naive AI achieved 63–71/117. Rejection reduced unsupported interventions while often increasing unresolved exposure. It is **incorrect** to claim the strict contract improved overall security effectiveness.

The existing numeric-bounds safeguard made the same decisions as naive AI for one missing reading, a stale timestamp, and a duplicated identity; it abstained on all three-missing and all-missing cases. Thus numeric OOD checks alone did not identify the provenance defects that leave summary features unchanged.

### Configuration-cluster contrasts

Paired mean success-rate difference (strict contract minus naive model), averaged over 13 configurations, with 10,000 configuration-bootstrap resamples:

| Corruption | Difference | Exploratory 95% bootstrap percentile interval |
| --- | ---: | ---: |
| One missing reading | −37.61 percentage points | −66.67 to −14.53 |
| Three missing readings | −35.90 | −62.39 to −13.68 |
| Simulated schema mismatch | −30.77 | −53.85 to −7.69 |
| Stale timestamp | −35.90 | −61.54 to −12.82 |
| Duplicate node identity | −35.90 | −61.54 to −12.82 |

These intervals describe uncertainty across the 13 selected source-complete laboratory configurations, not additional independent attack scenarios. The source-complete subset was selected by availability of complete readings; generalizing to all original 20 configurations is not justified. Do not interpret the interval as a confirmatory superiority test.

### Security and disruption tradeoff

For 117 one-reading-missing cases:

- Naive AI: 71 verified within-budget successes, 0 abstentions, **95 mutating recommendations on corrupted input**, 322 measured failed legitimate requests, and 33 mutating proposals that either failed to remediate or exceeded the budget.
- AI with strict contract: 27 successes, 117 abstentions, 0 mutating recommendations on corrupted input, 0 failed requests under monitor fallback, **90 episodes in which the fallback did not resolve exposure**.
- Expert restart-if-authorized: 96 successes, no abstentions, 930 failed legitimate requests, 3 budget breaches; the remaining results were monitor-only where restart was unauthorized.

Across the other conditions, naive AI made 24–84 or more mutating recommendations on corrupted evidence (condition-specific exact figures in the JSON). The strict contract made none. This is an integrity property enforced by the admission rule, not evidence of AI learning or a superior outcome-prediction model.

On 39 original clean episodes, the AI achieved 23/39 within-budget successes and 90 total failed legitimate requests; expert restart achieved 32/39 successes but produced 310 failed legitimate requests and one budget breach. Thus a strong rule outperformed the learned selector on security resolution, with greater disruption. No AI superiority is established.

### Natural incomplete subgroup

On 21 original episodes with a naturally missing operator reading, the AI and bounds policy each achieved 5 within-budget successes; strict admission with monitor fallback achieved 3; expert rule achieved 6 but incurred 390 failed requests. This is observational, not an independently randomized corruption comparison.

## Mechanism, limits and next study

The result demonstrates a failure of the **monitor-only fallback under loss of input confidence**, not a mathematical failure of rejecting corrupted evidence. An abstaining agent needs a separately authorized response, such as escalation to an operator or a restricted containment playbook. Neither a person-in-the-loop escalation outcome nor a safer fallback was physically measured in this experiment, and no efficacy is claimed.

Remaining validity limits:
1. All security and disruption outcomes came from prior physical lab records that were already examined for another study.
2. Only 13 of the original 20 test configurations provided all four original observations and entered the controlled corruption subset; missingness is unlikely to be random.
3. All corrupted readings were constructed offline. No physical injection of Kafka delay, sensor compromise, time synchronization failure, or parser incompatibility occurred during this experiment.
4. Four Java enforcement processes on one disposable host do not represent a field deployment.
5. The old sensor records had monotonic timestamps but no signed source identity, epoch timestamp, or explicit schema-version field; identity checks relied on names recorded in trusted local files.
6. The risk model itself had insufficient security interval calibration on historical held-out groups.
7. No model was tuned to these results; every negative result is retained.

**Publication conclusion:** This is a documented experimental finding about the tradeoff between evidence rejection and remediation, not a success claim for strict gating or AI selection. A stronger follow-up must preregister a nontrivial *response to uncertainty* (including correct escalation), collect genuinely new physical fault configurations, and preserve independent oracle judgments. **AI decision superiority and critical-infrastructure effectiveness remain unproven.**
