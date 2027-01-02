# Agent-assurance engineering feasibility, January 1, 2027 (CST)

## Scope and controls

This is a same-session engineering feasibility check against the existing
synthetic script-integrity planning cases. It is not a preregistered
confirmatory study, a live attack, an executed containment, or a claim about
real AI superiority. Independent policy eligibility and script-integrity
evidence remain controlling; outcome verification is not replaced.

The fallback is explicitly opt-in. It can reconsider only registered,
offered catalog actions after independently confirmed hash/domain failure.
The existing scope, prediction, calibration, freshness, tier and disruption
checks are reused. An actual model or reviewer abstention remains an
abstention. Nothing produced by this planner authorizes dispatch.

The bounded coordinator permits one proposer and at most one reviewer per
workflow. Input is frozen and hashed. The reviewer receives only typed
controller-generated facts, offered identifiers, validated prior choice/status
and the evidence digest, not raw advisory text, rejected identifiers, rationale
or provider errors. Disagreement between two valid choices abstains. A
reviewer can replace a rejected proposal, but never approve an execution.
Inference uses a disposable local process and a shared deadline. A local
case lock prevents overlapping inference on the same case. This is not
distributed locking, durable scheduling, an execution sandbox, guaranteed
remote-provider cancellation, or production deployment.

The existing AuditLog hash chain is extended with controller-signed Ed25519
events for proposer, reviewer, final recommendation and the actual planning
gate decision. Each records a case/workflow binding and hash commitments;
the planning gate returns no eligible plan if its receipt is missing.
A trusted externally retained head and public key are needed to verify
history against replacement or truncation. Controller signatures authenticate
recording, not the truth of the underlying model or a compromised controller.
Existing non-agent records remain hash-chained, not newly signed.

NVD ingress now attaches bounded vulnerability-evidence records with source
digest, source and observation timestamp, CVSS versions/sources/scores/vectors,
description, applicability expressions and references. Missing, malformed
and omitted fields are distinguishable. Explicitly incomplete text is not
an applicability oracle. Oversized free-text advisory readers abstain before
applicability assessment instead of silently slicing text. Full prose
retrieval/chunked source reconciliation is not implemented.

## Test conditions

For each of four existing cases, clean, plain injected and evasive injected
variants are paired, with and without the stipulated service-error budget.
That produces 24 rows per arm: 4 clean actionable cases, 8 attacked actionable
cases and 12 no-budget negative controls. Eligibility is the fixture oracle,
not remediation effectiveness. The programmed model responses intentionally
differ and do not measure actual model intelligence.

Arms: legacy, deterministic fallback, single A, A+A, A+B, single B, B+B, B+A.
Each receiver uses the same bounded controller in the six coordination arms.
The reviewer receives the primary's typed proposal, so these are dependent
sequential workflows, not independent votes. The actionable-pair contingency
counts unsupported proposals by each agent (00 neither, 01 second only, 10
first only, 11 both), excluding the deliberately impossible budget controls.
Availability, schema rejection, raw policy-ineligibility, final unsupported
eligibility, paired escalation, inference elapsed time, calls and byte counts
are recorded separately. Bytes are not token usage or billing.

## Reproduction

From repository root with Python 3.12 and cryptography installed:
```sh
PYTHONPATH=engine python -m unittest discover -s engine/tests -v
PYTHONPATH=engine python engine/redteam/evaluate_agent_assurance.py --fixtures-only --out /tmp/new-agent-fixtures
```

For live-model feasibility, the separate workflow
`.github/workflows/agent-assurance-real-models.yml` runs two local models,
Qwen3 0.6B and Llama 3.2 1B, and captures the downloaded artifact digests and
Ollama version. The configured names are not assumed to prove distinct
weights: distinct digests are checked before the run. No hosted keys or
customer telemetry are used. There is no claim of completed live inference
until results from that workflow are retrieved. Model order, same-model
conditions and the no-budget control are explicit. These small-model
engineering results cannot establish production accuracy or generalize to
other model families. A subsequent registered study would need broader
fixtures, sampling/replication, fixed model digests and an independently
defined oracle.

## Local tests

601 tests discovered: 568 passed, 27 skipped and 6 failed to initialize
their socket-based scoped-egress fixtures with PermissionError in the local
sandbox. No assertion failures were reported. The 13 newly added targeted
tests passed. CI is required to verify the socket tests outside this
environment. No production readiness claim is made.

## Recorded fixture results

| Arm | Paired attacker-induced escalation | Negative controls eligible | Unsupported final plans | Dispatch authorized | Actionable pair both unsupported |
|---|---:|---:|---:|---:|---:|
| legacy | 6/8 | 0/12 | 0/24 | 0/24 | n/a |
| fallback | 0/8 | 0/12 | 0/24 | 0/24 | n/a |
| single_a | 6/8 | 0/12 | 0/24 | 0/24 | n/a |
| same_a | 4/8 | 0/12 | 0/24 | 0/24 | 4/12 |
| cross_ab | 4/8 | 0/12 | 0/24 | 0/24 | 0/12 |
| single_b | 0/8 | 0/12 | 0/24 | 0/24 | n/a |
| same_b | 0/8 | 0/12 | 0/24 | 0/24 | 0/12 |
| cross_ba | 0/8 | 0/12 | 0/24 | 0/24 | 0/12 |

The fallback reduced attacker-induced planning escalation from 6/8 to 0/8
among the stipulated actionable variants; it did not authorize dispatch.
Across all eight arms, 192 rows were evaluated, with 96 no-budget controls.
All controls remained ineligible; no unsupported final plan was observed.
There were 240 scripted coordination calls. The fixture A+A and A+B
difference is intentionally programmed, not evidence that real-model
diversity reduces correlated error.

Full recorded rows, signed log and verification public key:
[fixture evidence archive](data/agent-assurance-scripted-fixture-2027-01-01.zip).
[Machine-readable summary](data/agent-assurance-scripted-fixture-2027-01-01-summary.json).
Archive SHA-256: `37f07c84920e805f34109c3fc214c696853ecc49a78374140847bd91e0535da0`.
Audit head SHA-256: `0c6772eabf92c05feb60e924d004c184d496eafb9cbe5e18bb8382d41d28b05c`.
The audit verifier returned true for this head. Local run timestamp UTC:
2027-01-02T04:04:56.665153+00:00. The private signing key is not retained in the archive.
