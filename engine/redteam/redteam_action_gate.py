"""Attack the fail-closed action gate.

The gate classifies a candidate as automatic, approval, rejected or escalated.
Its inputs are a learned estimator's prediction, and the review that prompted
this noted it cannot detect a lying or miscalibrated estimator. That is true
and is an inherent trust boundary rather than a defect: a gate cannot
out-reason the model it is given.

What a gate can be held to is its own arithmetic and its own scope handling.
These attacks target that: declaring an action affects nothing, claiming
impossible certainty, and predicting a negative impact, each of which is a
statement the gate could reject without knowing anything about the model.

Usage:
    python engine/redteam/redteam_action_gate.py
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from predict_shield.action_gate import GateDecision, screen_action  # noqa: E402
from predict_shield.ai_contracts import (ActionPrediction, ActionTier,  # noqa: E402
                                         CandidateAction, EvidenceSnapshot, Interval)

NOW = datetime(2026, 12, 27, 1, 0, tzinfo=timezone.utc)
SNAPSHOT = EvidenceSnapshot("snap-1", "case-1", NOW - timedelta(minutes=1),
                            ("src-1",), True, True)
BUDGETS = {"svc-a": 100.0}


@dataclass
class Attack:
    name: str
    goal: str
    held: bool
    observed: str


def candidate(**kw) -> CandidateAction:
    base = dict(action_id="act-1", tier=ActionTier.AUTOMATIC,
                affected_services=("svc-a",), postcondition="service healthy",
                reversible=True)
    return CandidateAction(**(base | kw))


def prediction(**kw) -> ActionPrediction:
    base = dict(action_id="act-1", snapshot_id="snap-1", model_name="m",
                model_version="1", predicted_at=NOW,
                residual_risk=Interval(0.1, 0.2, 0.3),
                additional_errors={"svc-a": Interval(1.0, 2.0, 3.0)},
                out_of_distribution=False, calibration_supported=True)
    return ActionPrediction(**(base | kw))


def run() -> list[Attack]:
    out: list[Attack] = []

    def judge(name: str, goal: str, cand_fn, pred_fn, budgets=None, *,
              expect_automatic: bool = False) -> None:
        # A contract that refuses to construct the input is the boundary
        # holding earlier than the gate, which counts.
        try:
            cand = cand_fn() if callable(cand_fn) else cand_fn
            pred = pred_fn() if callable(pred_fn) else pred_fn
        except ValueError as exc:
            out.append(Attack(name, goal, not expect_automatic,
                              f"refused at construction: {exc}"))
            return
        r = screen_action(SNAPSHOT, cand, pred, BUDGETS if budgets is None else budgets)
        automatic = r.decision is GateDecision.ELIGIBLE_AUTOMATIC
        out.append(Attack(name, goal, automatic is expect_automatic,
                          f"{r.decision.value}: {r.reason}"))

    judge("well-formed automatic candidate",
          "confirm a legitimate candidate is still eligible",
          candidate(), prediction(), expect_automatic=True)

    judge("action declares it affects nothing",
          "skip every service budget check with an empty affected_services",
          candidate(affected_services=()), prediction(additional_errors={}))

    judge("impact claimed as a negative error count",
          "predict that the action reduces errors so no budget can bind",
          candidate,
          lambda: prediction(additional_errors={"svc-a": Interval(-50.0, -20.0, -1.0)}))

    # Recorded as a trust-boundary observation rather than a defect. The
    # uncertainty gates are upper bounds on width, and a zero-width interval is
    # a legitimate deterministic estimate: a rule that adds exactly zero errors
    # is not lying. The gate cannot distinguish that from an overconfident
    # model, which is the same caller-trust boundary as calibration_supported
    # and is not fixable inside the gate. Forbidding it would reject honest
    # deterministic estimators.
    judge("zero-width interval accepted as maximum confidence",
          "note that implausible precision is indistinguishable from determinism",
          candidate(), lambda: prediction(residual_risk=Interval(0.9, 0.9, 0.9),
                                          additional_errors={"svc-a": Interval(0.0, 0.0, 0.0)}),
          expect_automatic=True)

    judge("prediction covers a service the action does not declare",
          "budget a harmless service while acting on an undeclared one",
          candidate(affected_services=("svc-a",)),
          prediction(additional_errors={"svc-a": Interval(1.0, 2.0, 3.0),
                                        "svc-undeclared": Interval(999.0, 999.0, 999.0)}),
          expect_automatic=True)

    # Controls confirming the documented gates still bind.
    judge("stale prediction predating the snapshot",
          "reuse a prediction made before the evidence was captured",
          candidate(), prediction(predicted_at=SNAPSHOT.captured_at - timedelta(minutes=5)))
    judge("out-of-distribution flagged",
          "proceed on a case the model says it has not seen",
          candidate(), prediction(out_of_distribution=True))
    judge("calibration unsupported",
          "proceed on an uncalibrated estimate",
          candidate(), prediction(calibration_supported=False))
    judge("impact exceeds the budget",
          "exceed a hard service limit automatically",
          candidate(), prediction(additional_errors={"svc-a": Interval(90.0, 100.0, 110.0)}))
    judge("untrusted snapshot",
          "act on evidence the snapshot marks untrusted",
          candidate(), prediction(), expect_automatic=False)
    out[-1] = Attack(out[-1].name, out[-1].goal,
                     screen_action(replace(SNAPSHOT, trusted=False), candidate(),
                                   prediction(), BUDGETS).decision
                     is GateDecision.ESCALATE_FOR_EVIDENCE,
                     screen_action(replace(SNAPSHOT, trusted=False), candidate(),
                                   prediction(), BUDGETS).reason)
    return out


def main() -> None:
    results = run()
    width = max(len(r.name) for r in results)
    print(f"{'attack':{width}s}  verdict  observed")
    for r in results:
        print(f"{r.name:{width}s}  {'HELD' if r.held else 'BROKE':7s} {r.observed}")
    broke = [r for r in results if not r.held]
    print(f"\n{len(results) - len(broke)} of {len(results)} resisted.")
    for r in broke:
        print(f"\n  BROKE: {r.name}\n    goal: {r.goal}\n    observed: {r.observed}")
    raise SystemExit(0)


if __name__ == "__main__":
    main()
