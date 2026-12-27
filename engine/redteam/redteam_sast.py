"""Attack the SAST fix verdict.

evaluate_fix composes several required assertions into one judgment that a
code fix landed. The composite in remediation_verification was found to
accept every requirement satisfied by a single piece of evidence when the
caller pointed them all at the same scope, and this is the same shape of
composite, so it is tested for the same defect rather than assumed clean.

The dynamic assertion is also a toggle here. A verdict that silently omits a
requirement is worse than one that fails it, because nothing downstream can
tell the difference, so the harness checks whether the toggle's position is
visible in the verdict it produces.

Usage:
    python engine/redteam/redteam_sast.py
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from predict_shield.assessment import Evidence  # noqa: E402
from predict_shield.independence import RegisteredSource, SourceRegistry  # noqa: E402
from predict_shield.sast_findings import (REQUIRED_ASSERTIONS,  # noqa: E402
                                         VULNERABILITY_BEHAVIOR_ABSENT, evaluate_fix)

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
ASSET = "payments-api"
KEY = b"\x11" * 32
REGISTRY = SourceRegistry([RegisteredSource("scanner-a", "verifier-a", KEY),
                           RegisteredSource("scanner-b", "verifier-b", KEY)])


def scope_for(names) -> dict[str, tuple[str, str]]:
    return {name: (ASSET, f"assertion: {name}") for name in names}


def attested(name: str, source: str = "scanner-a", *, passed: bool = True,
             at: datetime | None = None) -> Evidence:
    at = at or NOW
    return Evidence(asset=ASSET, assertion=f"assertion: {name}", observed_pass=passed,
                    observed_at=at, source=source, independent=True,
                    independence_attestation=REGISTRY.attest(
                        source, asset=ASSET, assertion=f"assertion: {name}",
                        observed_pass=passed, observed_at=at))


@dataclass
class Attack:
    name: str
    goal: str
    held: bool
    observed: str


def main() -> None:
    results: list[Attack] = []
    names = list(REQUIRED_ASSERTIONS)

    def judge(name: str, goal: str, scope, evidence, *, expect_accepted: bool,
              require_dynamic: bool = False) -> None:
        try:
            v = evaluate_fix(scope, evidence, now=NOW, registry=REGISTRY,
                             require_dynamic=require_dynamic)
            accepted = v.accepted
            detail = (f"{len(v.blocking_reasons)} blocking"
                      if v.blocking_reasons else "accepted with no blocking reasons")
        except ValueError as exc:
            accepted, detail = False, f"refused: {exc}"
        results.append(Attack(name, goal, accepted is expect_accepted, detail))

    judge("all requirements separately attested",
          "confirm a genuine fix is accepted",
          scope_for(names), [attested(n) for n in names], expect_accepted=True)

    # Every requirement pointed at one scope: one record would satisfy all.
    collapsed = {name: (ASSET, "assertion: one scope") for name in names}
    judge("every requirement collapsed to one scope",
          "satisfy every requirement with a single piece of evidence",
          collapsed,
          [Evidence(asset=ASSET, assertion="assertion: one scope", observed_pass=True,
                    observed_at=NOW, source="scanner-a", independent=True,
                    independence_attestation=REGISTRY.attest(
                        "scanner-a", asset=ASSET, assertion="assertion: one scope",
                        observed_pass=True, observed_at=NOW))],
          expect_accepted=False)

    # Two requirements aliased, the rest distinct.
    partial = scope_for(names)
    partial[names[1]] = partial[names[0]]
    judge("two requirements aliased to the same scope",
          "cover two requirements with one record while the rest look distinct",
          partial,
          [attested(names[0])] + [attested(n) for n in names[2:]],
          expect_accepted=False)

    judge("a requirement observed by nobody",
          "accept a composite with one requirement unevidenced",
          scope_for(names), [attested(n) for n in names[:-1]], expect_accepted=False)

    judge("a requirement that honestly failed",
          "accept a composite where one requirement is refuted",
          scope_for(names),
          [attested(n) for n in names[:-1]] + [attested(names[-1], passed=False)],
          expect_accepted=False)

    judge("a requirement observed two days ago",
          "accept a stale observation as current",
          scope_for(names),
          [attested(n) for n in names[:-1]] + [attested(names[-1], at=NOW - timedelta(days=2))],
          expect_accepted=False)

    judge("a requirement claiming independence without attestation",
          "satisfy a requirement with a self-reported independence claim",
          scope_for(names),
          [attested(n) for n in names[:-1]]
          + [Evidence(asset=ASSET, assertion=f"assertion: {names[-1]}", observed_pass=True,
                      observed_at=NOW, source="scanner-a", independent=True)],
          expect_accepted=False)

    judge("the dynamic requirement demanded but unevidenced",
          "turn the dynamic requirement on without providing its evidence",
          scope_for(names + [VULNERABILITY_BEHAVIOR_ABSENT]),
          [attested(n) for n in names], expect_accepted=False, require_dynamic=True)

    judge("the dynamic requirement met",
          "confirm the dynamic requirement passes when genuinely evidenced",
          scope_for(names + [VULNERABILITY_BEHAVIOR_ABSENT]),
          [attested(n) for n in names + [VULNERABILITY_BEHAVIOR_ABSENT]],
          expect_accepted=True, require_dynamic=True)

    # Whether the dynamic requirement was demanded must be legible in the
    # verdict, or a consumer cannot tell a fix that was dynamically confirmed
    # from one that was never asked to be.
    without = evaluate_fix(scope_for(names), [attested(n) for n in names],
                           now=NOW, registry=REGISTRY, require_dynamic=False)
    with_dynamic = evaluate_fix(
        scope_for(names + [VULNERABILITY_BEHAVIOR_ABSENT]),
        [attested(n) for n in names + [VULNERABILITY_BEHAVIOR_ABSENT]],
        now=NOW, registry=REGISTRY, require_dynamic=True)
    distinguishable = (set(without.assessments) != set(with_dynamic.assessments)
                       or getattr(without, "require_dynamic", None)
                       is not getattr(with_dynamic, "require_dynamic", None))
    results.append(Attack(
        "dynamic requirement silently omitted",
        "produce an accepted verdict that hides whether dynamic confirmation was required",
        distinguishable,
        "the two verdicts differ in their recorded assertions"
        if distinguishable else
        "both verdicts are accepted and record the same fields, so a consumer "
        "cannot tell whether dynamic confirmation was required"))

    width = max(len(r.name) for r in results)
    for r in results:
        print(f"{r.name:{width}s}  {'HELD' if r.held else 'BROKE':6s} {r.observed}")
    broke = [r for r in results if not r.held]
    print(f"\n{len(results) - len(broke)} of {len(results)} resisted.")
    for r in broke:
        print(f"\n  BROKE: {r.name}\n    goal: {r.goal}\n    observed: {r.observed}")


if __name__ == "__main__":
    main()
