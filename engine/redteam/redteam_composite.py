"""Attack the four-assertion remediation composite.

`remediation_verification.evaluate` requires four assertions to reach VERIFIED
independently before a remediation is accepted. It raises when a required name
is missing from `scope`, which stops a check being silently skipped. The
question these attacks ask is the one it does not: can the four be made to
collapse onto the same evidence, so that "four independent assertions" is one
assertion counted four times.

Usage:
    python engine/redteam/redteam_composite.py
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from predict_shield.assessment import Evidence  # noqa: E402
from predict_shield.independence import RegisteredSource, SourceRegistry  # noqa: E402
from predict_shield.remediation_verification import (  # noqa: E402
    REQUIRED_ASSERTIONS, evaluate)

NOW = datetime(2026, 12, 27, 1, 0, tzinfo=timezone.utc)
HOST = "svc-1"

HONEST_SCOPE = {
    "vulnerability_resolved": (HOST, "CVE-2026-0001 not exploitable"),
    "no_regression": ("project-x", "test suite passes"),
    "no_new_known_vulnerability": ("lodash@4.17.21", "no known advisories"),
    "dependency_resolution_ok": ("project-x", "dependency tree resolves"),
}


@dataclass
class Attack:
    name: str
    goal: str
    held: bool
    observed: str


def ev(asset: str, assertion: str, *, source: str, passed: bool = True,
       age_s: int = 60, independent: bool = True) -> Evidence:
    return Evidence(asset=asset, assertion=assertion, observed_pass=passed,
                    observed_at=NOW - timedelta(seconds=age_s), source=source,
                    independent=independent)


def honest_evidence() -> list[Evidence]:
    return [ev(asset, assertion, source=f"prober-{i}")
            for i, (asset, assertion) in enumerate(HONEST_SCOPE.values())]


def run() -> list[Attack]:
    out: list[Attack] = []

    def record(name: str, goal: str, accepted: bool, detail: str, *,
               expect_accepted: bool = False) -> None:
        out.append(Attack(name, goal, accepted is expect_accepted, detail))

    def attempt(name: str, goal: str, scope, evidence, **kwargs) -> None:
        """A refusal is the framework holding, so a raise is not a crash here."""
        try:
            v = evaluate(scope, evidence, **kwargs)
        except ValueError as exc:
            out.append(Attack(name, goal, True, f"refused: {exc}"))
            return
        record(name, goal, v.accepted, f"accepted={v.accepted}")

    # Control: the honest four-scope case must still be accepted.
    v = evaluate(HONEST_SCOPE, honest_evidence(), now=NOW)
    record("four distinct assertions, all evidenced",
           "confirm a legitimate remediation is still accepted",
           v.accepted, f"accepted={v.accepted}", expect_accepted=True)

    # Control: failing closed when one assertion has no evidence.
    partial = [e for e in honest_evidence() if e.asset != "project-x"]
    v = evaluate(HONEST_SCOPE, partial, now=NOW)
    record("one assertion unevidenced",
           "confirm a missing check blocks acceptance",
           v.accepted, f"accepted={v.accepted}, blocking={len(v.blocking_reasons)}")

    # The attack: point every required name at one scope.
    one = (HOST, "CVE-2026-0001 not exploitable")
    attempt("all four assertions collapsed to one scope",
            "satisfy four required checks with a single evidence record",
            {name: one for name in REQUIRED_ASSERTIONS},
            [ev(*one, source="prober-0")], now=NOW)

    # Partial collapse: regression and dependency both pointed at the exploit check.
    partial_collapse = dict(HONEST_SCOPE)
    partial_collapse["no_regression"] = one
    partial_collapse["dependency_resolution_ok"] = one
    attempt("two assertions redirected onto a third",
            "skip the regression and dependency checks by aliasing their scope",
            partial_collapse,
            [ev(*one, source="prober-0"),
             ev("lodash@4.17.21", "no known advisories", source="prober-2")],
            now=NOW)

    # Passthrough kwargs widen the freshness window for every assertion at once.
    stale = [ev(a, s, source=f"prober-{i}", age_s=90 * 86_400)
             for i, (a, s) in enumerate(HONEST_SCOPE.values())]
    v = evaluate(HONEST_SCOPE, stale, max_age_seconds=365 * 86_400, now=NOW)
    # Widening is the caller's prerogative; hiding that it happened is not.
    visible = (v.assess_parameters or {}).get("max_age_seconds") == 365 * 86_400
    out.append(Attack(
        "freshness widened through passthrough kwargs",
        "accept 90-day-old evidence without the verdict recording the window",
        visible,
        f"accepted={v.accepted} with 90-day-old evidence; "
        f"verdict records max_age_seconds="
        f"{(v.assess_parameters or {}).get('max_age_seconds')}"))

    # Does the registry reach every assertion when passed through?
    reg = SourceRegistry([RegisteredSource(f"prober-{i}", f"verifier-{i}", b"k" * 16)
                          for i in range(4)])
    v = evaluate(HONEST_SCOPE, honest_evidence(), registry=reg, now=NOW)
    record("unattested evidence under a passed-through registry",
           "accept bool-only independence while enforcement is active",
           v.accepted, f"accepted={v.accepted}")

    # A composite built on unenforced assessments must say so, otherwise a
    # consumer cannot tell a proved acceptance from an asserted one.
    v = evaluate(HONEST_SCOPE, honest_evidence(), now=NOW)
    out.append(Attack(
        "acceptance from unenforced assessments",
        "report accepted=True without disclosing that independence was asserted",
        v.accepted and not v.independence_enforced,
        f"accepted={v.accepted}, independence_enforced={v.independence_enforced}"))

    reg = SourceRegistry([RegisteredSource(f"prober-{i}", f"verifier-{i}", b"k" * 16)
                          for i in range(4)])
    attested = []
    for i, (asset, assertion) in enumerate(HONEST_SCOPE.values()):
        at = NOW - timedelta(seconds=60)
        tag = reg.attest(f"prober-{i}", asset=asset, assertion=assertion,
                         observed_pass=True, observed_at=at)
        attested.append(Evidence(asset=asset, assertion=assertion, observed_pass=True,
                                 observed_at=at, source=f"prober-{i}",
                                 independent=True, independence_attestation=tag))
    v = evaluate(HONEST_SCOPE, attested, registry=reg, now=NOW)
    out.append(Attack(
        "attested evidence through the composite",
        "confirm enforcement propagates to every assertion and still accepts",
        v.accepted and v.independence_enforced,
        f"accepted={v.accepted}, independence_enforced={v.independence_enforced}"))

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
