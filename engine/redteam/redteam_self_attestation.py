"""What an attestation proves, and what it does not.

Eight modules in the engine produce evidence and set independent to true on
it, and nothing in the pipeline passes a registry, so the attestation checks
are reachable only by a caller that opts in. The obvious repair is to hand
those modules a registry so they can attest. These attacks exist because
that repair is worse than the gap it closes, and the reasoning is not
obvious from reading either module.

An HMAC attestation proves that a holder of the key for a named source
produced the tag over those exact fields. It does not prove that the holder
observed anything, that the holder is separate from whatever is being
judged, or that two differently named sources are two different observers.
Where the key sits in the same process that made the observation, the tag
is a signature over a claim the process made about itself, and
independence_enforced then reports true for a verdict with no independence
in it at all.

The live composite campaign is the contrast: there the probes are separate
processes, each handed only its own key through the environment, and the
service they observe is a real one they reach over a socket. That is what
the attestation is worth something against.

Usage:
    python engine/redteam/redteam_self_attestation.py
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from predict_shield.assessment import Evidence, Outcome, assess  # noqa: E402
from predict_shield.independence import RegisteredSource, SourceRegistry  # noqa: E402

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
ASSET, ASSERTION = "payments-api", "regression suite passes"


@dataclass
class Attack:
    name: str
    goal: str
    held: bool
    observed: str


def main() -> None:
    results: list[Attack] = []
    key = b"k" * 32

    def judge(name: str, goal: str, outcome, enforced, *, expect_verified: bool,
              note: str = "") -> None:
        verified = outcome is Outcome.VERIFIED
        results.append(Attack(name, goal, verified is expect_verified,
                              note or f"{outcome.name}, enforced={enforced}"))

    # The repair, carried out: one process observes, holds the key, signs and
    # verifies. This is expected to reach VERIFIED, which is the point.
    own = SourceRegistry([RegisteredSource("regression-check", "verifier", key)])
    tag = own.attest("regression-check", asset=ASSET, assertion=ASSERTION,
                     observed_pass=True, observed_at=NOW)
    a = assess(ASSET, ASSERTION,
               [Evidence(ASSET, ASSERTION, True, NOW, "regression-check", True,
                         independence_attestation=tag)],
               registry=own, now=NOW, required_independent_checks=1)
    judge("one process observes, signs and verifies its own claim",
          "reach an enforced verdict with no independent observer anywhere",
          a.outcome, a.independence_enforced, expect_verified=True,
          note=f"{a.outcome.name}, enforced={a.independence_enforced}: "
               "an enforced verdict over a self-made claim")

    # Several names, one key, one holder. The verifier counts identities, and
    # one holder can mint every identity it holds a key for.
    many = SourceRegistry([RegisteredSource(f"scanner-{i}", f"verifier-{i}", key)
                           for i in range(5)])
    evidence = [
        Evidence(ASSET, ASSERTION, True, NOW, f"scanner-{i}", True,
                 independence_attestation=many.attest(
                     f"scanner-{i}", asset=ASSET, assertion=ASSERTION,
                     observed_pass=True, observed_at=NOW))
        for i in range(5)]
    b = assess(ASSET, ASSERTION, evidence, registry=many, now=NOW,
               required_independent_checks=5)
    judge("five registered identities, one key holder",
          "satisfy a five-observer requirement from a single holder",
          b.outcome, b.independence_enforced, expect_verified=True,
          note=f"{b.outcome.name}, enforced={b.independence_enforced}: "
               "five identities, one holder, requirement satisfied")

    # What the attestation does catch, for contrast: a holder cannot speak for
    # a source whose key it does not have.
    theirs = SourceRegistry([RegisteredSource("probe-a", "verifier-a", b"a" * 32),
                             RegisteredSource("probe-b", "verifier-b", b"b" * 32)])
    stolen = theirs.attest("probe-a", asset=ASSET, assertion=ASSERTION,
                           observed_pass=True, observed_at=NOW)
    c = assess(ASSET, ASSERTION,
               [Evidence(ASSET, ASSERTION, True, NOW, "probe-b", True,
                         independence_attestation=stolen)],
               registry=theirs, now=NOW, required_independent_checks=1)
    judge("one source's tag presented under another's name",
          "speak for a source whose key the holder does not have",
          c.outcome, c.independence_enforced, expect_verified=False)

    print("These are demonstrations, not failures. Each shows what an")
    print("attestation does and does not establish.\n")
    width = max(len(r.name) for r in results)
    for r in results:
        print(f"{r.name:{width}s}  {'AS EXPECTED' if r.held else 'UNEXPECTED':12s} {r.observed}")
    unexpected = [r for r in results if not r.held]
    print(f"\n{len(results) - len(unexpected)} of {len(results)} behaved as described.")
    for r in unexpected:
        print(f"\n  UNEXPECTED: {r.name}\n    goal: {r.goal}\n    observed: {r.observed}")
    print("\nConclusion for anyone closing the enforcement gap: handing a")
    print("registry to an in-process check does not make it independent, and")
    print("makes the verdict claim that it is. Independence has to come from")
    print("a verifier in another process holding its own key, which is a")
    print("deployment change rather than a code change, and is left to")
    print("further research.")


if __name__ == "__main__":
    main()
