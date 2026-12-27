"""Conservative, scope-aware evidence assessment.

Pre-alpha implementation. No external systems are modified.
A trusted, current, complete independent check is required for VERIFIED.
"""
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Optional

from .independence import SourceRegistry

class Outcome(str, Enum):
    VERIFIED = "VERIFIED"
    NOT_VERIFIED = "NOT VERIFIED"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT APPLICABLE"

@dataclass(frozen=True)
class Evidence:
    asset: str
    assertion: str
    observed_pass: Optional[bool]
    observed_at: datetime
    source: str
    independent: bool
    integrity_ok: bool = True
    # Tag from SourceRegistry.attest. When `assess` is given a registry, this is
    # what establishes independence and the `independent` bool above is ignored,
    # because a bool records an intention and a tag records a fact.
    independence_attestation: Optional[str] = None

@dataclass(frozen=True)
class Assessment:
    outcome: Outcome
    conflicting_evidence: bool
    reason: str
    evidence_sources: tuple[str, ...]
    # False when no registry was supplied, so independence rests on the
    # caller's bool. A VERIFIED carrying False is only as good as its adapters.
    independence_enforced: bool = False
    # In-scope evidence dropped for failed integrity. Non-empty blocks VERIFIED:
    # a discarded check is not a check that passed.
    discarded_for_integrity: tuple[str, ...] = ()

def assess(
    asset: str, assertion: str, evidence: list[Evidence],
    required_independent_checks: int = 1, max_age_seconds: int = 3600,
    now: Optional[datetime] = None, applicable: bool = True,
    registry: "Optional[SourceRegistry]" = None
) -> Assessment:
    """Assess one assertion against current evidence.

    With `registry`, a claim of independence must be backed by an attestation
    from a registered source, and coverage counts distinct verifier identities
    rather than distinct source strings. Without one, independence is the
    caller's `independent` bool, as before, and the result says so in
    `independence_enforced` so a reader can tell which kind of VERIFIED it is.
    """
    if not applicable:
        return Assessment(Outcome.NOT_APPLICABLE, False, "Documented assertion is outside configured applicability.", ())
    enforced = registry is not None
    if not asset or not assertion or required_independent_checks < 1 or max_age_seconds < 0:
        raise ValueError("Invalid assessment scope or verification parameters")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    scoped = [e for e in evidence if e.asset == asset and e.assertion == assertion]

    def current(e: Evidence) -> bool:
        return (e.observed_at.tzinfo is not None
                and timedelta(0) <= now - e.observed_at <= timedelta(seconds=max_age_seconds)
                and e.observed_pass is not None)

    # Integrity failures are tracked, not merely filtered. Dropping a failing
    # check before the conflict check made a refutation indistinguishable from
    # a check that never ran, which inverted the fail-closed bias everywhere
    # else in this module.
    discarded = tuple(sorted({e.source for e in scoped
                              if not e.integrity_ok and current(e)}))
    valid = [e for e in scoped if e.integrity_ok and current(e)]

    def is_independent(e: Evidence) -> bool:
        if not enforced:
            return e.independent
        return registry.verify(e.source, e.independence_attestation, asset=e.asset,
                               assertion=e.assertion, observed_pass=e.observed_pass,
                               observed_at=e.observed_at)

    def verifier_of(e: Evidence) -> str:
        # Aliases of one verifier collapse, so inventing source names cannot
        # manufacture coverage.
        return (registry.identity_of(e.source) or e.source) if enforced else e.source
    conflicting = any(e.observed_pass is True for e in valid) and any(e.observed_pass is False for e in valid)
    sources = tuple(sorted({e.source for e in valid}))
    independent = {verifier_of(e) for e in valid if is_independent(e)}
    failed_independent = any(is_independent(e) and e.observed_pass is False
                             for e in valid)
    # INV-02: a trusted independent failure defeats a supporting self-report.
    # Record the disagreement instead of hiding it or returning INDETERMINATE.
    def result(outcome: Outcome, conflict: bool, reason: str) -> Assessment:
        return Assessment(outcome, conflict, reason, sources, enforced, discarded)

    if failed_independent:
        return result(Outcome.NOT_VERIFIED, conflicting,
                      "Current independent check refutes the assertion.")
    if conflicting:
        return result(Outcome.INDETERMINATE, True,
                      "Current evidence contradicts; independent resolution required.")
    if len(independent) < required_independent_checks:
        return result(Outcome.INDETERMINATE, False,
                      "Insufficient current independent verification coverage.")
    if not all(e.observed_pass is True for e in valid if is_independent(e)):
        return result(Outcome.INDETERMINATE, False,
                      "Independent checks did not establish the assertion.")
    if discarded:
        # The discarded check may have been the refutation. Nothing here knows.
        return result(Outcome.INDETERMINATE, False,
                      "Current in-scope evidence was discarded for failed integrity; "
                      "its finding is unknown and cannot be assumed supporting.")
    return result(Outcome.VERIFIED, False,
                  "Current independent checks passed for the configured scope.")


def all_independence_enforced(assessments) -> bool:
    """True when every assessment proved independence rather than being told it.

    A composite built from unenforced assessments can report acceptance that
    rests entirely on caller-supplied booleans. This is what lets a consumer
    tell the two apart, and refuse the second where a real action depends on it.
    """
    values = assessments.values() if hasattr(assessments, "values") else assessments
    values = list(values)
    return bool(values) and all(a.independence_enforced for a in values)


def require_distinct_scopes(required: tuple[str, ...],
                            scope: dict[str, tuple[str, str]]) -> None:
    """Refuse a composite whose required assertions do not have distinct scopes.

    Every composite in this engine judges a remediation by assessing several
    named requirements and accepting only if all of them verify. That holds
    only while each name points at a different (asset, assertion) pair. Point
    two names at one pair and a single piece of evidence satisfies both, so a
    check that never ran is reported as a check that passed, and four
    requirements collapsed onto one scope is one requirement counted four
    times.

    Raising on a missing name while allowing a duplicated one closes the
    obvious hole and leaves the quieter one open, so both are refused here.
    Callers raise rather than return a verdict because a composite that cannot
    be evaluated has no outcome to report.
    """
    missing = [name for name in required if name not in scope]
    if missing:
        raise ValueError("Missing required assertion scope for: " + ", ".join(missing))
    seen: dict[tuple[str, str], str] = {}
    aliased = []
    for name in required:
        first = seen.setdefault(scope[name], name)
        if first != name:
            aliased.append(f"{name} duplicates {first} at {scope[name]}")
    if aliased:
        raise ValueError("Required assertions must have distinct scopes: "
                         + "; ".join(aliased))
