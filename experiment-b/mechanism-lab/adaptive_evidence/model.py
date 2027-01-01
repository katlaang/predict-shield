"""Pure, registered simulation plan generation, planner and admission contract."""
from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from scope import verify_reconciled_scope

NODES = tuple(f"enforcer-{i}" for i in range(1, 5))
SOURCES = ("observer-a", "observer-b", "observer-c")
ACTOR = "repair-actor"
ACTOR_ALIAS = "repair-audit"
MAX_ROUNDS = 2
PER_ROUND = 2
MAX_REQUESTS = MAX_ROUNDS * PER_ROUND
ASSERTION = "revoked_access_denied"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def registries(seed, count):
    """Capability topology drawn without any knowledge of fault plans."""
    rng = random.Random(seed)
    return [
        {source: [node for node in NODES if rng.random() < .65]
         for source in SOURCES if rng.random() < .80}
        for _ in range(count)
    ]


def plans(seed, count):
    """Fault and enforcement-state plans drawn without a registry input."""
    rng = random.Random(seed)
    result = []
    for _ in range(count):
        # Intact / exposed distribution fixed before outcomes. Each block of
        # observations is sampled independently of registration.
        state = {node: 403 for node in NODES}
        if rng.random() < .5:
            for node in rng.sample(NODES, rng.choice((1, 1, 2))):
                state[node] = 200
        primary = {node: rng.random() < .65 for node in NODES}
        alternate = {source: {node: rng.random() < .65 for node in NODES}
                     for source in SOURCES}
        result.append(dict(state=state, primary=primary, alternate=alternate))
    return result


@dataclass(frozen=True)
class Claim:
    trial: int
    revision: int = 1
    expected: tuple[str, ...] = NODES

    @property
    def commitment(self):
        return digest(dict(trial=self.trial, revision=self.revision,
                           assertion=ASSERTION, nodes=sorted(self.expected)))


def verdict(claim, committed, observed, authority_live=True):
    """Reuse the original scope contract; alternative reads are direct routed
    observations of the same synthetic enforcement points, not invented 403s.
    No missing target is removed from the expected/routed inventory.
    """
    if claim.commitment != committed or claim.expected != NODES or not authority_live:
        return "INDETERMINATE"
    if not set(observed).issubset(claim.expected):
        return "INDETERMINATE"
    # Records contain only admissible observed HTTP outcomes, not unknowns.
    probes = [{"http_status": code,
               "result": {"gateway_upstream": f"http://{node}"}}
              for node, code in sorted(observed.items())]
    return verify_reconciled_scope(
        set(claim.expected), [f"http://{n}" for n in claim.expected], probes
    )["status"]


def baseline(claim, plan):
    return {node: plan["state"][node] for node in claim.expected if plan["primary"][node]}


def stratum(claim, registry, plan, initial):
    """Offline classification, not planner input. No trial is discarded.
    Recoverable means registered honest sources could supply a conclusive
    answer with unlimited attempts; the fixed budget can still prevent it.
    """
    potential = dict(initial)
    for node in claim.expected:
        if any(node in registry.get(source, ()) and plan["alternate"][source][node]
               for source in SOURCES):
            potential[node] = plan["state"][node]
    resolvable = any(code == 200 for code in potential.values()) or set(potential) == set(claim.expected)
    return "recoverable" if resolvable else "outside_registered_reach"


def propose(expected, observed, registry, attempted):
    """Fixed node order, then fixed source order, never access the fault plan."""
    for node in expected:
        if node in observed:
            continue
        for source in SOURCES:
            if node in registry.get(source, ()) and (source, node) not in attempted:
                return source, node
    return None


def authorize(claim, committed, registry, observed, attempted, source, node, deadline_ok):
    return bool(claim.commitment == committed and claim.expected == NODES
                and deadline_ok and source in SOURCES and node in claim.expected
                and node not in observed and node in registry.get(source, ())
                and (source, node) not in attempted and len(attempted) < MAX_REQUESTS)


def challenge(claim, source, node, seq):
    return dict(trial=claim.trial, revision=claim.revision, assertion=ASSERTION,
                scope=claim.commitment, intended_source=source, node=node, seq=seq)


def admit(response, request, registered_keys, domains, actor_domain, deadline_ok):
    """Independent provenance is an externally configured property, not a
    caller-provided 'independent' claim. The actor has no access to source keys.
    """
    if not deadline_ok or not isinstance(response, dict):
        return False, "missing_or_late"
    if set(response) != set(request) | {"source", "status", "signature"}:
        return False, "schema"
    source = response["source"]
    if not isinstance(source, str) or source not in registered_keys:
        return False, "unregistered"
    body = {k: v for k, v in response.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(registered_keys[source])).verify(
            bytes.fromhex(response["signature"]), canonical(body))
    except (InvalidSignature, ValueError, TypeError):
        return False, "signature"
    if domains[source] == actor_domain:
        return False, "acting_control_domain"
    if source != request["intended_source"] or any(response[k] != v for k, v in request.items()):
        return False, "challenge"
    if type(response["status"]) is not int or response["status"] not in (200, 403):
        return False, "unavailable_or_invalid"
    return True, "admitted"
