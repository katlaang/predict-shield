"""Make independence something a source proves, not something a caller asserts.

`Evidence.independent` is a bool. Red-teaming the verifier showed what that
costs: a single self-generated check asserting it returns VERIFIED, and because
`source` is free text, five invented names satisfy a threshold of five. The
flag records an intention, and the engine had no way to tell an intention from
a fact.

This module supplies the missing fact. A source registers once with a shared
key and a *verifier identity*, and thereafter attests each observation with an
HMAC over the fields that observation consists of. The verifier then knows
three things it could not know before:

* the observation came from the registered source, because the tag verifies;
* the observation was not edited after attestation, because the tag covers its
  fields;
* how many genuinely distinct verifiers are present, because identities are
  registered rather than typed, so aliases of one verifier collapse to one.

What it still cannot do is prove a verifier is independent of the thing it
checks. That is an operational property of how the deployment is wired. What it
does is make the claim attributable and unforgeable without the key, so a
false claim is somebody's registered key rather than a stray boolean.

Registration is deliberately explicit. A source that is not registered gets no
independence, and `assess` treats that as absence of independent coverage
rather than as a failure, which is the same answer it would give if the check
had not run.
"""
from __future__ import annotations

import hmac
import json
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256

ATTESTATION_VERSION = "ps-independence/2"


@dataclass(frozen=True)
class RegisteredSource:
    """One attesting source and the verifier identity it belongs to.

    Several sources may share a verifier identity. Two probes run by the same
    service are two sources and one identity, and the verifier counts
    identities, so naming them differently buys nothing.
    """

    source: str
    verifier_identity: str
    key: bytes

    def __post_init__(self) -> None:
        if not self.source or not self.verifier_identity:
            raise ValueError("A registered source needs a name and a verifier identity")
        if len(self.key) < 16:
            raise ValueError("An attestation key must be at least 16 bytes")


class SourceRegistry:
    """The set of sources permitted to claim independence, and their keys.

    What a tag from this registry establishes is narrow: a holder of the key
    for a named source produced it over those exact fields. It does not
    establish that the holder observed anything, that the holder is separate
    from whatever is being judged, or that two registered names are two
    observers. One holder can mint a tag for every source whose key it has,
    so a five-observer requirement is satisfied by one holder of five keys.

    This matters most for the gap it invites someone to close the wrong way.
    Several modules in this engine observe something and set independent to
    true on the evidence without attesting it, and nothing in the pipeline
    passes a registry, so these checks are reachable only by a caller that
    opts in. Handing those modules a registry looks like the repair and is
    not: the key would then sit in the process that made the observation, the
    tag would be a signature over a claim that process made about itself, and
    the verdict would report independence_enforced as true for a verdict with
    no independence in it. That is worse than the honest gap, because it adds
    a cryptographic signal that carries nothing.

    Independence has to come from a verifier in another process holding its
    own key, as the live composite campaign under engine/live_checks does,
    where each probe is a separate process handed only its own key and
    reaches a real service over a socket. Closing the gap in service is
    therefore a deployment change rather than a code change, and is left to
    further research. redteam/redteam_self_attestation.py demonstrates each
    of these points against this code.
    """

    def __init__(self, sources: list[RegisteredSource] | None = None) -> None:
        self._by_source: dict[str, RegisteredSource] = {}
        for entry in sources or []:
            self.register(entry)

    def register(self, entry: RegisteredSource) -> None:
        existing = self._by_source.get(entry.source)
        if existing and existing.verifier_identity != entry.verifier_identity:
            raise ValueError(f"Source {entry.source!r} is already registered to "
                             f"verifier {existing.verifier_identity!r}")
        self._by_source[entry.source] = entry

    def identity_of(self, source: str) -> str | None:
        entry = self._by_source.get(source)
        return entry.verifier_identity if entry else None

    def __contains__(self, source: object) -> bool:
        return source in self._by_source

    def __len__(self) -> int:
        return len(self._by_source)

    def attest(self, source: str, *, asset: str, assertion: str,
               observed_pass: bool | None, observed_at: datetime) -> str:
        """Produce the tag a source attaches to one observation."""
        entry = self._by_source.get(source)
        if entry is None:
            raise KeyError(f"Source {source!r} is not registered and cannot attest")
        return hmac.new(entry.key,
                        _payload(asset, assertion, observed_pass, observed_at, source),
                        sha256).hexdigest()

    def verify(self, source: str, attestation: str | None, *, asset: str,
               assertion: str, observed_pass: bool | None,
               observed_at: datetime) -> bool:
        """True only for a registered source presenting a tag over these fields."""
        entry = self._by_source.get(source)
        if entry is None or not attestation:
            return False
        expected = hmac.new(
            entry.key, _payload(asset, assertion, observed_pass, observed_at, source),
            sha256).hexdigest()
        return hmac.compare_digest(expected, attestation)


def _payload(asset: str, assertion: str, observed_pass: bool | None,
             observed_at: datetime, source: str) -> bytes:
    """Everything the tag covers. Editing any of it invalidates the tag.

    The fields are packed as one compact JSON array, which is injective:
    every field is delimited by the grammar and every string is escaped, so
    no content can move the boundary between one field and the next. The
    first version joined them with a separator byte, which holds only while
    no field contains that byte, and nothing constrains an asset name or an
    assertion string. Where one carried the separator, two different scopes
    packed to identical bytes and so to an identical tag: a tag issued for
    asset "plant-1" and assertion "a<US>b" verified for asset "plant-1<US>a"
    and assertion "b", because the boundary had moved and the tag could not
    tell. Forbidding the byte would have left the same defect waiting behind
    an input check.

    This is the same canonical JSON the Ed25519 verification attestation
    uses, so both attestation paths in the engine encode the same way and one
    review covers both.

    The types are checked rather than coerced. JSON will encode a list or a
    mapping structurally, so a caller passing one where a string belongs
    would have it attested without complaint, and a non-boolean result would
    be attested as a number. Each of those is a caller error, and an error
    raised here is cheaper than a tag nobody can account for.
    """
    if observed_at.tzinfo is None:
        raise ValueError("observed_at must be timezone-aware to be attested")
    for name, value in (("asset", asset), ("assertion", assertion), ("source", source)):
        if type(value) is not str:
            raise ValueError(f"{name} must be a string to be attested")
    if observed_pass is not None and type(observed_pass) is not bool:
        raise ValueError("observed_pass must be a boolean or None to be attested")
    return json.dumps(
        [ATTESTATION_VERSION, asset, assertion, observed_pass,
         observed_at.isoformat(), source],
        ensure_ascii=True, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
