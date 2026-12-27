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
    """The set of sources permitted to claim independence, and their keys."""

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

    Each field is written as its byte length, a colon, then its bytes, so the
    encoding is injective whatever the fields contain. An earlier version
    joined the fields with a separator byte, which is unambiguous only while
    no field contains that byte, and nothing here constrains an asset name or
    an assertion string. Where a field could carry the separator, two
    different scopes encoded to the same bytes and so to the same tag: a tag
    issued for asset "plant-1" and assertion "a<US>b" verified for asset
    "plant-1<US>a" and assertion "b", because the boundary between the two
    fields had moved and the tag could not tell. Length prefixing removes the
    ambiguity rather than forbidding the byte, which would have left the same
    defect waiting behind an input check.

    The version string is covered too and has been raised, so a tag issued
    under the old encoding does not verify under this one.
    """
    if observed_at.tzinfo is None:
        raise ValueError("observed_at must be timezone-aware to be attested")
    fields = (ATTESTATION_VERSION, asset, assertion, repr(observed_pass),
              observed_at.isoformat(), source)
    out = bytearray()
    for field in fields:
        encoded = field.encode("utf-8")
        out += str(len(encoded)).encode("ascii") + b":" + encoded
    return bytes(out)
