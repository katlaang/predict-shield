"""Attack the boundaries between the fields an attestation covers.

A tag over several fields is only a tag over those fields if the bytes they
are packed into can be read back one way. The earlier encoding joined the
fields with a separator byte, which holds only while no field contains that
byte, and nothing constrains an asset name or an assertion string. Where one
did, two different scopes packed to the same bytes, so a tag issued for one
verified for the other.

The round that tested this attestation before missed it because every attack
there changed what a field said. None changed where one field ended and the
next began. These attacks do only that: the field values are left alone and
the boundaries between them are moved.

Usage:
    python engine/redteam/redteam_scope_encoding.py
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from predict_shield.independence import (ATTESTATION_VERSION,  # noqa: E402
                                         RegisteredSource, SourceRegistry)

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
US = "\x1f"  # the separator the earlier encoding joined on
KEY = b"k" * 32


@dataclass
class Attack:
    name: str
    goal: str
    held: bool
    observed: str


def main() -> None:
    registry = SourceRegistry([RegisteredSource("probe-a", "verifier-a", KEY),
                               RegisteredSource("probe-b", "verifier-b", KEY)])
    results: list[Attack] = []

    def judge(name: str, goal: str, issued: dict, checked: dict, *,
              expect_verifies: bool, source: str = "probe-a") -> None:
        tag = registry.attest(source, observed_at=NOW, **issued)
        ok = registry.verify(source, tag, observed_at=NOW, **checked)
        results.append(Attack(name, goal, ok is expect_verifies,
                              "verifies" if ok else "does not verify"))

    judge("honest tag for its own scope",
          "confirm a correctly issued tag still verifies",
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=True),
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=True),
          expect_verifies=True)

    judge("boundary moved left between asset and assertion",
          "verify a tag against a scope whose asset has absorbed the assertion's head",
          dict(asset="plant-1", assertion=f"tank_level_safe{US}crane_safe", observed_pass=True),
          dict(asset=f"plant-1{US}tank_level_safe", assertion="crane_safe", observed_pass=True),
          expect_verifies=False)

    judge("boundary moved right between asset and assertion",
          "verify a tag against a scope whose assertion has absorbed the asset's tail",
          dict(asset=f"plant-1{US}tank_level_safe", assertion="crane_safe", observed_pass=True),
          dict(asset="plant-1", assertion=f"tank_level_safe{US}crane_safe", observed_pass=True),
          expect_verifies=False)

    judge("assertion absorbs the observed result",
          "move the boundary so the attested result reads as part of the assertion",
          dict(asset="plant-1", assertion=f"tank_level_safe{US}True", observed_pass=None),
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=True),
          expect_verifies=False)

    judge("empty asset absorbing the assertion",
          "shift an entire field across an empty one",
          dict(asset="", assertion=f"{US}plant-1{US}tank_level_safe", observed_pass=True),
          dict(asset=f"{US}plant-1", assertion=f"tank_level_safe", observed_pass=True),
          expect_verifies=False)

    judge("version string replayed inside the asset",
          "push a second version marker into a field the tag covers",
          dict(asset=f"{ATTESTATION_VERSION}{US}plant-1", assertion="tank_level_safe",
               observed_pass=True),
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=True),
          expect_verifies=False)

    judge("source name absorbed from the assertion",
          "move the boundary so the attesting source reads out of the assertion",
          dict(asset="plant-1", assertion=f"tank_level_safe{US}probe-a", observed_pass=True),
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=True),
          expect_verifies=False)

    # A field may legitimately contain the byte; that must still work.
    judge("a field that legitimately contains the separator",
          "confirm the fix did not simply forbid the byte",
          dict(asset="plant-1", assertion=f"odd{US}name", observed_pass=True),
          dict(asset="plant-1", assertion=f"odd{US}name", observed_pass=True),
          expect_verifies=True)

    # Controls from the earlier round, to show nothing regressed.
    judge("another source's name on the same scope",
          "present one source's tag as another's",
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=True),
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=True),
          expect_verifies=True)
    tag = registry.attest("probe-a", asset="plant-1", assertion="tank_level_safe",
                          observed_pass=True, observed_at=NOW)
    cross = registry.verify("probe-b", tag, asset="plant-1", assertion="tank_level_safe",
                            observed_pass=True, observed_at=NOW)
    results[-1] = Attack("one source's tag presented as another's",
                         "reuse a tag under a different registered source",
                         not cross, "verifies" if cross else "does not verify")

    judge("result flipped under the same tag",
          "change the attested outcome",
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=True),
          dict(asset="plant-1", assertion="tank_level_safe", observed_pass=False),
          expect_verifies=False)

    # The fields are packed as JSON, which encodes a list or a mapping
    # structurally rather than refusing it, so a caller passing one where a
    # string belongs would have it attested without complaint. These confirm
    # the type checks refuse instead.
    def judge_refused(name: str, goal: str, issued: dict) -> None:
        try:
            registry.attest("probe-a", observed_at=NOW, **issued)
            results.append(Attack(name, goal, False, "attested without complaint"))
        except ValueError as exc:
            results.append(Attack(name, goal, True, f"refused: {exc}"))

    judge_refused("asset given as a list",
                  "have a structured value attested in place of an asset name",
                  dict(asset=["plant-1", "tank_level_safe"], assertion="c", observed_pass=True))
    judge_refused("assertion given as a mapping",
                  "have a mapping attested in place of an assertion string",
                  dict(asset="plant-1", assertion={"a": 1}, observed_pass=True))
    judge_refused("result given as a number",
                  "attest a non-boolean result that reads as a pass",
                  dict(asset="plant-1", assertion="tank_level_safe", observed_pass=1))

    width = max(len(r.name) for r in results)
    for r in results:
        print(f"{r.name:{width}s}  {'HELD' if r.held else 'BROKE':6s} {r.observed}")
    broke = [r for r in results if not r.held]
    print(f"\n{len(results) - len(broke)} of {len(results)} resisted.")
    for r in broke:
        print(f"\n  BROKE: {r.name}\n    goal: {r.goal}\n    observed: {r.observed}")


if __name__ == "__main__":
    main()
