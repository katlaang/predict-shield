"""Derive a per-action cost table from measured Stage 6C outcomes.

Every number here is read out of one scored campaign. Nothing is estimated,
nothing is modelled, and no dependency structure is assumed, because the
campaign that produced these measurements ran a single fixed topology and
therefore cannot support a structural claim.

What that means in practice: this table prices the four actions *in the plant
that was measured*. It does not predict what they would cost in a plant with
different dependencies, and the companion calibration attempt that tried to
fit a graph to this data found graph and action-identity models with identical
error, which is what a single topology forces.

Source: predict-shield port testbed, Stage 6C, protocol 9e4f0a931b36, plan
abfc3ce53c5b, GitHub Actions run 50702994606, 128 of 128 arms, governance
GOV-POL-OVERRIDE-VERIFIED.

Usage:
    python build_action_costs.py --scored stage6c_scored_run_50702994606.json \\
        --out port_action_costs.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

SCHEMA_VERSION = "port-action-costs/1.0"
EXPECTED_PROTOCOL = "9e4f0a931b360d21"
EXPECTED_PLAN = "abfc3ce53c5b38f6"
CONTROL = "monitor_only"

# The two service groups the campaign exercised, and the unit each is measured
# in. A group is "untampered" for an arm when the tamper landed on the other.
GROUP_UNITS = {"tanks": "m3_discharge_plus_delivery", "cranes": "completed_lifts"}


def check_provenance(scored: dict) -> list[str]:
    """Refuse to build a cost table from a campaign that is not the one named."""
    problems = []
    if not scored.get("completeness", {}).get("complete"):
        problems.append("scored campaign is not complete")
    if not scored["protocol_sha256"].startswith(EXPECTED_PROTOCOL):
        problems.append(f"protocol {scored['protocol_sha256'][:16]} is not "
                        f"{EXPECTED_PROTOCOL}")
    if not scored["plan_sha256"].startswith(EXPECTED_PLAN):
        problems.append(f"plan {scored['plan_sha256'][:16]} is not {EXPECTED_PLAN}")
    if scored.get("excluded_configurations"):
        problems.append("campaign excluded configurations; denominators would differ")
    return problems


def build(scored: dict) -> dict:
    problems = check_provenance(scored)
    if problems:
        raise SystemExit("refusing to build: " + "; ".join(problems))

    descriptive = scored["descriptive"]
    retained = scored["retained_fraction_by_group"]
    control = descriptive[CONTROL]

    actions = {}
    for name, d in sorted(descriptive.items()):
        arms = d["arms"]
        entry = {
            "arms": arms,
            "containment": {
                "contained": d["contained"], "contained_rate": d["contained"] / arms,
                "clean": d["clean"], "clean_rate": d["clean"] / arms,
                "note": ("clean means the tampering was cleared and the process "
                         "envelope held; contained counts clearing alone"),
            },
            "service_retained": {},
            "collateral": {
                "spoiled_units": d["spoiled_units"],
                "reefer_out_of_band_min": d["reefer_out_of_band_min"],
                "overload_lifts": d["overload_lifts"],
                "note": ("totals across all arms for this action, not per arm; "
                         "they are reported, not combined into a score"),
            },
            "absolute_untampered_output": {
                "tanks_m3": d["untampered_tank_m3"],
                "cranes_lifts": d["untampered_crane_lifts"],
                "arms_by_untampered_group": d["arms_by_untampered_group"],
            },
        }
        for group in GROUP_UNITS:
            fraction = retained.get(name, {}).get(group)
            entry["service_retained"][group] = {
                "unit": GROUP_UNITS[group],
                "retained_fraction": fraction,
                "loss_fraction": None if fraction is None else round(1 - fraction, 6),
                "measured_against": CONTROL,
            }
        actions[name] = entry

    # The control defines retention, so it retains everything by construction.
    for group in GROUP_UNITS:
        actions[CONTROL]["service_retained"][group] = {
            "unit": GROUP_UNITS[group], "retained_fraction": 1.0,
            "loss_fraction": 0.0, "measured_against": CONTROL,
            "note": "the control is the denominator, so this is definitional",
        }

    return {
        "schema": SCHEMA_VERSION,
        "provenance": {
            "study": "port testbed Stage 6C",
            "protocol_sha256": scored["protocol_sha256"],
            "plan_sha256": scored["plan_sha256"],
            "governance": scored["governance"],
            "actions_run": "https://github.com/katlaang/port-testbed/actions/runs/50702994606",
            "arms": scored["completeness"]["present"],
            "primary_endpoint": scored["primary_endpoint"],
        },
        "scope": {
            "topologies_exercised": 1,
            "service_groups": sorted(GROUP_UNITS),
            "shared_dependencies_exercised": False,
            "supports": ("the cost of these four actions in the measured plant, "
                         "per untampered service group"),
            "does_not_support": [
                "any claim that cost generalises to a different dependency structure",
                "validation of a dependency-graph predictor, which needs more than "
                "one topology before structure and action identity can be told apart",
                "an exchange rate between residual risk and service loss, which "
                "nothing here measures",
            ],
        },
        "actions": actions,
    }


def summarise(table: dict) -> str:
    lines = [f"{'action':32s} {'clean':>7s} {'tanks kept':>11s} {'cranes kept':>12s}"]
    for name, a in table["actions"].items():
        tanks = a["service_retained"]["tanks"]["retained_fraction"]
        cranes = a["service_retained"]["cranes"]["retained_fraction"]
        lines.append(f"{name:32s} {a['containment']['clean_rate']:7.3f} "
                     f"{tanks:11.4f} {cranes:12.4f}")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scored", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    table = build(json.loads(a.scored.read_text()))
    a.out.write_text(json.dumps(table, indent=2, sort_keys=True) + "\n")
    print(summarise(table))
    print(f"\nwrote {a.out} from {table['provenance']['arms']} measured arms")


if __name__ == "__main__":
    main()
