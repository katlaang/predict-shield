"""Tests for the measured action cost table.

These guard the two things that make the table worth having: every number
traces to the named campaign, and the table does not quietly grow a claim the
single-topology data cannot support.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_action_costs as B  # noqa: E402

HERE = Path(__file__).resolve().parent
SCORED = json.loads((HERE / "stage6c_scored_run_50702994606.json").read_text())


class TestProvenanceGuard(unittest.TestCase):
    def test_the_named_campaign_passes(self):
        self.assertEqual(B.check_provenance(SCORED), [])

    def test_a_different_protocol_is_refused(self):
        bad = SCORED | {"protocol_sha256": "0" * 64}
        self.assertTrue(any("protocol" in p for p in B.check_provenance(bad)))

    def test_a_different_plan_is_refused(self):
        bad = SCORED | {"plan_sha256": "0" * 64}
        self.assertTrue(any("plan" in p for p in B.check_provenance(bad)))

    def test_an_incomplete_campaign_is_refused(self):
        bad = SCORED | {"completeness": SCORED["completeness"] | {"complete": False}}
        self.assertTrue(any("not complete" in p for p in B.check_provenance(bad)))

    def test_excluded_configurations_are_refused(self):
        bad = SCORED | {"excluded_configurations": [{"configuration_id": "TS6C-001"}]}
        self.assertTrue(any("excluded" in p for p in B.check_provenance(bad)))

    def test_build_raises_rather_than_emitting_an_unsourced_table(self):
        with self.assertRaises(SystemExit):
            B.build(SCORED | {"plan_sha256": "0" * 64})


class TestMeasuredValues(unittest.TestCase):
    """Each assertion is the number the campaign reported, not a recomputation."""

    def setUp(self):
        self.table = B.build(SCORED)

    def test_scoped_retained_all_untampered_service_in_both_groups(self):
        s = self.table["actions"]["isolate_and_restart_scoped"]["service_retained"]
        self.assertEqual(s["tanks"]["retained_fraction"], 1.0)
        self.assertEqual(s["cranes"]["retained_fraction"], 1.0)
        self.assertEqual(s["tanks"]["loss_fraction"], 0.0)

    def test_unscoped_lost_service_in_both_groups(self):
        s = self.table["actions"]["isolate_and_restart"]["service_retained"]
        self.assertAlmostEqual(s["tanks"]["loss_fraction"], 0.090736, places=6)
        self.assertAlmostEqual(s["cranes"]["loss_fraction"], 0.073506, places=6)

    def test_misscoped_contained_nothing(self):
        c = self.table["actions"]["isolate_and_restart_misscoped"]["containment"]
        self.assertEqual((c["contained"], c["clean"]), (0, 0))

    def test_scoped_cost_about_one_configuration_of_clean_containment(self):
        scoped = self.table["actions"]["isolate_and_restart_scoped"]["containment"]
        unscoped = self.table["actions"]["isolate_and_restart"]["containment"]
        self.assertEqual((scoped["clean"], unscoped["clean"]), (16, 18))

    def test_the_control_retains_everything_by_definition(self):
        s = self.table["actions"][B.CONTROL]["service_retained"]
        self.assertEqual(s["tanks"]["retained_fraction"], 1.0)
        self.assertIn("definitional", s["tanks"]["note"])

    def test_every_action_reports_all_measured_arms(self):
        for name, a in self.table["actions"].items():
            self.assertEqual(a["arms"], 32, name)
        self.assertEqual(sum(a["arms"] for a in self.table["actions"].values()), 128)

    def test_collateral_is_reported_and_not_combined(self):
        c = self.table["actions"]["isolate_and_restart_scoped"]["collateral"]
        self.assertEqual(c["spoiled_units"], 18)
        self.assertEqual(c["reefer_out_of_band_min"], 675.6)
        self.assertNotIn("score", c)
        self.assertNotIn("weight", c)


class TestScopeIsStated(unittest.TestCase):
    """The table must keep saying what it cannot support."""

    def setUp(self):
        self.table = B.build(SCORED)

    def test_single_topology_is_recorded(self):
        self.assertEqual(self.table["scope"]["topologies_exercised"], 1)
        self.assertFalse(self.table["scope"]["shared_dependencies_exercised"])

    def test_graph_validation_is_explicitly_disclaimed(self):
        text = " ".join(self.table["scope"]["does_not_support"])
        self.assertIn("dependency-graph predictor", text)
        self.assertIn("more than", text)

    def test_no_risk_disruption_exchange_rate_is_asserted(self):
        text = " ".join(self.table["scope"]["does_not_support"])
        self.assertIn("exchange rate", text)
        body = json.dumps(self.table)
        for forbidden in ("lambda", "weight", "combined_score", "net_risk"):
            self.assertNotIn(forbidden, body)

    def test_provenance_names_the_run(self):
        p = self.table["provenance"]
        self.assertEqual(p["arms"], 128)
        self.assertIn("50702994606", p["actions_run"])
        self.assertTrue(p["protocol_sha256"].startswith(B.EXPECTED_PROTOCOL))


if __name__ == "__main__":
    unittest.main(verbosity=2)
