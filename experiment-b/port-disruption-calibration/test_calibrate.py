import copy
import json
import unittest

import calibrate as C


class GraphCalibrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observations = json.loads((C.PORT / "observations.json").read_text())

    def test_scoped_and_unscoped_exposure(self):
        graph = C.fixture_graph()
        self.assertEqual(C.exposure(graph, "plc", "scoped", "cranes"), 0)
        self.assertEqual(C.exposure(graph, "plc", "unscoped", "cranes"), 1)
        self.assertEqual(C.exposure(graph, "cranes", "scoped", "tanks"), 0)
        with self.assertRaises(ValueError):
            C.exposure(graph, "unknown", "scoped", "cranes")

    def test_declared_dependents_change_exposure(self):
        graph = C.fixture_graph()
        graph["edges"].append({"source": "service:cranes", "target": "service:tanks",
                               "relation": "DEPENDS_ON", "status": "DECLARED"})
        self.assertEqual(C.exposure(graph, "plc", "scoped", "cranes"), 1)

    def test_test_outcomes_cannot_change_calibration(self):
        rows = C.records(self.observations, C.fixture_graph())
        splits = C.port.split_groups(C.port.examples(self.observations))
        changed = copy.deepcopy(rows)
        for row in changed:
            if row["id"] in splits["test"]:
                row["loss"] = 0.99
        a, ca = C.fit_exposure(rows, splits["train"], splits["calibration"])
        b, cb = C.fit_exposure(changed, splits["train"], splits["calibration"])
        self.assertEqual(ca, cb)
        self.assertEqual([a(x) for x in (0, 1)], [b(x) for x in (0, 1)])

    def test_reject_overlapping_or_unsupported_exposures(self):
        rows = [{"id": "a", "exposure": 0, "loss": 0},
                {"id": "b", "exposure": 1, "loss": 0.1}]
        with self.assertRaises(ValueError):
            C.fit_exposure(rows, {"a"}, {"a"})
        with self.assertRaises(ValueError):
            C.fit_exposure(rows, {"a"}, {"b"})

    def test_report_keeps_baselines_and_units_separate(self):
        report = C.run(self.observations)
        self.assertEqual(report["status"], "EXPLORATORY_RETROSPECTIVE")
        self.assertEqual(len(report["split_configurations"]["test"]), 4)
        self.assertEqual(set(report["test_disruption_errors"]),
                         {"raw_binary_exposure", "calibrated_exposure",
                          "zero_prediction", "action_only"})
        self.assertIn("fixed_scoped", report["test_policies"])


if __name__ == "__main__":
    unittest.main()
