import copy
import json
import unittest
from pathlib import Path

import selector

HERE = Path(__file__).resolve().parent


class PortSelectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observations = json.loads((HERE / "observations.json").read_text())
        cls.rows = selector.examples(cls.observations)
        cls.splits = selector.split_groups(cls.rows)
        cls.model = selector.fit(cls.rows, cls.splits["train"])

    def test_groups_do_not_cross_splits(self):
        a, b, c = self.splits.values()
        self.assertEqual((len(a), len(b), len(c)), (8, 4, 4))
        self.assertFalse(a & b or a & c or b & c)
        self.assertEqual(len(self.rows), 32)

    def test_duplicate_and_bad_control_rejected(self):
        with self.assertRaises(ValueError):
            selector.examples(self.observations + self.observations[:1])
        bad = copy.deepcopy(self.observations)
        bad[0]["control_output"] = 0
        with self.assertRaises(ValueError):
            selector.examples(bad)

    def test_policy_cannot_choose_unpermitted_action(self):
        model = selector.calibrate(self.model, self.rows, self.splits["calibration"])
        self.assertEqual(selector.choose(model, "plc", ["unscoped"]), "unscoped")
        self.assertIsNone(selector.choose(model, "plc", []))
        with self.assertRaises(ValueError):
            selector.choose(model, "plc", ["unknown"])

    def test_test_labels_do_not_change_fit_or_calibration(self):
        altered = copy.deepcopy(self.rows)
        for row in altered:
            if row["id"] in self.splits["test"]:
                row["clean"], row["loss"] = 0.123, 0.456
        a = selector.calibrate(self.model, self.rows, self.splits["calibration"])
        b = selector.calibrate(selector.fit(altered, self.splits["train"]), altered,
                               self.splits["calibration"])
        x = [selector.features(t, act) for t in ("plc", "cranes") for act in selector.ACTIONS]
        self.assertEqual(a.predict(x), b.predict(x))

    def test_features_exclude_outcomes_and_scenario_metadata(self):
        self.assertEqual(selector.features("plc", "scoped"), [0.0, 1.0])
        with self.assertRaises(ValueError):
            selector.features("unknown", "scoped")


if __name__ == "__main__":
    unittest.main()
