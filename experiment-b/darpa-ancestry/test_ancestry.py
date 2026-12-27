import unittest
import tempfile
from pathlib import Path
import duckdb

import numpy as np
from sklearn.ensemble import IsolationForest
from ancestry import DAY, HOUR, Links, evaluate


class AncestryControls(unittest.TestCase):
    def test_time_direction_depth_and_irrelevant_edges(self):
        graph = Links([(1, 2, 10, True), (2, 3, 20, False),
                       (3, 4, 30, False), (90, 91, 12, True),
                       (99, 4, 50, True)])
        self.assertEqual(graph.features(4, 40), [1, 0, 1, 3])
        self.assertEqual(graph.features(4, 30), [0, 0, 0, 0])
        self.assertEqual(graph.features(91, 40), [1, 1, 0, 1])
        self.assertEqual(graph.features(4, DAY + 51), [0, 0, 0, 0])
        self.assertEqual(Links([(2, 3, 20, False), (1, 2, 25, True)])
                         .features(3, 40), [1, 0, 0, 1])

    def test_parquet_link_and_marker_join(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            con = duckdb.connect()
            nodes = root / "THEIA_E3_process_node_table.parquet"
            events = root / "THEIA_E3_event_table.parquet"
            con.execute(f"COPY (SELECT i AS index_id, 'p' || i AS node_uuid FROM range(3) t(i)) TO '{nodes}' (FORMAT PARQUET)")
            con.execute(f"""COPY (
              SELECT 1::BIGINT AS src_index_id, 2::BIGINT AS dst_index_id,
                'EVENT_READ' AS operation, i*{HOUR} AS timestamp_rec FROM range(20) t(i)
              UNION ALL SELECT 0,2,'EVENT_EXECUTE',{HOUR}
              UNION ALL SELECT 0,1,'EVENT_FORK',{HOUR}+1
            ) TO '{events}' (FORMAT PARQUET)""")
            con.close()
            (root / "theia_labels.csv").write_text("uuid,label\np1,attack\n")
            result = evaluate(root, "THEIA", "hour-end")
            self.assertGreater(result["test_windows_with_parent_marker"], 0)
            self.assertEqual(result["eligible_labeled_processes"], 1)
            audited = evaluate(root, "THEIA", "hour-end", audit=True)
            for key, value in result["results"].items():
                self.assertEqual(value, audited["results"][key])
            self.assertEqual(audited["diagnostics"]["status"], "post_hoc_exploratory")

    def test_context_can_separate_identical_local_observations(self):
        # A deliberately rare marker on a direct parent. Local observations
        # are identical. This is a positive control, not a real-world result.
        graph = Links([(i, i+10000, 10, i < 10) for i in range(1000)])
        context = np.array([graph.features(i+10000, 20) for i in range(1000)])
        local = np.ones((1000, 1))
        model = IsolationForest(n_estimators=100, max_samples=256, random_state=42)
        model.fit(np.column_stack([local, context]))
        a = -model.score_samples(np.array([[1, *graph.features(10000, 20)],
                                          [1, *graph.features(10100, 20)]]))
        self.assertGreater(a[0], a[1])
        baseline = IsolationForest(n_estimators=100, random_state=42).fit(local)
        b = baseline.score_samples(np.ones((2, 1)))
        self.assertEqual(b[0], b[1])


if __name__ == "__main__":
    unittest.main()
