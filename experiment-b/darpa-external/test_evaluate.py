import json
import tempfile
import unittest
from pathlib import Path

import duckdb
from evaluate import HOUR, evaluate


class EvaluationTest(unittest.TestCase):
    def test_small_chronological_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            con = duckdb.connect()
            nodes = str(root / "THEIA_E3_process_node_table.parquet")
            events = str(root / "THEIA_E3_event_table.parquet")
            con.execute(f"""COPY (SELECT i AS index_id, 'process-' || i AS node_uuid
              FROM range(4) t(i)) TO '{nodes}' (FORMAT PARQUET)""")
            con.execute(f"""COPY (SELECT i % 4 AS src_index_id, (i+1) % 4 AS dst_index_id,
              CASE WHEN i % 3=0 THEN 'EVENT_EXECUTE' ELSE 'EVENT_READ' END AS operation,
              (i // 4) * {HOUR} AS timestamp_rec FROM range(80) t(i))
              TO '{events}' (FORMAT PARQUET)""")
            con.close()
            (root / "theia_labels.csv").write_text("uuid,label\nprocess-0,attack\n")
            a = evaluate(root, "THEIA", 2, root / "temp")
            b = evaluate(root, "THEIA", 2, root / "temp")
            self.assertEqual(a, b)
            self.assertEqual(a["event_rows"], 80)
            self.assertEqual(a["labeled_processes_in_test_candidates"], 1)
            for result in a["results"].values():
                self.assertEqual(result["reviewed_windows"], 30)
                self.assertLessEqual(result["labeled_processes_hit"], 1)


if __name__ == "__main__":
    unittest.main()
