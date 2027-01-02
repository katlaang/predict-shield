"""Post-run regressions; these tests never execute the scored campaign."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from adaptive_evidence import campaign


class PreserveScoredArtifactTests(unittest.TestCase):
    def test_refuses_raw_or_archived_results_before_any_scoring(self):
        for name in ("results.json", "results.json.gz"):
            with self.subTest(artifact=name), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                (root / name).write_bytes(b"preserved")
                with patch.object(campaign, "SCORED", root / "results.json"), \
                     patch.object(campaign, "ARCHIVED_SCORED", root / "results.json.gz"), \
                     patch.object(campaign, "run") as run, \
                     patch.object(campaign, "hashes") as hashes, \
                     patch("sys.argv", ["campaign", "--run", "--prereg-commit", "a"*40]):
                    with self.assertRaisesRegex(SystemExit, "preserve first run"):
                        campaign.main()
                    run.assert_not_called()
                    hashes.assert_not_called()
                self.assertEqual((root / name).read_bytes(), b"preserved")
