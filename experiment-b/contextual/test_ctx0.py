import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from context_features import TrustedContext,FEATURE_NAMES
from synthetic_cohort import splits
from train_ctx0 import run
class ContextSafetyTests(unittest.TestCase):
    def setUp(self):
        self.c=splits()[0][0]["context"]
    def test_no_oracle_or_outcome_in_features(self):
        self.assertEqual(len(self.c.features()),len(FEATURE_NAMES))
        self.assertTrue(all(x not in FEATURE_NAMES for x in (
            "is_synthetic_probe","oracle_verified","http_status","response_body",
            "ground_truth","crs_verdict","attacker_label")))
    def test_untrusted_headers_cannot_authorize_features(self):
        with self.assertRaises(PermissionError):
            TrustedContext.from_trusted_event({
               "actor_id":"fake","X-Forwarded-For":"192.0.2.1",
               "X-Resource-Owner":"fake"},verified_provenance=False)
    def test_missing_history_abstains(self):
        for bad in (replace(self.c,known_resource_from_prior_authorized_history=None),
                    replace(self.c,known_session=False),
                    replace(self.c,provenance="untrusted_request_header")):
            self.assertTrue(bad.requires_review())
            with self.assertRaises(ValueError):bad.features()
    def test_split_independence(self):
        dev,cal,hold=splits()
        self.assertEqual((len(dev),len(cal),len(hold)),(96,48,56))
        self.assertFalse({x["actor"] for x in dev}&{x["actor"] for x in hold})
        self.assertFalse({x["actor"] for x in cal}&{x["actor"] for x in hold})
        self.assertEqual(sum(x["is_synthetic_probe"] for x in hold),8)
    def test_simulation_deterministic_not_security_measurement(self):
        with TemporaryDirectory() as d:
            r=run(Path(d))
            self.assertEqual(r["status"],"simulation_only")
            self.assertEqual(r["data_counts"]["heldout_benign"],48)
            self.assertEqual(r["data_counts"]["heldout_synthetic_probes"],8)
            self.assertTrue((Path(d)/"context-model.pkl").is_file())
            self.assertIn("Synthetic data only",r["scope"])
if __name__=="__main__":unittest.main()
