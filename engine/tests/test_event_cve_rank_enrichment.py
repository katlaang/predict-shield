"""Offline tests of frozen model binding, immutable CVE5 source and fail-closed review."""
import json
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from predict_shield.event_cve_intelligence import assess, load_assets
from predict_shield.event_cve_rank_enrichment import (
    cve5_url, enrich, score_cve, verify_prior,
)

CVE = "CVE-2026-142748"
COMMIT = "a" * 40
FREEZE = "b" * 64
RECORD = {"cveMetadata": {"cveId": CVE, "state": "PUBLISHED", "datePublished": "2026-12-08"},
          "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Lab-only description"}]}}}


class FakeScorer:
    freeze_sha256 = FREEZE

    def __init__(self, rank=0.02, identity=CVE):
        self.rank = rank
        self.identity = identity

    def score_record(self, raw):
        assert json.loads(raw)["cveMetadata"]["cveId"] == CVE
        return SimpleNamespace(cve=self.identity, top_share=self.rank, freeze_sha256=FREEZE)


class FrozenRankTests(unittest.TestCase):
    def setUp(self):
        self.assets = load_assets({"assets": [{
            "asset_id": "lab-iis-1", "confirmed_affected_cves": [CVE],
            "applicability_evidence_id": "snapshot-proof-1",
            "route": "/admin", "essential_route": False,
        }]})
        self.report = assess([{"id": CVE, "vulnStatus": "Analyzed"}],
                             set(), self.assets,
                             observed_at=datetime(2026, 12, 13, tzinfo=timezone.utc))
        self.fetch = lambda url: json.dumps(RECORD).encode()

    def test_pinned_url_uses_correct_1000_id_bucket(self):
        self.assertEqual(cve5_url(COMMIT, CVE),
                         "https://raw.githubusercontent.com/CVEProject/cvelistV5/" +
                         COMMIT + "/cves/2026/142xxx/" + CVE + ".json")
        with self.assertRaises(ValueError):
            cve5_url("../main", CVE)

    def test_valid_frozen_score_with_identity_and_bytes_digest(self):
        r = score_cve(CVE, COMMIT, FakeScorer(), fetch=self.fetch)
        self.assertEqual(r["rank_top_share"], 0.02)
        self.assertEqual(r["frozen_model_sha256"], FREEZE)
        self.assertEqual(len(r["cve5_sha256"]), 64)

    def test_model_identity_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            score_cve(CVE, COMMIT, FakeScorer(identity="CVE-2026-22222"), fetch=self.fetch)

    def test_source_identity_mismatch_rejected(self):
        changed = json.loads(json.dumps(RECORD))
        changed["cveMetadata"]["cveId"] = "CVE-2026-33333"
        with self.assertRaises(ValueError):
            score_cve(CVE, COMMIT, FakeScorer(),
                      fetch=lambda _: json.dumps(changed).encode())

    def test_high_rank_proposal_not_execution(self):
        r = enrich(self.report, self.assets, FakeScorer(), COMMIT, fetch=self.fetch)
        row = r["findings"][0]
        self.assertEqual(row["action"], "QUARANTINE")
        self.assertEqual(row["exploit_rank"], 0.02)
        self.assertTrue(row["requires_independent_policy_approval"])
        self.assertFalse(r["action_executed"])
        self.assertFalse(r["forecast_model_modified"])

    def test_caller_mutation_of_existing_report_rejected(self):
        altered = json.loads(json.dumps(self.report))
        altered["findings"][0]["in_kev"] = True
        with self.assertRaises(ValueError):
            verify_prior(altered, self.assets)

    def test_asset_snapshot_mismatch_rejected(self):
        other = load_assets({"assets": [{"asset_id": "lab-other"}]})
        with self.assertRaises(ValueError):
            verify_prior(self.report, other)

    def test_unknown_asset_does_not_get_a_model_rank(self):
        report = assess([{"id": CVE}], set(), [])
        output = enrich(report, [], FakeScorer(), COMMIT,
                        fetch=lambda _: (_ for _ in ()).throw(Exception("unexpected fetch")))
        self.assertEqual(output["scored_cve_count"], 0)
        self.assertIsNone(output["findings"][0]["exploit_rank"])

    def test_essential_route_still_escalates(self):
        self.assets[0]["essential_route"] = True
        self.report = assess([{"id": CVE}], set(), self.assets)
        r = enrich(self.report, self.assets, FakeScorer(), COMMIT, fetch=self.fetch)
        self.assertEqual(r["findings"][0]["action"], "ESCALATE")


if __name__ == "__main__":
    unittest.main()
