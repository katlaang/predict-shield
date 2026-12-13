"""No-network contract tests for event-triggered CVE intelligence."""
import unittest
from datetime import datetime, timedelta, timezone

from predict_shield.event_cve_intelligence import (
    NVD, assess, fetch_modified, kev_index, load_assets, parse_time,
)


class EventCveTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 12, 12, 1, tzinfo=timezone.utc)
        self.end = self.start + timedelta(hours=6)
        self.cve = {"id": "CVE-2026-142748", "vulnStatus": "Analyzed",
                    "published": "2026-12-08T00:00:00.000"}

    def test_nvd_modified_page(self):
        urls = []
        def fake(url):
            urls.append(url)
            return {"totalResults": 1, "vulnerabilities": [{"cve": self.cve}]}
        out = fetch_modified(self.start, self.end, fetch=fake, sleep=lambda _: None)
        self.assertEqual(out, [self.cve])
        self.assertIn("lastModStartDate=", urls[0])
        self.assertTrue(urls[0].startswith(NVD + "?"))

    def test_nvd_incomplete_pagination_refused(self):
        def incomplete(url):
            return {"totalResults": 3, "vulnerabilities": []}
        with self.assertRaises(ValueError):
            fetch_modified(self.start, self.end, fetch=incomplete, sleep=lambda _: None)

    def test_nvd_duplicate_refused(self):
        with self.assertRaises(ValueError):
            fetch_modified(self.start, self.end,
                           fetch=lambda _: {"totalResults": 2, "vulnerabilities":
                                             [{"cve": self.cve}, {"cve": self.cve}]},
                           sleep=lambda _: None)

    def test_unbounded_window_refused(self):
        with self.assertRaises(ValueError):
            fetch_modified(self.start, self.start + timedelta(days=3), fetch=lambda _: {})

    def test_kev_schema(self):
        self.assertEqual(kev_index({"vulnerabilities": [{"cveID": self.cve["id"]}]}),
                         {self.cve["id"]})
        with self.assertRaises(ValueError):
            kev_index({"vulnerabilities": [{"cveID": self.cve["id"]}] * 2})

    def test_unknown_asset_not_called_unaffected(self):
        result = assess([self.cve], {self.cve["id"]}, [])
        row = result["findings"][0]
        self.assertEqual(row["applicability"], "UNKNOWN")
        self.assertEqual(row["action"], "REVIEW_APPLICABILITY")
        self.assertFalse(result["action_executed"])

    def test_kev_affected_asset_is_review_only(self):
        assets = load_assets({"assets": [{
            "asset_id": "lab-iis-1", "confirmed_affected_cves": [self.cve["id"]],
            "applicability_evidence_id": "lab-confirmation-12", "route": "/admin"
        }]})
        r = assess([self.cve], {self.cve["id"]}, assets)
        row = r["findings"][0]
        self.assertEqual(row["action"], "QUARANTINE")
        self.assertEqual(row["route_quarantine_candidate"], ["/admin"])
        self.assertTrue(row["requires_independent_policy_approval"])
        self.assertFalse(r["action_executed"])

    def test_no_auto_quarantine_for_essential_route(self):
        assets = load_assets({"assets": [{
            "asset_id": "control-1", "confirmed_affected_cves": [self.cve["id"]],
            "applicability_evidence_id": "proof", "route": "/control",
            "essential_route": True
        }]})
        row = assess([self.cve], {self.cve["id"]}, assets)["findings"][0]
        self.assertEqual(row["action"], "ESCALATE")

    def test_missing_applicability_proof_rejected(self):
        with self.assertRaises(ValueError):
            load_assets({"assets": [{
                "asset_id": "asset-a", "confirmed_affected_cves": [self.cve["id"]]
            }]})

    def test_missing_timezone_refused(self):
        with self.assertRaises(ValueError):
            parse_time("2026-12-12T09:00:00")

    def test_rejected_record_not_alerted(self):
        out = assess([{"id": "CVE-2026-142748", "vulnStatus": "Rejected"}],
                     {"CVE-2026-142748"}, [])
        self.assertEqual(out["findings"], [])


if __name__ == "__main__":
    unittest.main()
