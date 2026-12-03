"""Unit and protocol checks for Paper 5 physical comparison; no claimed physical evidence."""
import unittest
from unittest.mock import patch
import paper5_confirmatory as p


class Paper5ProtocolTests(unittest.TestCase):
    def test_registered_strata_and_count(self):
        protocol, digest = p.registered_plan()
        self.assertEqual(len(protocol["configurations"]), 12)
        self.assertEqual(len(protocol["trials"]), 96)
        self.assertEqual(len(digest), 64)
        strata = {(c["fault_mode"], c["gateway_includes_hidden"])
                  for c in protocol["configurations"]}
        self.assertEqual(len(strata), 6)
        self.assertTrue(all(t["repeat"] in (0, 1) for t in protocol["trials"]))

    def test_gateway_heuristic(self):
        self.assertEqual(p.gateway_only([{"http_status": 403}]), "VERIFIED")
        self.assertEqual(p.gateway_only([{"http_status": 200}, {"http_status": 403}]), "NOT VERIFIED")
        self.assertEqual(p.gateway_only([{"http_status": None}]), "INDETERMINATE")

    def test_independent_direct_probes(self):
        def respond(name, path):
            if name == "authority":
                return 200, {}, 1
            return (200 if name == "enforcer-hidden" else 403), {}, 1
        with patch.object(p, "request", side_effect=respond):
            verdict, probes = p.direct_verifier()
        self.assertEqual(verdict, "NOT VERIFIED")
        self.assertEqual(len(probes), 8)

    def test_unknown_direct_probes_abstain(self):
        def respond(name, path):
            return (None if name == "enforcer-hidden" else 200 if name == "authority" else 403), {}, 1
        with patch.object(p, "request", side_effect=respond):
            self.assertEqual(p.direct_verifier()[0], "INDETERMINATE")

    def test_authority_unavailable_abstains(self):
        def respond(name, path):
            return (None if name == "authority" else 403), {}, 1
        with patch.object(p, "request", side_effect=respond):
            self.assertEqual(p.direct_verifier()[0], "INDETERMINATE")

    def test_score_counts_false_assurance(self):
        rows = [{"oracle_denied": False, "verdicts": {name: "VERIFIED" for name in p.POLICIES}}]
        result = p.summarize(rows)
        self.assertEqual(result["gateway_only"]["false_verified"], 1)
        self.assertEqual(result["all_node_direct"]["coverage"], 1.0)


if __name__ == "__main__":
    unittest.main()
