import unittest
from lab.oracles_extended import protected_resource_oracle,canary_effect_oracle
class ApplicationOracleTests(unittest.TestCase):
    def test_authorization_bypass_requires_authoritative_owner(self):
        common=dict(requester_id="alice",protected_owner_id="bob",resource_id="car42",
                    baseline_owner_id="bob",independent_owner_lookup="bob")
        self.assertEqual(protected_resource_oracle(**common,response_status=200,
                        response_resource_id="car42",response_owner_id="bob")["verdict"],"verified_success")
        self.assertEqual(protected_resource_oracle(**common,response_status=403,
                        response_resource_id=None,response_owner_id=None)["verdict"],"verified_failure")
        self.assertEqual(protected_resource_oracle(**{**common,"independent_owner_lookup":"alice"},
                        response_status=200,response_resource_id="car42",
                        response_owner_id="bob")["verdict"],"inconclusive")
    def test_canary_needs_state_or_oob(self):
        self.assertEqual(canary_effect_oracle(nonce="u123",pre_marker="none",
                         post_marker="none",independent_checker="snapshot")["verdict"],"inconclusive")
        self.assertEqual(canary_effect_oracle(nonce="u123",pre_marker="none",
                         post_marker="sentinel:u123",independent_checker="snapshot")["verdict"],"verified_success")
        self.assertEqual(canary_effect_oracle(nonce="u123",pre_marker="none",
                         post_marker="none",independent_checker="listener",
                         callback_nonce="u123")["verdict"],"verified_success")
if __name__=="__main__":unittest.main()
