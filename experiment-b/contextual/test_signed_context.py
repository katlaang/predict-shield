import base64,unittest
from dataclasses import asdict
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from signed_context import verify_envelope,canonical
from synthetic_cohort import splits
class SignedContextTests(unittest.TestCase):
    def setUp(self):
        self.private=Ed25519PrivateKey.generate()
        self.public=self.private.public_key().public_bytes(
          encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        self.payload={"issuer":"independent-identity-service",
          "audience":"ps-research-scoring-gateway",
          "purpose":"pre_request_authentication_context",
          "nonce":"test-unique-nonce-0001","issued_at":2000000000,
          "expires_at":2000000100,"context":asdict(splits()[0][0]["context"])}
    def signed(self,claims=None):
        claims=self.payload if claims is None else claims
        return {"claims":claims,
          "signature_b64":base64.b64encode(self.private.sign(canonical(claims))).decode()}
    def test_signed_feature_acceptance(self):
        result=verify_envelope(self.signed(),public_key=self.public,
             expected_audience="ps-research-scoring-gateway",now=2000000002)
        self.assertEqual(result["decision"],"verified_context_only")
        self.assertEqual(len(result["context"].features()),13)
    def test_tampered_context_rejected(self):
        data=self.signed()
        data["claims"]={**data["claims"],"context":{**data["claims"]["context"],
                                                    "known_resource_from_prior_authorized_history":False}}
        with self.assertRaises(PermissionError):verify_envelope(data,public_key=self.public,
                   expected_audience="ps-research-scoring-gateway",now=2000000002)
    def test_bad_audience_and_expiry(self):
        with self.assertRaises(PermissionError):verify_envelope(self.signed(),public_key=self.public,
                   expected_audience="other-service",now=2000000002)
        with self.assertRaises(PermissionError):verify_envelope(self.signed(),public_key=self.public,
                   expected_audience="ps-research-scoring-gateway",now=2000000200)
    def test_signed_missing_history_abstains(self):
        claim={**self.payload,"context":{**self.payload["context"],
                "known_resource_from_prior_authorized_history":None}}
        result=verify_envelope(self.signed(claim),public_key=self.public,
               expected_audience="ps-research-scoring-gateway",now=2000000002)
        self.assertEqual(result["decision"],"abstain_and_review")
if __name__=="__main__":unittest.main()
