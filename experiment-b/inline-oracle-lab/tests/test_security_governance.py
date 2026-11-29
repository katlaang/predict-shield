import unittest
from lab.security import candidate_values,decision
from lab.profile_governance import Candidate,approve

class PolicyTests(unittest.TestCase):
    def test_extract_nested_fields(self):
        vals=candidate_values("/rest/user/login?lang=sw",b'{"email":"bob","scope":["red","blue"]}',"application/json")
        self.assertEqual(vals,["sw","bob","red","blue"])
    def test_shadow_never_blocks(self):
        self.assertEqual(decision(True,True)["verdict"],"observe")
    def test_enforced_signature(self):
        self.assertEqual(decision(False,True,"enforce")["verdict"],"block")
        self.assertEqual(decision(True,False,"enforce")["verdict"],"drift_review")
    def test_no_poison_promotion_without_external_evidence(self):
        item=Candidate("lab","new","prior",0,1)
        for args in ({"trusted_release":False,"independent_validation":True,"signed_approval":True},
                     {"trusted_release":True,"independent_validation":False,"signed_approval":True},
                     {"trusted_release":True,"independent_validation":True,"signed_approval":False}):
            self.assertFalse(approve(item,**args)["promoted"])
        self.assertEqual(approve(item,trusted_release=True,independent_validation=True,
                         signed_approval=True)["state"],"eligible_for_registry_promotion")
        self.assertFalse(approve(item,trusted_release=True,independent_validation=True,
                         signed_approval=True)["promoted"])
    def test_expansion_budget(self):
        item=Candidate("lab","new","prior",1,1)
        self.assertEqual(approve(item,trusted_release=True,independent_validation=True,
                         signed_approval=True)["state"],"quarantined")
if __name__=="__main__":unittest.main()
