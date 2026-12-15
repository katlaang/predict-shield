import tempfile,unittest
from pathlib import Path
from lab.profile_registry import ProfileRegistry,authorization
class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.db=ProfileRegistry(Path(self.t.name)/"profiles.sqlite3")
        self.db.bootstrap("juice","prior")
        self.key=b"independent-authority-test-only"
        self.payload={"app_id":"juice","parent_digest":"prior","proposed_digest":"next",
                      "approved_release":"release-1","independent_validation_digest":"audit-sha",
                      "max_new_fields":0,"new_fields":0}
    def tearDown(self):self.db.db.close();self.t.cleanup()
    def test_signed_promote_and_rollback(self):
        signed=authorization(self.payload,self.key)
        self.assertEqual(self.db.promote(self.payload,signed,self.key)["revision"],1)
        with self.assertRaises(ValueError):self.db.promote(self.payload,signed,self.key)
        p={"app_id":"juice","expected":"next","restore":"prior","operation":"rollback"}
        self.assertEqual(self.db.rollback("juice","next","prior",authorization(p,self.key),self.key),2)
        self.assertEqual(self.db.current("juice"),("prior",2))
    def test_unsigned_or_tampered_never_promotes(self):
        with self.assertRaises(PermissionError):self.db.promote(self.payload,"bad",self.key)
        signed=authorization(self.payload,self.key)
        tampered={**self.payload,"new_fields":1}
        with self.assertRaises(PermissionError):self.db.promote(tampered,signed,self.key)
        self.assertEqual(self.db.current("juice"),("prior",0))
    def test_budget_and_validation_enforced(self):
        for changed in ({**self.payload,"new_fields":1},
                        {**self.payload,"independent_validation_digest":None}):
            with self.assertRaises(PermissionError):
                self.db.promote(changed,authorization(changed,self.key),self.key)
        self.assertEqual(self.db.current("juice"),("prior",0))
if __name__=="__main__":unittest.main()
