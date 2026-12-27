import json,sqlite3,tempfile,unittest
from pathlib import Path
from lab.evidence import EvidenceStore,canonical_request,sha,event
from lab.crs_audit import docs,parse
from lab.oracles import challenge_delta

class LaboratoryCoreTests(unittest.TestCase):
    def test_hash_canonical_request(self):
        x=canonical_request("GET","/rest/products/search?q=apple")
        self.assertEqual(x,b"GET /rest/products/search?q=apple\n")
        self.assertEqual(sha(x),sha(canonical_request("get","/rest/products/search?q=apple")))
    def test_ledger_integrity_append_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=EvidenceStore(Path(tmp)/"a.sqlite3")
            e=event("trial-1","control",sha(b"example"),200,"digest","frozen")
            s.append(e)
            self.assertEqual(s.verify()["records"],1)
            with self.assertRaises(sqlite3.DatabaseError):
                s.db.execute("DELETE FROM events WHERE id=1")
            with self.assertRaises(sqlite3.DatabaseError):
                s.db.execute("UPDATE events SET event_json='{}' WHERE id=1")
            s.close()
    def test_oracle_inconclusive_without_independent_proof(self):
        a={"data":[{"key":"adminLogin","solved":False}]}
        b={"data":[{"key":"adminLogin","solved":True}]}
        self.assertEqual(challenge_delta(a,b,isolated=True)["verdict"],"inconclusive")
    def test_parser_correlates_headers(self):
        d={"transaction":{"request":{"headers":{"X-Trial-ID":"trial-1"}},
             "messages":[{"message":"test","details":{"ruleId":"942100"}}]}}
        self.assertEqual(parse(d)["crs_matched_rules"],["942100"])
        self.assertEqual(len(list(docs(json.dumps(d)+"\n"+json.dumps(d)))),2)

if __name__=="__main__":unittest.main()
