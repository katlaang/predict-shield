"""Append-only SHA256 chained SQLite ledger. Not administrator-proof."""
from __future__ import annotations
import hashlib,json,sqlite3,time,uuid
from pathlib import Path
VERDICTS={"verified_success","verified_failure","inconclusive","not_applicable"}
DECISIONS={"allow","observe","drift_review","block"}
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def canonical_request(method,target,body=b""):
    """Hash stable original method+request target+body, excludes injected proxy/trial headers."""
    if not isinstance(body,bytes):raise TypeError("body must be bytes")
    return method.upper().encode()+b" "+target.encode()+b"\n"+body
def check(event):
    mandatory={"trial_id","experiment_id","app_id","app_version","profile_version","session_id",
               "timestamp","request_sha256","detectors","policy_decision","oracle","comparison_arm"}
    if mandatory-set(event):raise ValueError("missing event fields "+str(mandatory-set(event)))
    if event["comparison_arm"] not in ("control","experimental"):raise ValueError("invalid arm")
    if event["policy_decision"] not in DECISIONS:raise ValueError("invalid decision")
    o=event["oracle"]
    if o.get("verdict") not in VERDICTS:raise ValueError("invalid oracle")
    if o["verdict"] in ("verified_success","verified_failure") and not(o.get("evidence_sha256") and o.get("checker_id")):
        raise ValueError("verified outcome requires independent checker and artifact hash")
    h=event["request_sha256"]
    if not isinstance(h,str) or len(h)!=64 or any(c not in "0123456789abcdef" for c in h):raise ValueError("invalid request hash")
class EvidenceStore:
    def __init__(self,path):
        self.path=Path(path);self.path.parent.mkdir(exist_ok=True,parents=True)
        self.db=sqlite3.connect(self.path,timeout=30,isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,event_json TEXT NOT NULL,prior_hash TEXT NOT NULL,row_hash TEXT NOT NULL UNIQUE);
CREATE TRIGGER IF NOT EXISTS lock_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER IF NOT EXISTS lock_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append-only'); END;
""")
    def append(self,event):
        check(event);raw=canonical(event);self.db.execute("BEGIN IMMEDIATE")
        try:
            prev=self.db.execute("SELECT row_hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            prev=prev[0] if prev else "0"*64
            digest=sha(bytes.fromhex(prev)+raw)
            self.db.execute("INSERT INTO events(event_json,prior_hash,row_hash) VALUES (?,?,?)",(raw.decode(),prev,digest))
            self.db.execute("COMMIT");return digest
        except BaseException:self.db.execute("ROLLBACK");raise
    def verify(self):
        prior="0"*64;n=0
        for raw,previous,h in self.db.execute("SELECT event_json,prior_hash,row_hash FROM events ORDER BY id"):
            n+=1
            if previous!=prior or sha(bytes.fromhex(prior)+raw.encode())!=h:raise ValueError("hash chain broken")
            prior=h
        return {"records":n,"head_sha256":prior}
    def export(self,path):
        result=self.verify()
        Path(path).write_text("".join(r[0]+"\n" for r in self.db.execute("SELECT event_json FROM events ORDER BY id")))
        return {**result,"jsonl_sha256":sha(Path(path).read_bytes())}
    def close(self):self.db.close()
def event(trial,arm,req_hash,status,app_version,profile,score=None,crs=None,oracle=None,latency=0):
    return {"schema_version":"1.0","event_id":str(uuid.uuid4()),"trial_id":trial,
      "experiment_id":"github-golden-smoke","app_id":"owasp-juice-shop","app_version":app_version,
      "profile_version":profile,"session_id":trial,"timestamp":time.time_ns(),
      "request_sha256":req_hash,"comparison_arm":arm,"response_status":status,
      "latency_ms":latency,"detectors":{"ai":score,"crs":crs},"policy_decision":"observe" if arm=="experimental" else "allow",
      "oracle":oracle or {"verdict":"inconclusive","type":"not_applicable","checker_id":None,"evidence_sha256":None}}
