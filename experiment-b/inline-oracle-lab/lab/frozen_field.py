"""Persistent verified frozen Juice Shop request-only inference subprocess.

Frozen source module 'lab.py' must not collide with this lab Python package.
"""
from __future__ import annotations
import json,os,subprocess,sys,threading
from pathlib import Path
ROOT=Path(os.environ.get("PS_REPO_ROOT","/workspace"))
WORKER=ROOT/"experiment-b/inline-oracle-lab/score_worker.py"
class FrozenField:
    def __init__(self):
        self.proc=subprocess.Popen([sys.executable,str(WORKER)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE,text=True,bufsize=1)
        self.lock=threading.Lock()
        line=self.proc.stdout.readline()
        try:status=json.loads(line)
        except Exception:raise RuntimeError("Frozen model worker failed on startup: "+line)
        if not status.get("ready"):raise RuntimeError("Frozen model not verified: "+str(status))
        self.version=status["version"]
        self.threshold=status["threshold"]
    def score(self,method,target,body=b"",content_type="",response_status=None,response_body=b""):
        req={"method":method,"target":target,"body":body.decode("utf-8","replace"),
             "content_type":content_type}
        if response_status is not None:
            req["response_status"]=int(response_status)
            req["response_body"]=response_body[:20000].decode("utf-8","replace")
        with self.lock:
            self.proc.stdin.write(json.dumps(req)+"\n")
            self.proc.stdin.flush()
            line=self.proc.stdout.readline()
        if not line:raise RuntimeError("Frozen model worker exited unexpectedly")
        result=json.loads(line)
        if "error" in result:raise RuntimeError("Frozen model inference error: "+str(result))
        return result
def init():return FrozenField()
