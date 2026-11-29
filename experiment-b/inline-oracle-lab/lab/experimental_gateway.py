"""In-lab HTTP gateway: verified frozen request-only novelty before CRS DetectionOnly.

CRS transaction evidence is not yet joined here. The gateway never invents a
CRS score and never asserts it implements full four-component fusion.
"""
from __future__ import annotations
import http.client,json,os,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from .frozen_field import init
MODEL=init() # startup abort if freeze or code checks fail
UPSTREAM=(os.environ.get("UPSTREAM_HOST","crs_experimental"),int(os.environ.get("UPSTREAM_PORT","8080")))
HOP={"host","connection","content-length","transfer-encoding","accept-encoding","proxy-connection"}
class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a):pass
    def forward(self):
        if self.path=="/__ps_health":
            self.send_response(200);self.send_header("Content-Length","2");self.end_headers()
            self.wfile.write(b"OK");return
        try:
            n=int(self.headers.get("Content-Length","0"))
            if n<0 or n>2097152:self.send_error(413);return
            if self.headers.get("Transfer-Encoding"):self.send_error(501);return
            body=self.rfile.read(n) if n else b""
            tid=self.headers.get("X-Trial-ID","")
            if not tid or len(tid)>128 or not all(c.isalnum() or c in "-_." for c in tid):
                self.send_error(400,"Valid X-Trial-ID required");return
            score=MODEL.score(self.command,self.path,body,self.headers.get("Content-Type",""))
            hdr={k:v for k,v in self.headers.items() if k.lower() not in HOP}
            hdr["Host"]=self.headers.get("Host","lab.example.invalid")
            if body:hdr["Content-Length"]=str(len(body))
            t=time.monotonic_ns()
            c=http.client.HTTPConnection(*UPSTREAM,timeout=30)
            c.request(self.command,self.path,body=body or None,headers=hdr)
            resp=c.getresponse();data=resp.read();elapsed=(time.monotonic_ns()-t)/1e6
            self.send_response(resp.status)
            for k,v in resp.getheaders():
                if k.lower() not in ("transfer-encoding","content-length","connection",
                                      "content-encoding","server","date"):
                    self.send_header(k,v)
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Connection","close")
            for header,key in (("X-PS-Field-Score","score"),("X-PS-Structural-Score","structural"),
                               ("X-PS-Value-Score","value"),("X-PS-Field-Alert","alert"),
                               ("X-PS-Profile-Freeze","version")):
                self.send_header(header,str(score[key]).lower() if isinstance(score[key],bool) else str(score[key]))
            self.end_headers()
            if self.command!="HEAD":self.wfile.write(data)
            self.close_connection=True;c.close()
            print(json.dumps({"trial_id":tid,"score":score["score"],"field_alert":score["alert"],
                              "threshold":score["threshold"],"model":score["version"],
                              "latency_ms":elapsed,"crs_score":None,"policy_decision":"observe"}),flush=True)
        except Exception as e:
            print(json.dumps({"gateway_error_type":type(e).__name__}),flush=True)
            try:self.send_error(502)
            except Exception:pass
    do_GET=do_POST=do_PUT=do_PATCH=do_DELETE=do_HEAD=forward
if __name__=="__main__":
    ThreadingHTTPServer(("0.0.0.0",8081),Handler).serve_forever()
