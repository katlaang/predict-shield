"""Juice Shop isolated gateway: frozen field novelty + native libinjection.

Scores are independent of CRS which operates in DetectionOnly behind this
gateway. Observe-only default forwards every request. Enforce mode can block
high-confidence libinjection SQL injection but NEVER promotes benign profiles.
"""
from __future__ import annotations
import http.client,json,os,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from .frozen_field import init
from .security import signatures,decision

MODEL=init()  # Verifies unchanged frozen model before accepting any requests.
POLICY_MODE=os.environ.get("POLICY_MODE","observe")
if POLICY_MODE not in ("observe","enforce"):
    raise RuntimeError("Invalid POLICY_MODE")
UPSTREAM=(os.environ.get("UPSTREAM_HOST","crs_experimental"),
          int(os.environ.get("UPSTREAM_PORT","8080")))
HOP={"host","connection","content-length","transfer-encoding","accept-encoding","proxy-connection"}

class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a):pass
    def forward(self):
        if self.path=="/__ps_health":
            self.send_response(200)
            self.send_header("Content-Length","2")
            self.end_headers()
            if self.command!="HEAD":self.wfile.write(b"OK")
            return
        try:
            n=int(self.headers.get("Content-Length","0"))
            if n<0 or n>2097152:
                self.send_error(413)
                return
            if self.headers.get("Transfer-Encoding"):
                self.send_error(501)
                return
            body=self.rfile.read(n) if n else b""
            tid=self.headers.get("X-Trial-ID","")
            if not tid or len(tid)>128 or not all(c.isalnum() or c in "-_." for c in tid):
                self.send_error(400,"Valid X-Trial-ID required")
                return
            score=MODEL.score(self.command,self.path,body,self.headers.get("Content-Type",""))
            signature=signatures(self.path,body,self.headers.get("Content-Type",""))
            policy=decision(score["alert"],signature["libinjection_flag"],POLICY_MODE)
            response_headers={
                "X-PS-Field-Score":str(score["score"]),
                "X-PS-Structural-Score":str(score["structural"]),
                "X-PS-Value-Score":str(score["value"]),
                "X-PS-Field-Alert":str(bool(score["alert"])).lower(),
                "X-PS-Profile-Freeze":score["version"],
                "X-PS-Profile-Active":score["active_profile"],
                "X-PS-Libinjection":str(signature["libinjection_flag"]).lower(),
                "X-PS-Policy":policy["verdict"],
                "X-PS-Policy-Mode":POLICY_MODE
            }
            if policy["enforced"]:
                # An enforced gateway block intentionally does not reach CRS;
                # consequently it MUST NOT be counted in matched CRS transactions.
                payload=b"Blocked by explicit experimental signature policy"
                self.send_response(403)
                for key,value in response_headers.items():self.send_header(key,value)
                self.send_header("Content-Length",str(len(payload)))
                self.send_header("Connection","close")
                self.end_headers()
                if self.command!="HEAD":self.wfile.write(payload)
                self.close_connection=True
                print(json.dumps({"trial_id":tid,"policy":policy,"crs_score":None,
                                  "crs_executed":False,"model":score["version"]}),flush=True)
                return
            hdr={k:v for k,v in self.headers.items() if k.lower() not in HOP}
            hdr["Host"]=self.headers.get("Host","lab.example.invalid")
            if body:hdr["Content-Length"]=str(len(body))
            start=time.monotonic_ns()
            c=http.client.HTTPConnection(*UPSTREAM,timeout=30)
            c.request(self.command,self.path,body=body or None,headers=hdr)
            resp=c.getresponse()
            data=resp.read()
            # Response evidence is post-execution observation, never an
            # independently preventive score or a substitute for host telemetry.
            post=MODEL.score(self.command,self.path,body,
                             self.headers.get("Content-Type",""),
                             response_status=resp.status,response_body=data)
            response_headers["X-PS-Response-Shift"]=str(post["response_shift"])
            response_headers["X-PS-Response-Alert"]=str(bool(post["response_alert"])).lower()
            elapsed=(time.monotonic_ns()-start)/1e6
            self.send_response(resp.status)
            for k,v in resp.getheaders():
                if k.lower() not in ("transfer-encoding","content-length",
                                     "connection","content-encoding","server","date"):
                    self.send_header(k,v)
            for key,value in response_headers.items():self.send_header(key,value)
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Connection","close")
            self.end_headers()
            if self.command!="HEAD":self.wfile.write(data)
            self.close_connection=True
            c.close()
            print(json.dumps({"trial_id":tid,"score":score["score"],
                    "field_alert":score["alert"],"libinjection_flag":signature["libinjection_flag"],
                    "policy":policy,"model":score["version"],"latency_ms":elapsed,
                    "crs_score":None,"crs_executed":True,
                    "post_response_shift":post["response_shift"],
                    "post_response_alert":post["response_alert"]}),flush=True)
        except Exception as e:
            print(json.dumps({"gateway_error_type":type(e).__name__}),flush=True)
            try:self.send_error(502)
            except Exception:pass
    do_GET=do_POST=do_PUT=do_PATCH=do_DELETE=do_HEAD=forward

if __name__=="__main__":
    ThreadingHTTPServer(("0.0.0.0",8081),Handler).serve_forever()
