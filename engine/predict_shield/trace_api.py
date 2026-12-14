"""Read-only, authenticated HTTP view of case traces for the dashboard.

Routes (GET only):

    /                       the trace dashboard page
    /trace.js               its script (served as a file so the page can use a
                            strict Content-Security-Policy with no inline code)
    /api/cases              summary of every case
    /api/cases/<case_id>    one case's full trace, with its verification result

Every /api route requires `Authorization: Bearer <token>`. The token comes from
the operator (environment or secret store), must be at least 32 characters,
and is compared in constant time. Failures return a fixed 401 body. Nothing
here writes to a trace, executes, approves or verifies an action. The server
binds to loopback unless the operator passes another address, and has no TLS
of its own: put it behind a TLS-terminating proxy before exposing it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .case_trace import CASE_ID, CaseTrace, list_cases

DASHBOARD_DIR = Path(__file__).resolve().parents[2] / "dashboard"
STATIC = {"/": ("trace.html", "text/html; charset=utf-8"),
          "/trace.js": ("trace.js", "text/javascript; charset=utf-8")}
HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' "
                               "'unsafe-inline'; connect-src 'self'; base-uri 'none'; "
                               "form-action 'none'; frame-ancestors 'none'",
}


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def make_server(trace_root, token: str, host: str = "127.0.0.1", port: int = 0,
                static_dir: Path = DASHBOARD_DIR) -> ThreadingHTTPServer:
    if not isinstance(token, str) or len(token) < 32:
        raise ValueError("Dashboard token must be at least 32 characters")
    expected = _digest(token)
    root = Path(trace_root)
    static_dir = Path(static_dir)

    class Handler(BaseHTTPRequestHandler):
        server_version = "predict-shield-trace"
        sys_version = ""

        def log_message(self, *args):  # no request logging of headers or tokens
            pass

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            for name, value in HEADERS.items():
                self.send_header(name, value)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, obj) -> None:
            self._send(status, json.dumps(obj, sort_keys=True).encode("utf-8"),
                       "application/json")

        def _authorized(self) -> bool:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return False
            return hmac.compare_digest(_digest(header[7:]), expected)

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in STATIC:
                name, kind = STATIC[path]
                self._send(200, (static_dir / name).read_bytes(), kind)
                return
            if not path.startswith("/api/"):
                self._json(404, {"error": "not found"})
                return
            if not self._authorized():
                self._json(401, {"error": "unauthorized"})
                return
            if path == "/api/cases":
                self._json(200, {"cases": list_cases(root)})
                return
            prefix = "/api/cases/"
            case_id = path[len(prefix):] if path.startswith(prefix) else ""
            if not CASE_ID.fullmatch(case_id) or not (root / (case_id + ".jsonl")).exists():
                self._json(404, {"error": "not found"})
                return
            self._json(200, CaseTrace(root, case_id).export())

        def _refuse(self):
            self._json(405, {"error": "read-only"})

        do_POST = do_PUT = do_DELETE = do_PATCH = _refuse  # noqa: N815

    return ThreadingHTTPServer((host, port), Handler)


def serve_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--traces", required=True, help="Directory of case trace files")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    token = os.environ.get("PREDICT_SHIELD_DASHBOARD_TOKEN", "")
    server = make_server(args.traces, token, args.host, args.port)
    print(f"Serving traces read-only on http://{args.host}:{server.server_address[1]}/")
    server.serve_forever()


if __name__ == "__main__":
    main()
