"""Fail-closed V1 scanner egress boundary.

Only HTTP on a literal IPv4 loopback target is supported for the V1 lab.
The Nuclei process has Docker --network none. A Unix-socket bridge connects
it to this host-side HTTP gateway, which checks every request before making
the first target connection. Post-hoc finding filtering is not authorization.
HTTPS/remote partner scopes deliberately fail closed pending a separate review.
"""
from __future__ import annotations

import http.client
import os
import re
import socketserver
import subprocess
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit

MAX_BODY = 1024 * 1024
MAX_RESPONSE = 8 * 1024 * 1024
MAX_REQUESTS = 20000


def authorized_http_url(url: str, prefixes: tuple[str, ...]) -> bool:
    try:
        u = urlsplit(url)
        if (u.scheme != "http" or u.hostname != "127.0.0.1" or not u.port or
                u.username is not None or u.password is not None or u.fragment):
            return False
        path = u.path
        if (not path.startswith("/") or "%" in path or "\\" in path or "//" in path or
                any(seg in (".", "..") for seg in path.split("/"))):
            return False
        for candidate in prefixes:
            p = urlsplit(candidate)
            if (p.scheme != "http" or p.hostname != "127.0.0.1" or not p.port or
                    p.query or p.fragment or p.username or p.password):
                continue
            if u.port == p.port:
                root = p.path or "/"
                if path in (root, root.rstrip("/") or "/") or path.startswith(root.rstrip("/") + "/"):
                    return True
    except ValueError:
        pass
    return False


class ScopedUnixHTTPGateway:
    def __init__(self, path: Path, allowed_prefixes: tuple[str, ...], tier: str):
        self.path = Path(path)
        self.allowed_prefixes = allowed_prefixes
        if tier not in ("NON_DISRUPTIVE", "INTRUSIVE"):
            raise ValueError("Unsupported scanner tier")
        self.tier = tier
        self.stats = {"allowed": 0, "refused": 0, "errors": 0,
                      "denied_method": 0, "denied_scope": 0, "denied_limits": 0}
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def reject(self, status=403):
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True

            def do_CONNECT(self):
                outer._count("refused")
                self.reject()

            def do_GET(self): self.forward()
            def do_HEAD(self): self.forward()
            def do_POST(self): self.forward()
            def do_PUT(self): self.forward()
            def do_PATCH(self): self.forward()
            def do_DELETE(self): self.forward()

            def forward(self):
                if outer.tier == "NON_DISRUPTIVE" and self.command not in ("GET", "HEAD"):
                    outer._count("refused")
                    outer._count("denied_method")
                    return self.reject(405)
                if not authorized_http_url(self.path, outer.allowed_prefixes):
                    outer._count("refused")
                    outer._count("denied_scope")
                    return self.reject()
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    outer._count("refused")
                    return self.reject(400)
                if (length < 0 or length > MAX_BODY or self.headers.get("Transfer-Encoding") or
                        self.headers.get("Upgrade") or outer.total >= MAX_REQUESTS):
                    outer._count("refused")
                    outer._count("denied_limits")
                    return self.reject(413)
                u = urlsplit(self.path)
                body = self.rfile.read(length) if length else None
                headers = {k: v for k, v in self.headers.items() if k.lower() not in (
                    "host", "connection", "proxy-connection", "proxy-authorization",
                    "content-length", "transfer-encoding", "upgrade")}
                headers["Host"] = f"127.0.0.1:{u.port}"
                headers["Connection"] = "close"
                try:
                    upstream = http.client.HTTPConnection("127.0.0.1", u.port, timeout=20)
                    try:
                        path = u.path + (("?" + u.query) if u.query else "")
                        upstream.request(self.command, path, body=body, headers=headers)
                        reply = upstream.getresponse()
                        payload = reply.read(MAX_RESPONSE + 1)
                        if len(payload) > MAX_RESPONSE:
                            raise ValueError("Response larger than limit")
                        self.send_response_only(reply.status)
                        for key, val in reply.getheaders():
                            if key.lower() not in ("content-length", "transfer-encoding",
                                                   "connection", "keep-alive"):
                                self.send_header(key, val)
                        self.send_header("Content-Length", str(len(payload)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        if self.command != "HEAD":
                            self.wfile.write(payload)
                        outer._count("allowed")
                    finally:
                        upstream.close()
                except (OSError, ValueError, http.client.HTTPException):
                    outer._count("errors")
                    try:
                        self.reject(502)
                    except OSError:
                        pass
                self.close_connection = True

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        self._server_class = Server
        self._handler = Handler
        self._server = None
        self._thread = None

    @property
    def total(self):
        with self._lock:
            return sum(self.stats.values())

    def _count(self, name):
        with self._lock:
            self.stats[name] += 1

    def __enter__(self):
        if self.path.exists():
            raise FileExistsError(self.path)
        self._server = self._server_class(str(self.path), self._handler)
        os.chmod(self.path, 0o600)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=3)
        if self.path.exists():
            self.path.unlink()


def run_scanner_in_no_network_container(*, pin, scope, argv: list[str],
                                        workdir: Path, timeout: int, tier: str):
    """Enforce the V1 network boundary in the OS, not by post-hoc result inspection."""
    if tier not in ("NON_DISRUPTIVE", "INTRUSIVE"):
        raise PermissionError("Unsupported scan tier")
    if scope.environment != "lab":
        raise PermissionError("Only approved lab scans have a V1 network sandbox")
    if not scope.targets or any(not authorized_http_url(p, tuple(scope.targets))
                                for p in scope.targets):
        raise PermissionError("V1 sandbox only accepts literal IPv4 loopback HTTP targets")
    image = os.environ.get("PREDICT_SHIELD_SCANNER_IMAGE", "python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016")
    if not re.fullmatch(r"[a-zA-Z0-9._/-]+@sha256:[0-9a-f]{64}", image):
        raise RuntimeError("Pinned scanner sandbox image digest is required")
    if not Path("/var/run/docker.sock").exists():
        raise RuntimeError("Docker socket unavailable; active scan refused")

    workdir = Path(workdir).resolve()
    # The sandbox runs as the same non-root uid/gid as the runner.
    # No world-writable work directory or Unix socket is required.
    if os.getuid() == 0:
        raise RuntimeError("Scanner sandbox refuses a root-owned runner")
    bridge = Path(__file__).with_name("scanner_sandbox_bridge.py").resolve()
    binary = Path(pin.binary).resolve()
    templates = Path(pin.templates_dir).resolve()

    def convert(arg):
        arg = str(arg)
        if arg == str(binary):
            return "/usr/local/bin/nuclei"
        if arg == str(templates):
            return "/templates"
        if arg == str(workdir) or arg.startswith(str(workdir) + os.sep):
            return "/work" + arg[len(str(workdir)):]
        return arg

    scan_argv = [convert(a) for a in argv]
    scan_argv += ["-p", "http://127.0.0.1:8787", "-dr", "-nh"]
    import uuid
    container_name = "ps-v1-scan-" + uuid.uuid4().hex[:16]
    command = [
        "docker", "run", "--rm", "--name", container_name, "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--pids-limit", "128", "--memory", "1024m", "--cpus", "2",
        "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:rw,nosuid,noexec,size=64m",
        "-e", "HOME=/tmp", "-v", f"{workdir}:/work:rw",
        "-v", f"{binary}:/usr/local/bin/nuclei:ro",
        "-v", f"{templates}:/templates:ro",
        "-v", f"{bridge}:/app/bridge.py:ro",
        "--workdir", "/work", image, "python", "/app/bridge.py",
        *scan_argv,
    ]
    with ScopedUnixHTTPGateway(workdir / "gateway.sock", tuple(scope.targets), tier=tier) as gateway:
        try:
            proc = subprocess.run(command, capture_output=True, text=True,
                                  check=False, timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            proc, timed_out = None, True
        finally:
            # Killing the docker CLI is not proof its daemon-side scanner stopped.
            # Force-remove any remaining container before releasing the gateway.
            subprocess.run(["docker", "rm", "-f", container_name],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False, timeout=15)
        summary = {"network_enforced": True,
                   "access_control": "matched-host-uid-0600-socket",
                   "sandbox": "docker-network-none-unix-http-gateway",
                   "sandbox_image": image, "gateway": dict(gateway.stats),
                   "timed_out": timed_out}
    return proc, summary
