"""Test that forbidden scanner requests never reach the downstream target."""
import http.server
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from predict_shield.scoped_egress import ScopedUnixHTTPGateway, authorized_http_url


class Target(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.received.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")


class EgressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
        cls.web.received = []
        cls.thread = threading.Thread(target=cls.web.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.web.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.web.shutdown()
        cls.web.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.sock = Path(temporary.name) / "scope.sock"
        self.proxy = ScopedUnixHTTPGateway(self.sock, (self.base + "/vulnerabilities/",), tier="NON_DISRUPTIVE")
        self.proxy.__enter__()
        self.addCleanup(self.proxy.__exit__, None, None, None)
        self.web.received.clear()

    def send(self, method, url):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(5)
            conn.connect(str(self.sock))
            conn.sendall(f"{method} {url} HTTP/1.1\r\nHost: fake.invalid\r\nConnection: close\r\n\r\n".encode())
            buf = []
            while True:
                part = conn.recv(8192)
                if not part:
                    break
                buf.append(part)
        return b"".join(buf)

    def test_in_scope_get_reaches_target(self):
        r = self.send("GET", self.base + "/vulnerabilities/sqli/?id=1")
        self.assertIn(b" 200 ", r)
        self.assertEqual(self.web.received, ["/vulnerabilities/sqli/?id=1"])
        self.assertEqual(self.proxy.stats["allowed"], 1)

    def test_path_traversal_and_wrong_origin_never_reach_target(self):
        bad = [
            self.base + "/setup.php",
            self.base + "/vulnerabilitiesx/",
            self.base + "/vulnerabilities/%2e%2e/setup.php",
            self.base + "/vulnerabilities/../setup.php",
            "http://127.0.0.1:9/vulnerabilities/",
            "http://example.com/vulnerabilities/",
        ]
        for url in bad:
            self.assertIn(b" 403 ", self.send("GET", url), url)
        self.assertEqual(self.web.received, [])
        self.assertEqual(self.proxy.stats["refused"], len(bad))

    def test_non_disruptive_refuses_mutating_methods_before_upstream(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            response = self.send(method, self.base + "/vulnerabilities/sqli/")
            self.assertIn(b" 405 ", response, method)
        self.assertEqual(self.web.received, [])
        self.assertEqual(self.proxy.stats["denied_method"], 4)

    def test_signed_root_can_drop_trailing_slash_for_nuclei_input(self):
        response = self.send("GET", self.base + "/vulnerabilities")
        self.assertIn(b" 200 ", response)
        self.assertEqual(self.web.received, ["/vulnerabilities"])

    def test_connect_disallowed_before_network(self):
        self.assertIn(b" 403 ", self.send("CONNECT", "example.com:443"))
        self.assertEqual(self.web.received, [])

    def test_query_payload_allowed_but_remote_origins_refused(self):
        self.assertTrue(authorized_http_url(
            self.base + "/vulnerabilities/sqli/?id=%27",
            (self.base + "/vulnerabilities/",)))
        self.assertFalse(authorized_http_url(
            "http://192.168.1.50:80/vulnerabilities/",
            ("http://192.168.1.50:80/vulnerabilities/",)))


if __name__ == "__main__":
    unittest.main()
