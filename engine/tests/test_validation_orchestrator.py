"""Authorized validation runner: scope, tiers, limits and result handling.

A stand-in scanner script records its arguments and prints prepared results,
so these tests check the runner without network access or a real scanner."""
import hashlib
import json
import subprocess
import stat
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from predict_shield.validation_orchestrator import (
    INTRUSIVE, NON_DISRUPTIVE, ScannerPin, ValidationRequest, in_scope, run_validation, scanner_input_url,
    sign_scope, verify_scope,
)

NOW = datetime(2026, 12, 14, 1, tzinfo=timezone.utc)
BASE = "http://127.0.0.1:18091"


def hexkey(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


class ValidationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.owner = Ed25519PrivateKey.generate()
        self.keys = {"lab-owner": hexkey(self.owner)}
        tech = self.dir / "templates" / "http" / "technologies"
        tech.mkdir(parents=True)
        (tech / "detect.yaml").write_text(
            "id: detect\ninfo:\n  tags: tech\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}'\n")
        (tech / "writes.yaml").write_text(
            "id: writes\ninfo:\n  tags: rce,thinkphp\nhttp:\n  - raw:\n      - |\n"
            "        POST /x.php HTTP/1.1\n        Host: {{Hostname}}\n")
        self.results = self.dir / "results.jsonl"
        self.argv_log = self.dir / "argv.json"
        script = self.dir / "fake-nuclei"
        script.write_text(
            "#!/usr/bin/env python3\nimport json,sys,shutil\n"
            f"json.dump(sys.argv[1:], open({str(self.argv_log)!r},'w'))\n"
            "out=sys.argv[sys.argv.index('-o')+1]\n"
            f"shutil.copy({str(self.results)!r}, out)\n")
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        self.pin = ScannerPin(script, hashlib.sha256(script.read_bytes()).hexdigest(),
                              self.dir / "templates")
        self.results.write_text("")

    def scope(self, **over):
        body = {"scope_id": "lab-dvwa", "owner_id": "lab-owner", "environment": "lab",
                "targets": [BASE + "/vulnerabilities/"], "tiers": [NON_DISRUPTIVE, INTRUSIVE],
                "not_before": (NOW - timedelta(hours=1)).isoformat(),
                "not_after": (NOW + timedelta(hours=1)).isoformat(),
                "max_requests_per_second": 20, "max_concurrency": 5, "max_minutes": 10}
        body.update(over)
        return verify_scope(sign_scope(body, self.owner), self.keys)

    def run_req(self, scope, tier=NON_DISRUPTIVE, targets=(BASE + "/vulnerabilities/sqli/?id=1",),
                tags=("sqli",)):
        return run_validation(self.pin, scope, ValidationRequest("c1", tier, tuple(targets), tags),
                              now=NOW, runner=subprocess.run)

    def test_scanner_target_normalization_retains_signed_scope(self):
        value = BASE + "/vulnerabilities/"
        self.assertEqual(scanner_input_url(value), BASE + "/vulnerabilities")
        self.assertTrue(in_scope(scanner_input_url(value), [value]))
        self.assertEqual(scanner_input_url(BASE + "/"), BASE + "/")

    def test_scope_prefix_matching_is_exact(self):
        prefixes = [BASE + "/vulnerabilities/"]
        self.assertTrue(in_scope(BASE + "/vulnerabilities/sqli/?id=1", prefixes))
        for url in ("http://127.0.0.1:18092/vulnerabilities/", "https://127.0.0.1:18091/vulnerabilities/",
                    BASE + "/vulnerabilitiesx/", BASE + "/setup.php", "http://evil/vulnerabilities/",
                    "file:///etc/passwd"):
            self.assertFalse(in_scope(url, prefixes), url)

    def test_unsigned_or_altered_scope_refused(self):
        body = sign_scope({"scope_id": "s", "owner_id": "lab-owner", "environment": "lab",
                           "targets": [BASE + "/"], "tiers": [NON_DISRUPTIVE],
                           "not_before": NOW.isoformat(),
                           "not_after": (NOW + timedelta(hours=1)).isoformat(),
                           "max_requests_per_second": 5, "max_concurrency": 1,
                           "max_minutes": 5}, self.owner)
        tampered = dict(body, targets=["http://other.example/"])
        with self.assertRaises(ValueError):
            verify_scope(tampered, self.keys)
        with self.assertRaises(ValueError):
            verify_scope(sign_scope(body, Ed25519PrivateKey.generate()), self.keys)

    def test_non_disruptive_excludes_intrusive_tags_and_disables_callbacks(self):
        self.run_req(self.scope())
        argv = json.loads(self.argv_log.read_text())
        self.assertIn("-no-interactsh", argv)
        self.assertIn("-disable-update-check", argv)
        self.assertEqual(argv[argv.index("-etags") + 1], "dos,intrusive,fuzz,bruteforce,brute-force")
        self.assertEqual(argv[argv.index("-rl") + 1], "20")
        self.assertNotIn("-dast", argv)

    def test_intrusive_needs_scope_and_never_runs_in_production(self):
        with self.assertRaises(PermissionError):
            self.run_req(self.scope(tiers=[NON_DISRUPTIVE]), tier=INTRUSIVE)
        with self.assertRaises(PermissionError):
            self.run_req(self.scope(environment="production"), tier=INTRUSIVE)
        self.run_req(self.scope(), tier=INTRUSIVE)
        self.assertIn("-dast", json.loads(self.argv_log.read_text()))

    def test_out_of_scope_target_and_window_refused(self):
        with self.assertRaises(PermissionError):
            self.run_req(self.scope(), targets=(BASE + "/setup.php",))
        late = self.scope(not_after=(NOW - timedelta(minutes=1)).isoformat(),
                          not_before=(NOW - timedelta(hours=2)).isoformat())
        with self.assertRaises(PermissionError):
            self.run_req(late)
        self.assertFalse(self.argv_log.exists())

    def test_changed_binary_refused(self):
        bad = ScannerPin(self.pin.binary, "0" * 64, self.pin.templates_dir)
        with self.assertRaises(RuntimeError):
            run_validation(bad, self.scope(), ValidationRequest(
                "c", NON_DISRUPTIVE, (BASE + "/vulnerabilities/",)), now=NOW, runner=subprocess.run)

    def test_findings_parsed_and_out_of_scope_matches_kept_apart(self):
        inside = {"template-id": "sqli-error-based", "info": {"name": "SQLi", "severity": "critical",
                  "tags": ["sqli", "dast"]}, "matched-at": BASE + "/vulnerabilities/sqli/?id=1'",
                  "type": "http", "fuzzing_parameter": "id"}
        outside = dict(inside, **{"matched-at": "http://127.0.0.1:9999/x"})
        self.results.write_text(json.dumps(inside) + "\n" + json.dumps(outside) + "\nnot json\n")
        run = self.run_req(self.scope(), tier=INTRUSIVE)
        self.assertEqual([f["template_id"] for f in run["findings"]], ["sqli-error-based"])
        self.assertEqual(run["findings"][0]["fuzzing_parameter"], "id")
        self.assertEqual(len(run["outside_scope"]), 2)
        self.assertFalse(run["complete"])
        self.assertEqual(len(run["templates_sha256"]), 64)

    def test_clean_run_is_complete_with_no_findings(self):
        run = self.run_req(self.scope())
        self.assertTrue(run["complete"])
        self.assertEqual(run["findings"], [])


    def test_non_disruptive_runs_only_read_only_templates(self):
        run = self.run_req(self.scope())
        self.assertEqual(run["read_only_selection"]["kept"], 1)
        self.assertEqual(run["read_only_selection"]["refused"], 1)
        argv = json.loads(self.argv_log.read_text())
        self.assertTrue(argv[argv.index("-t") + 1].endswith("read-only-templates"))

    def test_get_only_template_outside_detection_dirs_not_selected(self):
        vuln = self.dir / "templates" / "http" / "vulnerabilities"
        vuln.mkdir(parents=True)
        (vuln / "get-write.yaml").write_text(
            "id: get-write\ninfo:\n  tags: thinkphp\nhttp:\n  - raw:\n      - |\n"
            "        GET / HTTP/1.1\n        Cookie: PHPSESSID=/../x.php\n")
        run = self.run_req(self.scope())
        self.assertEqual(run["read_only_selection"], {"kept": 1, "refused": 1,
                                                      "sha256": run["read_only_selection"]["sha256"]})

    def test_read_only_classifier(self):
        from predict_shield.validation_orchestrator import read_only_template
        self.assertTrue(read_only_template("http:\n  - method: GET\n"))
        self.assertTrue(read_only_template("http:\n  - raw:\n      - |\n        HEAD / HTTP/1.1\n"))
        for bad in ("http:\n  - method: POST\n", "http:\n  - raw:\n      - |\n        PUT /a HTTP/1.1\n",
                    "code:\n  - engine: [sh]\n", "javascript:\n  - code: x\n",
                    "info:\n  tags: dos\nhttp:\n  - method: GET\n",
                    "http:\n  - method: GET\n    payloads:\n      a: [1]\n"):
            self.assertFalse(read_only_template(bad), bad)


if __name__ == "__main__":
    unittest.main()
