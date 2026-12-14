"""Case trace ledger and read-only trace API."""
import json
import multiprocessing
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from predict_shield.case_trace import CaseTrace, list_cases
from predict_shield.trace_api import make_server, serve_in_thread

AT = datetime(2026, 12, 13, 18, tzinfo=timezone.utc)
TOKEN = "t" * 40


def full_case(trace):
    d = trace.append("DISCOVERED", {"asset": "nginx"}, source="discovery", at=AT)
    c = trace.append("CORRELATED", {"cve": "CVE-2024-7347"}, source="correlation",
                     relies_on=(d["record_sha256"],), at=AT)
    p = trace.append("PREDICTED", {"top_share": 0.37}, source="exploit_scoring",
                     relies_on=(c["record_sha256"],), at=AT)
    a = trace.append("ASSESSED", {"applicable": False}, source="config_check",
                     relies_on=(c["record_sha256"], d["record_sha256"]), at=AT)
    k = trace.append("DECIDED", {"action": "NO_ACTION"}, source="policy",
                     relies_on=(a["record_sha256"], p["record_sha256"]), at=AT)
    trace.append("CLOSED", {"outcome": "NO_ACTION_NOT_APPLICABLE"}, source="policy",
                 relies_on=(k["record_sha256"],), at=AT)


def _append_many(root, n):
    trace = CaseTrace(root, "race")
    for i in range(n):
        try:
            trace.append("CHANGE_PROPOSED", {"i": i}, source="p", at=AT)
            trace.append("CHANGE_RESULT", {"i": i}, source="p", at=AT)
        except ValueError:
            pass


class CaseTraceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_full_case_verifies_and_exports(self):
        trace = CaseTrace(self.root, "case-1")
        full_case(trace)
        export = trace.export()
        self.assertTrue(export["verified"])
        self.assertTrue(export["closed"])
        self.assertEqual(export["outcome"], "NO_ACTION_NOT_APPLICABLE")
        self.assertEqual([r["stage"] for r in export["records"]],
                         ["DISCOVERED", "CORRELATED", "PREDICTED", "ASSESSED", "DECIDED", "CLOSED"])
        self.assertEqual(list_cases(self.root)[0]["outcome"], "NO_ACTION_NOT_APPLICABLE")

    def test_malformed_json_fails_closed_without_destroying_other_case_list(self):
        good = CaseTrace(self.root, "good-case")
        full_case(good)
        bad = CaseTrace(self.root, "damaged-case")
        bad.append("DISCOVERED", {"asset": "nginx"}, source="lab", at=AT)
        with bad.path.open("a") as output:
            output.write('{"stage":')
        ok, reason = bad.verify()
        self.assertFalse(ok)
        self.assertIn("malformed trace JSON", reason)
        exported = bad.export()
        self.assertFalse(exported["verified"])
        self.assertFalse(exported["closed"])
        cases = {c["case_id"]: c for c in list_cases(self.root)}
        self.assertTrue(cases["good-case"]["verified"])
        self.assertFalse(cases["damaged-case"]["verified"])
        self.assertIn("malformed trace JSON", cases["damaged-case"]["verification"])

    def test_structurally_incomplete_json_case_does_not_break_api(self):
        good = CaseTrace(self.root, "good-structural")
        full_case(good)
        bad = CaseTrace(self.root, "bad-structural")
        bad.path.write_text("{}\n")
        ok, reason = bad.verify()
        self.assertFalse(ok)
        self.assertIn("malformed trace record structure", reason)
        self.assertFalse(bad.export()["verified"])
        self.assertFalse(bad.export()["closed"])
        cases = {case["case_id"]: case for case in list_cases(self.root)}
        self.assertTrue(cases["good-structural"]["verified"])
        self.assertFalse(cases["bad-structural"]["verified"])
        self.assertIsNone(cases["bad-structural"]["stage"])

    def test_stage_order_enforced(self):
        trace = CaseTrace(self.root, "case-2")
        with self.assertRaises(ValueError):
            trace.append("DECIDED", {}, source="x", at=AT)
        trace.append("DISCOVERED", {}, source="x", at=AT)
        with self.assertRaises(ValueError):
            trace.append("CHANGE_RESULT", {}, source="x", at=AT)

    def test_closed_case_accepts_nothing(self):
        trace = CaseTrace(self.root, "case-3")
        full_case(trace)
        with self.assertRaises(ValueError):
            trace.append("CORRELATED", {}, source="x", at=AT)

    def test_closing_needs_a_known_outcome(self):
        trace = CaseTrace(self.root, "case-4")
        trace.append("DISCOVERED", {}, source="x", at=AT)
        with self.assertRaises(ValueError):
            trace.append("CLOSED", {"outcome": "SOLVED"}, source="x", at=AT)

    def test_relies_on_must_name_earlier_records(self):
        trace = CaseTrace(self.root, "case-5")
        trace.append("DISCOVERED", {}, source="x", at=AT)
        with self.assertRaises(ValueError):
            trace.append("CORRELATED", {}, source="x", relies_on=("f" * 64,), at=AT)

    def test_edits_removals_and_reorders_detected(self):
        trace = CaseTrace(self.root, "case-6")
        full_case(trace)
        lines = trace.path.read_text().splitlines()
        edited = json.loads(lines[2])
        edited["evidence"]["top_share"] = 0.01
        for variant, expect in (
                ([lines[0], lines[1], json.dumps(edited)] + lines[3:], "evidence edited"),
                (lines[:2] + lines[3:], "chain broken"),
                ([lines[1], lines[0]] + lines[2:], "chain broken")):
            trace.path.write_text("\n".join(variant) + "\n")
            ok, reason = trace.verify()
            self.assertFalse(ok)
            self.assertIn(expect, reason)

    def test_damaged_files_never_break_the_case_list(self):
        full_case(CaseTrace(self.root, "good"))
        (self.root / "binary.jsonl").write_bytes(b"\xff\xfe\x00")
        (self.root / "nan.jsonl").write_text('{"stage": "DISCOVERED", "evidence": {"x": NaN}}\n')
        (self.root / "array.jsonl").write_text("[1, 2]\n")
        (self.root / "wrongtypes.jsonl").write_text(
            '{"stage": 5, "evidence": "s", "relies_on": {}, "record_sha256": 1, "recorded_at": 2}\n')
        (self.root / "bad name.jsonl").write_text("{}\n")
        cases = {c["case_id"]: c for c in list_cases(self.root)}
        self.assertNotIn("bad name", cases)
        self.assertTrue(cases["good"]["verified"])
        self.assertEqual(cases["good"]["outcome"], "NO_ACTION_NOT_APPLICABLE")
        for name in ("binary", "nan", "array", "wrongtypes"):
            self.assertFalse(cases[name]["verified"], name)
            self.assertIsNone(cases[name]["stage"])
            self.assertFalse(CaseTrace(self.root, name).export()["verified"])

    def test_bad_case_ids_refused(self):
        for bad in ("", "../x", "a/b", "x" * 200):
            with self.assertRaises(ValueError):
                CaseTrace(self.root, bad)

    def test_concurrent_writers_keep_a_valid_chain(self):
        trace = CaseTrace(self.root, "race")
        for stage in ("DISCOVERED", "CORRELATED", "ASSESSED", "DECIDED"):
            trace.append(stage, {}, source="x", at=AT)
        ctx = multiprocessing.get_context("fork")
        procs = [ctx.Process(target=_append_many, args=(self.root, 20)) for _ in range(4)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(30)
        ok, reason = trace.verify()
        self.assertTrue(ok, reason)
        self.assertGreater(len(trace.records()), 4)


class TraceApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        full_case(CaseTrace(cls.root, "case-api"))
        cls.server = make_server(cls.root, TOKEN)
        serve_in_thread(cls.server)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp.cleanup()

    def get(self, path, token=TOKEN, method="GET"):
        request = Request(self.base + path, method=method)
        if token is not None:
            request.add_header("Authorization", "Bearer " + token)
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, dict(response.headers), response.read()
        except HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def test_short_token_refused_at_startup(self):
        with self.assertRaises(ValueError):
            make_server(self.root, "short")

    def test_api_requires_the_token(self):
        for token in (None, "wrong" * 10, TOKEN[:-1]):
            status, _, body = self.get("/api/cases", token=token)
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(body), {"error": "unauthorized"})

    def test_lists_and_returns_verified_trace(self):
        status, headers, body = self.get("/api/cases")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["cases"][0]["case_id"], "case-api")
        self.assertEqual(headers["Cache-Control"], "no-store")
        status, _, body = self.get("/api/cases/case-api")
        trace = json.loads(body)
        self.assertTrue(trace["verified"])
        self.assertEqual(trace["outcome"], "NO_ACTION_NOT_APPLICABLE")

    def test_damaged_case_does_not_break_read_only_api(self):
        damaged = CaseTrace(self.root, "damaged-api")
        damaged.append("DISCOVERED", {"asset": "lab"}, source="x", at=AT)
        with damaged.path.open("a") as output:
            output.write('{"bad":')
        try:
            status, _, body = self.get("/api/cases")
            self.assertEqual(status, 200)
            cases = {c["case_id"]: c for c in json.loads(body)["cases"]}
            self.assertFalse(cases["damaged-api"]["verified"])
            self.assertTrue(cases["case-api"]["verified"])
            status, _, body = self.get("/api/cases/damaged-api")
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(body)["verified"])
        finally:
            damaged.path.unlink()

    def test_unknown_or_traversal_case_is_404(self):
        for path in ("/api/cases/nope", "/api/cases/..%2Fx", "/api/cases/a/b"):
            self.assertEqual(self.get(path)[0], 404)

    def test_writes_refused(self):
        for method in ("POST", "PUT", "DELETE"):
            self.assertEqual(self.get("/api/cases/case-api", method=method)[0], 405)

    def test_dashboard_served_with_strict_csp(self):
        status, headers, body = self.get("/", token=None)
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertIn(b'<script src="/trace.js"></script>', body)
        self.assertNotIn(b"<script>", body)
        self.assertEqual(self.get("/trace.js", token=None)[0], 200)


if __name__ == "__main__":
    unittest.main()
