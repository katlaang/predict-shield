"""Tests for the atomic labelling harness.

These cover the parts that decide whether the resulting ground truth is
trustworthy: selection excludes what it says it excludes, digests bind a label
to the exact atomic, windows are padded only by a value fixed in advance, and
execution refuses to start on a host that has not been marked disposable.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import atomic_labels as L  # noqa: E402
import atomic_plan as P  # noqa: E402
import atomic_runner as R  # noqa: E402

ATOMIC_YAML = """\
attack_technique: T9999
display_name: Test Technique
atomic_tests:
- name: clean and unprivileged
  auto_generated_guid: 11111111-1111-1111-1111-111111111111
  supported_platforms: [linux]
  executor:
    name: sh
    elevation_required: false
    command: echo one
    cleanup_command: echo done
- name: needs root
  auto_generated_guid: 22222222-2222-2222-2222-222222222222
  supported_platforms: [linux]
  executor:
    name: sh
    elevation_required: true
    command: echo two
    cleanup_command: echo done
- name: no cleanup
  auto_generated_guid: 33333333-3333-3333-3333-333333333333
  supported_platforms: [linux]
  executor:
    name: sh
    elevation_required: false
    command: echo three
- name: windows only
  auto_generated_guid: 44444444-4444-4444-4444-444444444444
  supported_platforms: [windows]
  executor:
    name: powershell
    elevation_required: false
    command: echo four
    cleanup_command: echo done
- name: argument without a default
  auto_generated_guid: 55555555-5555-5555-5555-555555555555
  supported_platforms: [linux]
  input_arguments:
    target_path:
      description: where
      type: path
  executor:
    name: sh
    elevation_required: false
    command: echo five
    cleanup_command: echo done
"""


def make_atomics(tmp: Path) -> Path:
    root = tmp / "atomics" / "T9999"
    root.mkdir(parents=True)
    (root / "T9999.yaml").write_text(ATOMIC_YAML)
    return tmp / "atomics"


@unittest.skipIf(P.yaml is None, "PyYAML not installed")
class TestPlanSelection(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.atomics = make_atomics(self.tmp)

    def test_defaults_exclude_elevation_missing_cleanup_and_bare_arguments(self):
        plan = P.build_plan(self.atomics, "linux", ["T9999"])
        self.assertEqual([e["name"] for e in plan["selected"]],
                         ["clean and unprivileged"])
        reasons = {e["name"]: e["reason"] for e in plan["excluded"]}
        self.assertEqual(reasons["needs root"], "requires elevation")
        self.assertEqual(reasons["no cleanup"], "no cleanup command")
        self.assertEqual(reasons["windows only"], "platform not supported")
        self.assertIn("input arguments without defaults",
                      reasons["argument without a default"])

    def test_flags_widen_selection_only_when_asked(self):
        plan = P.build_plan(self.atomics, "linux", ["T9999"],
                            allow_elevation=True, allow_no_cleanup=True)
        self.assertEqual(len(plan["selected"]), 3)

    def test_plan_id_is_deterministic_and_content_bound(self):
        first = P.build_plan(self.atomics, "linux", ["T9999"])
        again = P.build_plan(self.atomics, "linux", ["T9999"])
        self.assertEqual(first["plan_id"], again["plan_id"])
        widened = P.build_plan(self.atomics, "linux", ["T9999"], allow_elevation=True)
        self.assertNotEqual(first["plan_id"], widened["plan_id"])

    def test_requested_technique_that_does_not_exist_is_reported(self):
        plan = P.build_plan(self.atomics, "linux", ["T9999", "T0000"])
        self.assertEqual(plan["techniques_not_found"], ["T0000"])

    def test_plan_carries_no_technique_commands(self):
        plan = P.build_plan(self.atomics, "linux", ["T9999"], allow_elevation=True,
                            allow_no_cleanup=True)
        body = json.dumps(plan)
        for command in ("echo one", "echo two", "echo three", "echo five"):
            self.assertNotIn(command, body)

    def test_limit_per_technique_is_honoured(self):
        plan = P.build_plan(self.atomics, "linux", ["T9999"], allow_elevation=True,
                            allow_no_cleanup=True, limit_per_technique=1)
        self.assertEqual(len(plan["selected"]), 1)
        self.assertIn("over per-technique limit",
                      {e["reason"] for e in plan["excluded"]})


@unittest.skipIf(P.yaml is None, "PyYAML not installed")
class TestDigestBinding(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.atomics = make_atomics(self.tmp)
        self.plan = P.build_plan(self.atomics, "linux", ["T9999"])

    def test_unchanged_checkout_passes(self):
        self.assertEqual(R.check_plan(self.plan, self.atomics), [])

    def test_edited_atomic_is_refused(self):
        path = self.atomics / "T9999" / "T9999.yaml"
        path.write_text(path.read_text().replace("echo one", "echo changed"))
        problems = R.check_plan(self.plan, self.atomics)
        self.assertEqual(len(problems), 1)
        self.assertIn("changed since the plan was frozen", problems[0])

    def test_missing_definition_is_refused(self):
        (self.atomics / "T9999" / "T9999.yaml").unlink()
        self.assertIn("definition missing", R.check_plan(self.plan, self.atomics)[0])


class TestHostGuard(unittest.TestCase):
    def test_absent_marker_is_refused(self):
        plan = {"platform": __import__("platform").system().lower()}
        problems = R.check_host(plan, Path("/nonexistent/marker"))
        self.assertTrue(any("marker file absent" in p for p in problems))

    def test_marker_without_the_phrase_is_refused(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("something else")
            marker = Path(f.name)
        plan = {"platform": __import__("platform").system().lower()}
        self.assertTrue(any("does not contain" in p
                            for p in R.check_host(plan, marker)))

    def test_missing_marker_argument_is_refused(self):
        plan = {"platform": __import__("platform").system().lower()}
        self.assertTrue(any("--marker is required" in p
                            for p in R.check_host(plan, None)))

    def test_platform_mismatch_is_refused(self):
        problems = R.check_host({"platform": "plan9"}, None)
        self.assertTrue(any("plan targets plan9" in p for p in problems))


class TestWindowsAndJoin(unittest.TestCase):
    def label(self, start, end, *, host="h1", technique="T1059", executed=True,
              exit_status=0):
        return L.AtomicLabel(
            plan_id="plan-x", technique_id=technique, atomic_guid="g",
            name="n", host=host, executor="sh", atomic_sha256="s",
            started_utc=start, ended_utc=end, duration_s=1.0,
            exit_status=exit_status,
            executed=executed, cleanup_attempted=True,
            cleanup_exit_status=0).as_record()

    def test_unexecuted_atomics_produce_no_window(self):
        recs = [self.label("2026-01-01T00:00:00+00:00", "2026-01-01T00:00:10+00:00",
                           executed=False)]
        self.assertEqual(L.attack_windows(recs), [])

    def test_padding_is_applied_and_recorded(self):
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00")]
        w = L.attack_windows(recs, pad_before_s=2, pad_after_s=30)[0]
        self.assertEqual(w["end_epoch"] - w["start_epoch"], 42)
        self.assertEqual((w["pad_before_s"], w["pad_after_s"]), (2, 30))

    def test_negative_padding_is_rejected(self):
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00")]
        with self.assertRaises(ValueError):
            L.attack_windows(recs, pad_after_s=-1)

    def test_events_are_labelled_by_host_and_time(self):
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00")]
        windows = L.attack_windows(recs)
        base = L._parse("2026-01-01T00:00:10+00:00").timestamp()
        events = [{"host": "h1", "epoch": base + 5},
                  {"host": "h1", "epoch": base + 500},
                  {"host": "other", "epoch": base + 5}]
        marked = L.label_events(events, windows)
        self.assertEqual([e["in_attack_window"] for e in marked],
                         [True, False, False])
        self.assertEqual(marked[0]["technique_ids"], ["T1059"])

    def test_failed_invocation_produces_no_window_by_default(self):
        """A technique that did not run cannot have been co-temporal with anything."""
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00",
                           exit_status=1),
                self.label("2026-01-01T00:01:10+00:00", "2026-01-01T00:01:20+00:00",
                           exit_status=124)]
        self.assertEqual(L.attack_windows(recs), [])
        self.assertEqual(len(L.attack_windows(recs, include_failed=True)), 2)

    def test_coverage_lists_non_zero_exits(self):
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00"),
                self.label("2026-01-01T00:01:10+00:00", "2026-01-01T00:01:20+00:00",
                           exit_status=124)]
        report = L.coverage(recs, L.attack_windows(recs), [])
        self.assertEqual(len(report["atomics_exited_non_zero"]), 1)

    def test_windows_record_whether_failures_were_included(self):
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00")]
        self.assertFalse(L.attack_windows(recs)[0]["include_failed"])
        self.assertTrue(L.attack_windows(recs, include_failed=True)[0]["include_failed"])

    def test_window_membership_is_not_named_as_proof_of_attack(self):
        """The field name is the guard against over-reading the label."""
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00")]
        windows = L.attack_windows(recs)
        base = L._parse("2026-01-01T00:00:10+00:00").timestamp()
        marked = L.label_events([{"host": "h1", "epoch": base + 1}], windows)
        self.assertIn("in_attack_window", marked[0])
        self.assertNotIn("is_attack", marked[0])

    def test_effect_is_unverified_until_a_check_populates_it(self):
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00")]
        self.assertIsNone(recs[0]["effect_verified"])
        report = L.coverage(recs, L.attack_windows(recs), [])
        self.assertEqual(report["effect_unverified"], 1)
        self.assertEqual(report["effect_failed"], [])

    def test_a_failed_effect_is_reported_separately_from_a_failed_cleanup(self):
        rec = self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00")
        rec["effect_verified"] = False
        report = L.coverage([rec], L.attack_windows([rec]), [])
        self.assertEqual(len(report["effect_failed"]), 1)
        self.assertEqual(report["cleanup_failures"], [])

    def test_coverage_reports_atomics_that_produced_no_telemetry(self):
        recs = [self.label("2026-01-01T00:00:10+00:00", "2026-01-01T00:00:20+00:00"),
                self.label("2026-01-01T01:00:10+00:00", "2026-01-01T01:00:20+00:00",
                           technique="T1053")]
        windows = L.attack_windows(recs)
        base = L._parse("2026-01-01T00:00:10+00:00").timestamp()
        report = L.coverage(recs, windows, [{"host": "h1", "epoch": base + 1}])
        self.assertEqual(report["atomics_executed"], 2)
        self.assertEqual(report["atomics_with_telemetry"], 1)
        self.assertEqual(len(report["atomics_without_telemetry"]), 1)
        self.assertEqual(report["techniques"], ["T1053", "T1059"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
