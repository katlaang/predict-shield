"""PostgreSQL fault-injection tests; NEVER point to an operator database.

These tests deliberately TRUNCATE tables. The database name is required to
be exactly predict_shield_test. Engine unit discovery skips without test DSN.
"""
from __future__ import annotations

import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from predict_shield import durable_cve_inbox as inbox

DSN = os.environ.get("PREDICT_SHIELD_TI_TEST_DSN")
T0 = datetime(2026, 12, 12, 0, tzinfo=timezone.utc)
A = "CVE-2026-142748"
B = "CVE-2026-105519"
REC_A = {"id": A, "vulnStatus": "Analyzed", "lastModified": "2026-12-12T00:00:00"}
REC_B = {"id": B, "vulnStatus": "Analyzed", "lastModified": "2026-12-12T00:00:00"}
EMPTY_KEV = {"vulnerabilities": []}
WITH_KEV = {"vulnerabilities": [{"cveID": A, "dateAdded": "2026-12-12"}]}


@unittest.skipUnless(DSN, "Ephemeral PostgreSQL test database not configured")
class DurableDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.conn = inbox.connect(DSN)
        name = self.conn.execute("SELECT current_database()").fetchone()[0]
        if name != "predict_shield_test":
            self.conn.close()
            raise RuntimeError("Refuse destructive tests outside predict_shield_test")
        inbox.initialize(self.conn)
        with self.conn.transaction():
            self.conn.execute(
                "TRUNCATE ti_attempt_log,ti_assessments,ti_events,ti_batches,"
                "ti_kev_membership,ti_cursor RESTART IDENTITY CASCADE")
        inbox.initialize_cursor(self.conn, T0)
        # Leases are eligible after real DB insertion time, not historical fixture time.
        self.base = datetime.now(timezone.utc) + timedelta(seconds=2)

    def tearDown(self):
        self.conn.close()

    def count(self, table):
        if table not in ("ti_events", "ti_assessments", "ti_batches"):
            raise ValueError("Unknown test table")
        return self.conn.execute("SELECT count(*) FROM " + table).fetchone()[0]

    def test_commit_is_durable_across_process_connections_and_idempotent(self):
        self.assertEqual(inbox.commit_window(
            self.conn, T0, T0 + timedelta(hours=1), [REC_A], EMPTY_KEV), 1)
        self.assertEqual(inbox.commit_window(
            self.conn, T0, T0 + timedelta(hours=1), [REC_A], EMPTY_KEV), 0)
        self.assertEqual(self.count("ti_events"), 1)
        self.assertEqual(inbox.watermark(self.conn), T0 + timedelta(hours=1))
        with inbox.connect(DSN) as second:
            self.assertEqual(inbox.watermark(second), T0 + timedelta(hours=1))
            self.assertEqual(second.execute("SELECT count(*) FROM ti_events").fetchone()[0], 1)

    def test_nvd_updated_record_has_new_version_without_erasing_old(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [REC_A], EMPTY_KEV)
        changed = dict(REC_A, lastModified="2026-12-12T02:00:00")
        n = inbox.commit_window(self.conn, T0, T0 + timedelta(hours=2), [changed], EMPTY_KEV)
        self.assertEqual(n, 1)
        self.assertEqual(self.count("ti_events"), 2)

    def test_source_failure_does_not_move_cursor(self):
        def outage(*_):
            raise ConnectionError("Simulated NVD outage")
        with self.assertRaises(ConnectionError):
            inbox.poll(self.conn, through=T0 + timedelta(hours=1), fetch_nvd=outage,
                       fetch_kev=lambda: EMPTY_KEV)
        self.assertEqual(inbox.watermark(self.conn), T0)
        self.assertEqual(self.count("ti_events"), 0)

    def test_kev_failure_does_not_move_cursor(self):
        def outage():
            raise ConnectionError("Simulated KEV outage")
        with self.assertRaises(ConnectionError):
            inbox.poll(self.conn, through=T0 + timedelta(hours=1),
                       fetch_nvd=lambda *_: [REC_A], fetch_kev=outage)
        self.assertEqual(inbox.watermark(self.conn), T0)
        self.assertEqual(self.count("ti_events"), 0)

    def test_mid_batch_exception_rolls_back_records_and_cursor(self):
        original = inbox._insert_event
        calls = []
        def break_on_second(conn, source, cve, document):
            calls.append(cve)
            if len(calls) == 2:
                raise RuntimeError("Simulated process failure mid-transaction")
            return original(conn, source, cve, document)
        with patch.object(inbox, "_insert_event", side_effect=break_on_second):
            with self.assertRaises(RuntimeError):
                inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1),
                                    [REC_A, REC_B], EMPTY_KEV)
        self.assertEqual(self.count("ti_events"), 0)
        self.assertEqual(self.count("ti_batches"), 0)
        self.assertEqual(inbox.watermark(self.conn), T0)

    def test_late_duplicate_window_cannot_rewind_cursor(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=3), [REC_A], WITH_KEV)
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [REC_A], WITH_KEV)
        self.assertEqual(inbox.watermark(self.conn), T0 + timedelta(hours=3))

    def test_stale_concurrent_kev_snapshot_cannot_regress_current_membership(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=3), [], WITH_KEV)
        # The first poll fetched a later snapshot than this slow prior worker.
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [], EMPTY_KEV)
        state = self.conn.execute(
            "SELECT listed FROM ti_kev_membership WHERE cve=%s", (A,)).fetchone()[0]
        self.assertTrue(state)
        changes = self.conn.execute(
            "SELECT count(*) FROM ti_events WHERE source='kev'").fetchone()[0]
        self.assertEqual(changes, 1)

    def test_kev_listing_and_removal_generate_distinct_events(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [], WITH_KEV)
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=2), [], EMPTY_KEV)
        changes = self.conn.execute(
            "SELECT payload->>'listed' FROM ti_events "
            "WHERE source='kev' ORDER BY id").fetchall()
        self.assertEqual([x[0] for x in changes], ["true", "false"])
        self.assertFalse(self.conn.execute(
            "SELECT listed FROM ti_kev_membership WHERE cve=%s", (A,)).fetchone()[0])

    def test_expired_lease_reclaimed_old_worker_cannot_ack(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [REC_A], EMPTY_KEV)
        first = inbox.claim(self.conn, at=self.base + timedelta(hours=2), lease_seconds=10)
        self.assertIsNone(inbox.claim(self.conn, at=self.base + timedelta(hours=2, seconds=5)))
        second = inbox.claim(self.conn, at=self.base + timedelta(hours=2, seconds=11))
        self.assertEqual(first["id"], second["id"])
        self.assertNotEqual(first["token"], second["token"])
        with self.assertRaises(ValueError):
            inbox.complete(self.conn, first, {"stale": True},
                           at=self.base + timedelta(hours=2, seconds=12))
        inbox.complete(self.conn, second, {"confirmed": "assessment-only"},
                       at=self.base + timedelta(hours=2, seconds=12))
        self.assertEqual(self.count("ti_assessments"), 1)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM ti_events WHERE id=%s", (first["id"],)).fetchone()[0], "DONE")

    def test_result_and_ack_rollback_together_on_commit_failure(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [REC_A], EMPTY_KEV)
        event = inbox.claim(self.conn, at=self.base, lease_seconds=3600)

        class BrokenAfterInsert:
            def __init__(self, conn):
                self.conn = conn
            def transaction(self):
                return self.conn.transaction()
            def execute(self, statement, params=()):
                if statement.startswith("UPDATE ti_events SET status='DONE'"):
                    raise OSError("Simulated crash after report insert, before DONE")
                return self.conn.execute(statement, params)

        with self.assertRaises(OSError):
            inbox.complete(BrokenAfterInsert(self.conn), event, {"review": True},
                           at=self.base + timedelta(seconds=1))
        self.assertEqual(self.count("ti_assessments"), 0)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM ti_events WHERE id=%s", (event["id"],)).fetchone()[0],
            "LEASED")
        inbox.complete(self.conn, event, {"review": True},
                       at=self.base + timedelta(seconds=2))
        self.assertEqual(self.count("ti_assessments"), 1)

    def test_concurrent_workers_do_not_receive_same_event(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [REC_A], EMPTY_KEV)
        first = inbox.claim(self.conn, at=self.base, lease_seconds=60)
        with inbox.connect(DSN) as other:
            second = inbox.claim(other, at=self.base, lease_seconds=60)
        self.assertIsNotNone(first)
        self.assertIsNone(second)

    def test_worker_exception_retained_and_manual_replay_audited(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [REC_A], EMPTY_KEV)
        for i in range(inbox.MAX_ATTEMPTS):
            at = self.base + timedelta(hours=2 + i)
            item = inbox.claim(self.conn, at=at, lease_seconds=30)
            self.assertIsNotNone(item)
            inbox.fail(self.conn, item, ValueError("simulated failure"), at=at)
        self.assertIsNone(inbox.claim(self.conn, at=self.base + timedelta(hours=20)))
        row = self.conn.execute("SELECT status FROM ti_events").fetchone()
        self.assertEqual(row[0], "DEAD")
        inbox.replay_dead(self.conn, item["id"], reason="Reviewed source and retried")
        self.assertIsNotNone(inbox.claim(self.conn, at=self.base + timedelta(hours=20)))
        entries = self.conn.execute(
            "SELECT occurrence FROM ti_attempt_log ORDER BY id").fetchall()
        self.assertIn(("MANUAL_REPLAY",), entries)

    def test_crash_during_fifth_lease_becomes_dead_not_stuck(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [REC_A], EMPTY_KEV)
        for i in range(inbox.MAX_ATTEMPTS):
            event = inbox.claim(self.conn, at=self.base + timedelta(hours=2 + i),
                                lease_seconds=10)
            self.assertIsNotNone(event)
        self.assertIsNone(inbox.claim(self.conn, at=self.base + timedelta(hours=10)))
        self.assertEqual(self.conn.execute(
            "SELECT status FROM ti_events").fetchone()[0], "DEAD")

    def test_read_only_worker_records_review_not_fake_vulnerability(self):
        inbox.commit_window(self.conn, T0, T0 + timedelta(hours=1), [REC_A], WITH_KEV)
        result = inbox.work(self.conn, limit=10)
        self.assertEqual(result, {"processed": 2, "failed": 0})
        self.assertEqual(self.count("ti_assessments"), 2)
        reports = [row[0] for row in self.conn.execute(
            "SELECT report FROM ti_assessments ORDER BY event_id").fetchall()]
        self.assertTrue(all(r["action_executed"] is False for r in reports))
        self.assertTrue(all(r["asset_vulnerability_confirmed"] is False for r in reports))
        self.assertEqual(self.count("ti_events"), 2)


if __name__ == "__main__":
    unittest.main()
