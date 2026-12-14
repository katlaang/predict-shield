"""Durable NVD/KEV event inbox and read-only assessments (PostgreSQL).

The database, not GitHub Actions artifacts, owns the checkpoint. A polling
window and its events commit atomically; a worker leases an event and commits
the result with its acknowledgement in one transaction. Event processing is
at-least-once; recorded assessment rows are idempotent per event. Neither
path executes a remediation, contacts customer assets, or changes forecasts.

KEV membership follows CISA's own catalog order (dateReleased, then
catalogVersion), independent of the NVD cursor, so a slow poll cannot write an
older KEV snapshot over a newer one (issue #244). One poller at a time holds a
PostgreSQL advisory lock across fetch and commit, and every poll attempt,
including failures, is logged.

Requires psycopg >=3; installed only in the dedicated service workflow.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

from .event_cve_intelligence import (
    CVE_ID, KEV, assess, canonical, fetch_modified, https_json, kev_index,
    parse_time,
)

POLL_LOCK_KEY = 0x5053_5449  # "PSTI": one NVD/KEV poller per database

SOURCE = "nvd_modified"
MAX_ATTEMPTS = 5
LEASE_SECONDS = 300

DDL = """
CREATE TABLE IF NOT EXISTS ti_cursor (
    source TEXT PRIMARY KEY,
    watermark TIMESTAMPTZ NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ti_events (
    id BIGSERIAL PRIMARY KEY,
    source TEXT NOT NULL CHECK (source IN ('nvd', 'kev')),
    external_id TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'LEASED', 'DONE', 'DEAD')),
    attempts INTEGER NOT NULL DEFAULT 0,
    lease_token UUID,
    lease_until TIMESTAMPTZ,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    last_error TEXT,
    UNIQUE (source, external_id, payload_sha256)
);
CREATE INDEX IF NOT EXISTS ti_claim_idx
    ON ti_events(status, next_attempt_at, id);
CREATE TABLE IF NOT EXISTS ti_kev_membership (
    cve TEXT PRIMARY KEY,
    listed BOOLEAN NOT NULL,
    payload_sha256 TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ti_batches (
    id BIGSERIAL PRIMARY KEY,
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    nvd_sha256 TEXT NOT NULL,
    kev_sha256 TEXT NOT NULL,
    fetched_nvd_count INTEGER NOT NULL,
    ingested_event_count INTEGER NOT NULL,
    committed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ti_assessments (
    event_id BIGINT PRIMARY KEY REFERENCES ti_events(id),
    report JSONB NOT NULL,
    report_sha256 TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ti_source_version (
    source TEXT PRIMARY KEY,
    released_at TIMESTAMPTZ NOT NULL,
    catalog_version TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE ti_batches ADD COLUMN IF NOT EXISTS kev_released_at TIMESTAMPTZ;
ALTER TABLE ti_batches ADD COLUMN IF NOT EXISTS kev_catalog_version TEXT;
ALTER TABLE ti_batches ADD COLUMN IF NOT EXISTS kev_disposition TEXT;
CREATE TABLE IF NOT EXISTS ti_poll_log (
    id BIGSERIAL PRIMARY KEY,
    outcome TEXT NOT NULL
        CHECK (outcome IN ('COMMITTED', 'FAILED', 'SKIPPED_ANOTHER_POLLER')),
    stage TEXT NOT NULL DEFAULT '',
    window_start TIMESTAMPTZ,
    window_end TIMESTAMPTZ,
    detail TEXT NOT NULL DEFAULT '',
    happened_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ti_attempt_log (
    id BIGSERIAL PRIMARY KEY,
    event_id BIGINT NOT NULL REFERENCES ti_events(id),
    occurrence TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    happened_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""


def connect(dsn: str | None = None):
    from psycopg import connect as pgconnect
    url = dsn or os.environ.get("PREDICT_SHIELD_TI_DSN")
    if not url:
        raise ValueError("PREDICT_SHIELD_TI_DSN is required; no ephemeral database fallback")
    return pgconnect(url, autocommit=True, connect_timeout=10)


def initialize(conn) -> None:
    with conn.transaction():
        for statement in DDL.split(";"):
            if statement.strip():
                conn.execute(statement)


def initialize_cursor(conn, bootstrap: datetime) -> datetime:
    if bootstrap.tzinfo is None:
        raise ValueError("Bootstrap timestamp must be timezone-aware")
    with conn.transaction():
        conn.execute(
            "INSERT INTO ti_cursor(source, watermark) VALUES (%s,%s) "
            "ON CONFLICT(source) DO NOTHING", (SOURCE, bootstrap))
        return conn.execute(
            "SELECT watermark FROM ti_cursor WHERE source=%s FOR UPDATE",
            (SOURCE,)).fetchone()[0]


def watermark(conn) -> datetime:
    row = conn.execute("SELECT watermark FROM ti_cursor WHERE source=%s",
                       (SOURCE,)).fetchone()
    if row is None:
        raise ValueError("No durable cursor; use explicit --bootstrap first")
    return row[0]


def _digest(document: dict) -> str:
    return hashlib.sha256(canonical(document)).hexdigest()


def _insert_event(conn, source: str, cve: str, document: dict) -> bool:
    from psycopg.types.json import Jsonb
    if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
        raise ValueError("Invalid source CVE ID")
    digest = _digest(document)
    row = conn.execute(
        "INSERT INTO ti_events(source,external_id,payload_sha256,payload) "
        "VALUES (%s,%s,%s,%s) "
        "ON CONFLICT(source,external_id,payload_sha256) DO NOTHING RETURNING id",
        (source, cve, digest, Jsonb(document))).fetchone()
    return row is not None


def kev_release(payload: dict) -> tuple[datetime, str]:
    """CISA's own ordering for a KEV catalog snapshot. A snapshot without a
    timezone-aware dateReleased and a catalogVersion is refused."""
    if not isinstance(payload, dict):
        raise ValueError("Invalid CISA KEV catalog")
    version = payload.get("catalogVersion")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("KEV snapshot has no catalogVersion; cannot order it")
    try:
        released = parse_time(payload.get("dateReleased"))
    except (TypeError, ValueError):
        raise ValueError("KEV snapshot has no valid dateReleased; cannot order it") from None
    return released, version


def _apply_kev(conn, kev_payload: dict, kev_set: set[str]) -> int:
    inserted = 0
    previous = {
        row[0]: (row[1], row[2])
        for row in conn.execute(
            "SELECT cve,listed,payload_sha256 FROM ti_kev_membership").fetchall()
    }
    for entry in kev_payload["vulnerabilities"]:
        cve = entry["cveID"]
        digest = _digest(entry)
        if previous.get(cve) != (True, digest):
            inserted += int(_insert_event(
                conn, "kev", cve, {"listed": True, "record": entry}))
        conn.execute(
            "INSERT INTO ti_kev_membership(cve,listed,payload_sha256) "
            "VALUES (%s,TRUE,%s) ON CONFLICT(cve) DO UPDATE "
            "SET listed=TRUE,payload_sha256=excluded.payload_sha256,updated_at=now()",
            (cve, digest))
    # Removal is an event, not silently retained as active exploitation.
    for cve, (listed, _) in previous.items():
        if listed and cve not in kev_set:
            change = {"listed": False, "cveID": cve}
            inserted += int(_insert_event(conn, "kev", cve, change))
            conn.execute(
                "UPDATE ti_kev_membership SET listed=FALSE,"
                "payload_sha256=%s,updated_at=now() WHERE cve=%s",
                (_digest(change), cve))
    return inserted


def _commit_window(conn, start: datetime, end: datetime,
                   nvd_records: list[dict], kev_payload: dict) -> tuple[int, str]:
    if (start.tzinfo is None or end.tzinfo is None or
            not start < end or end - start > timedelta(days=2)):
        raise ValueError("Invalid bounded polling window")
    kev_set = kev_index(kev_payload)  # validate before any database mutation
    released, version = kev_release(kev_payload)
    kev_digest = _digest(kev_payload)
    nvd_ids = set()
    for record in nvd_records:
        if not isinstance(record, dict) or not CVE_ID.fullmatch(str(record.get("id", ""))):
            raise ValueError("Invalid NVD record")
        if record["id"] in nvd_ids:
            raise ValueError("Repeated CVE within one NVD response")
        nvd_ids.add(record["id"])
    inserted = 0
    with conn.transaction():
        # Lock cursor so concurrent ingesters cannot rewind the checkpoint.
        cursor = conn.execute(
            "SELECT watermark FROM ti_cursor WHERE source=%s FOR UPDATE",
            (SOURCE,)).fetchone()
        if cursor is None:
            raise ValueError("Missing durable cursor")
        for record in nvd_records:
            inserted += int(_insert_event(conn, "nvd", record["id"], record))
        # KEV freshness is CISA's release order, locked and compared on its
        # own row. The NVD window end says nothing about which KEV snapshot
        # is newer (issue #244).
        # The cursor row lock above already serializes every commit, so the
        # first-ever KEV row cannot be inserted twice.
        stored = conn.execute(
            "SELECT released_at,payload_sha256 FROM ti_source_version "
            "WHERE source='kev' FOR UPDATE").fetchone()
        if stored is None or released > stored[0]:
            disposition = "APPLIED"
            inserted += _apply_kev(conn, kev_payload, kev_set)
            conn.execute(
                "INSERT INTO ti_source_version(source,released_at,catalog_version,"
                "payload_sha256) VALUES ('kev',%s,%s,%s) ON CONFLICT(source) DO UPDATE "
                "SET released_at=excluded.released_at,catalog_version=excluded.catalog_version,"
                "payload_sha256=excluded.payload_sha256,applied_at=now()",
                (released, version, kev_digest))
        elif released == stored[0]:
            # Same release twice: identical is a no-op; different content
            # under one release stamp is kept as evidence and not applied.
            disposition = "UNCHANGED" if kev_digest == stored[1] else "CONFLICT_SAME_RELEASE"
        else:
            disposition = "STALE_SKIPPED"
        if end > cursor[0]:
            conn.execute(
                "UPDATE ti_cursor SET watermark=%s,changed_at=now() WHERE source=%s",
                (end, SOURCE))
        conn.execute(
            "INSERT INTO ti_batches(window_start,window_end,nvd_sha256,kev_sha256,"
            "fetched_nvd_count,ingested_event_count,kev_released_at,"
            "kev_catalog_version,kev_disposition) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (start, end, _digest(nvd_records), kev_digest,
             len(nvd_records), inserted, released, version, disposition))
    return inserted, disposition


def commit_window(conn, start: datetime, end: datetime,
                  nvd_records: list[dict], kev_payload: dict) -> int:
    """All-or-nothing: event writes, KEV membership and cursor in one tx."""
    return _commit_window(conn, start, end, nvd_records, kev_payload)[0]


def _log_poll(conn, outcome: str, *, stage: str = "", start=None, end=None,
              detail: str = "") -> None:
    conn.execute(
        "INSERT INTO ti_poll_log(outcome,stage,window_start,window_end,detail) "
        "VALUES (%s,%s,%s,%s,%s)", (outcome, stage, start, end, detail[:500]))


def poll(conn, *, through: datetime, max_windows: int = 2,
         lookback: timedelta = timedelta(minutes=30),
         fetch_nvd=fetch_modified, fetch_kev=lambda: https_json(KEV)) -> dict:
    """Advance from the durable watermark; each 1-day chunk fully committed.

    One poller at a time: a session advisory lock is held across fetch and
    commit, and a second poller returns without fetching. A failed fetch or
    commit is logged and re-raised; the cursor does not move and
    `caught_up` is only ever reported by a run that reached `through`."""
    if (through.tzinfo is None or not 1 <= max_windows <= 30 or
            not timedelta(0) <= lookback <= timedelta(hours=2)):
        raise ValueError("Invalid poll bounds")
    got = conn.execute("SELECT pg_try_advisory_lock(%s)", (POLL_LOCK_KEY,)).fetchone()[0]
    if not got:
        _log_poll(conn, "SKIPPED_ANOTHER_POLLER")
        return {"status": "SKIPPED_ANOTHER_POLLER", "windows": [], "caught_up": False}
    try:
        windows = []
        for _ in range(max_windows):
            current = watermark(conn)
            if current >= through:
                break
            end = min(current + timedelta(days=1), through)
            start = current - lookback
            stage = "nvd"
            try:
                # No cursor advancement when either upstream fetch fails.
                nvd = fetch_nvd(start, end)
                stage = "kev"
                kev = fetch_kev()
                stage = "commit"
                new, disposition = _commit_window(conn, start, end, nvd, kev)
            except Exception as exc:
                _log_poll(conn, "FAILED", stage=stage, start=start, end=end,
                          detail=type(exc).__name__ + ": " + str(exc))
                raise
            _log_poll(conn, "COMMITTED", start=start, end=end,
                      detail="kev " + disposition)
            windows.append({"start": start.isoformat(), "end": end.isoformat(),
                            "nvd_records": len(nvd), "new_events": new,
                            "kev": disposition})
        final = watermark(conn)
        return {"status": "OK", "windows": windows, "watermark": _utc(final),
                "caught_up": final >= through}
    finally:
        conn.execute("SELECT pg_advisory_unlock(%s)", (POLL_LOCK_KEY,))


def _utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def freshness(conn, *, through: datetime) -> dict:
    """Read-only status. Reports lag and the last failure; never claims to be
    caught up while the cursor is behind or the latest attempt failed."""
    mark = watermark(conn)
    kev = conn.execute(
        "SELECT released_at,catalog_version FROM ti_source_version "
        "WHERE source='kev'").fetchone()
    last = conn.execute(
        "SELECT outcome,stage,detail,happened_at FROM ti_poll_log "
        "WHERE outcome<>'SKIPPED_ANOTHER_POLLER' ORDER BY id DESC LIMIT 1").fetchone()
    last_failed = bool(last and last[0] == "FAILED")
    return {
        "watermark": _utc(mark),
        "nvd_lag_seconds": max(0, int((through - mark).total_seconds())),
        "kev_released_at": _utc(kev[0]) if kev else None,
        "kev_catalog_version": kev[1] if kev else None,
        "last_attempt": None if last is None else {
            "outcome": last[0], "stage": last[1], "detail": last[2],
            "at": _utc(last[3])},
        "caught_up": mark >= through and not last_failed,
    }


def claim(conn, *, at: datetime | None = None,
          lease_seconds: int = LEASE_SECONDS) -> dict | None:
    """Claim one pending or expired lease with SKIP LOCKED; stale tokens fail."""
    if not 1 <= lease_seconds <= 3600:
        raise ValueError("Invalid lease")
    now = at or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("Lease time must be timezone-aware")
    token = uuid.uuid4()
    with conn.transaction():
        # A worker can crash on its final allowed lease. Convert expired
        # exhausted leases to retained DEAD records instead of stranding them.
        exhausted = conn.execute(
            "SELECT id FROM ti_events WHERE status='LEASED' "
            "AND lease_until<=%s AND attempts >= %s "
            "FOR UPDATE SKIP LOCKED", (now, MAX_ATTEMPTS)).fetchall()
        for expired in exhausted:
            conn.execute(
                "UPDATE ti_events SET status='DEAD', lease_token=NULL, "
                "lease_until=NULL, last_error='Last lease expired without acknowledgement' "
                "WHERE id=%s", (expired[0],))
            conn.execute(
                "INSERT INTO ti_attempt_log(event_id,occurrence,detail) "
                "VALUES(%s,'LEASE_EXHAUSTED','Final lease expired')", (expired[0],))
        row = conn.execute(
            "SELECT id FROM ti_events WHERE "
            "((status='PENDING' AND next_attempt_at<=%s) "
            "OR (status='LEASED' AND lease_until<=%s)) "
            "AND attempts<%s ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1",
            (now, now, MAX_ATTEMPTS)).fetchone()
        if row is None:
            return None
        event = conn.execute(
            "UPDATE ti_events SET status='LEASED',attempts=attempts+1,"
            "lease_token=%s,lease_until=%s WHERE id=%s "
            "RETURNING id,source,external_id,payload,attempts",
            (token, now + timedelta(seconds=lease_seconds), row[0])).fetchone()
        conn.execute("INSERT INTO ti_attempt_log(event_id,occurrence) VALUES (%s,'LEASED')",
                     (event[0],))
        return {"id": event[0], "source": event[1], "cve": event[2],
                "payload": event[3], "attempts": event[4], "token": token}


def complete(conn, event: dict, report: dict, *, at: datetime | None = None) -> None:
    """Atomic result + DONE acknowledgement, only for an unexpired lease."""
    from psycopg.types.json import Jsonb
    now = at or datetime.now(timezone.utc)
    if now.tzinfo is None or not isinstance(report, dict):
        raise ValueError("Invalid completion")
    with conn.transaction():
        row = conn.execute(
            "SELECT id FROM ti_events WHERE id=%s AND status='LEASED' "
            "AND lease_token=%s AND lease_until>%s FOR UPDATE",
            (event["id"], event["token"], now)).fetchone()
        if row is None:
            raise ValueError("Lease expired, stolen or invalid; cannot acknowledge")
        conn.execute(
            "INSERT INTO ti_assessments(event_id,report,report_sha256) "
            "VALUES(%s,%s,%s) ON CONFLICT(event_id) DO NOTHING",
            (event["id"], Jsonb(report), _digest(report)))
        conn.execute(
            "UPDATE ti_events SET status='DONE',lease_token=NULL,lease_until=NULL,"
            "completed_at=%s WHERE id=%s",
            (now, event["id"]))
        conn.execute(
            "INSERT INTO ti_attempt_log(event_id,occurrence) VALUES(%s,'DONE')",
            (event["id"],))


def fail(conn, event: dict, error: Exception, *, at: datetime | None = None) -> None:
    """Retain and retry on failure; bounded attempts go DEAD for operator replay."""
    now = at or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("Failure time must be timezone-aware")
    delay = timedelta(seconds=min(3600, 2 ** min(event["attempts"], 12)))
    with conn.transaction():
        row = conn.execute(
            "UPDATE ti_events SET status=CASE WHEN attempts >= %s "
            "THEN 'DEAD' ELSE 'PENDING' END,lease_token=NULL,lease_until=NULL,"
            "next_attempt_at=%s,last_error=%s "
            "WHERE id=%s AND status='LEASED' AND lease_token=%s RETURNING id",
            (MAX_ATTEMPTS, now + delay, str(error)[:500],
             event["id"], event["token"])).fetchone()
        if row is None:
            raise ValueError("Cannot fail an event without its active lease")
        conn.execute(
            "INSERT INTO ti_attempt_log(event_id,occurrence,detail) "
            "VALUES(%s,'FAILED',%s)",
            (event["id"], str(error)[:500]))


def replay_dead(conn, event_id: int, *, reason: str) -> None:
    if event_id < 1 or not reason.strip():
        raise ValueError("Event ID and operator reason required")
    with conn.transaction():
        row = conn.execute(
            "UPDATE ti_events SET status='PENDING',attempts=0,"
            "next_attempt_at=now(),last_error=NULL WHERE id=%s AND status='DEAD' "
            "RETURNING id", (event_id,)).fetchone()
        if row is None:
            raise ValueError("Only DEAD events can be manually replayed")
        conn.execute(
            "INSERT INTO ti_attempt_log(event_id,occurrence,detail) "
            "VALUES(%s,'MANUAL_REPLAY',%s)", (event_id, reason[:500]))


def build_review(conn, event: dict) -> dict:
    """Read-only assessment; no asset is claimed vulnerable without proof."""
    cve = event["cve"]
    membership = conn.execute(
        "SELECT listed FROM ti_kev_membership WHERE cve=%s", (cve,)).fetchone()
    is_kev = bool(membership and membership[0])
    kev_version = conn.execute(
        "SELECT released_at,catalog_version FROM ti_source_version "
        "WHERE source='kev'").fetchone()
    if event["source"] == "nvd":
        report = assess([event["payload"]], {cve} if is_kev else set(), [])
        status = "REVIEW_APPLICABILITY"
    else:
        # CISA may list a CVE before NVD has a usable record.
        report = {"schema": "predict-shield/kev-update-review/1",
                  "cve": cve, "current_kev_membership": is_kev,
                  "event_kev_membership": bool(event["payload"].get("listed")),
                  "asset_applicability": "UNKNOWN", "action": "REVIEW_APPLICABILITY"}
        status = "REVIEW_APPLICABILITY"
    return {
        "schema": "predict-shield/durable-event-review/1",
        "event_id": event["id"], "cve": cve, "source": event["source"],
        "review_status": status, "assessment": report,
        "action_executed": False, "asset_vulnerability_confirmed": False,
        # Membership is read when the review runs, which can be later than
        # the event; the snapshot used is recorded so the two can be told apart.
        "kev_membership_basis": "CURRENT_AT_REVIEW",
        "kev_snapshot": None if not kev_version else {
            "released_at": _utc(kev_version[0]),
            "catalog_version": kev_version[1]},
    }


def work(conn, *, limit: int = 100, handler=build_review) -> dict:
    if not 1 <= limit <= 1000:
        raise ValueError("Invalid worker limit")
    done = failures = 0
    for _ in range(limit):
        event = claim(conn)
        if event is None:
            break
        try:
            result = handler(conn, event)
            complete(conn, event, result)
            done += 1
        except Exception as exc:
            fail(conn, event, exc)
            failures += 1
    return {"processed": done, "failed": failures}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    poll_cli = sub.add_parser("poll")
    poll_cli.add_argument("--bootstrap", help="Required on first run, ISO8601 with timezone")
    poll_cli.add_argument("--through", help="UTC checkpoint upper bound; default now - five minutes")
    poll_cli.add_argument("--max-windows", type=int, default=2)
    status_cli = sub.add_parser("status")
    status_cli.add_argument("--through", help="UTC time to measure lag against; default now")
    worker_cli = sub.add_parser("work")
    worker_cli.add_argument("--limit", type=int, default=100)
    replay_cli = sub.add_parser("replay-dead")
    replay_cli.add_argument("--id", type=int, required=True)
    replay_cli.add_argument("--reason", required=True)
    args = parser.parse_args()
    with connect() as conn:
        initialize(conn)
        if args.command == "init":
            print("Schema present; cursor is unchanged")
        elif args.command == "poll":
            if args.bootstrap:
                initialize_cursor(conn, parse_time(args.bootstrap))
            through = parse_time(args.through) if args.through else (
                datetime.now(timezone.utc) - timedelta(minutes=5))
            print(json.dumps(poll(conn, through=through,
                                  max_windows=args.max_windows), sort_keys=True))
        elif args.command == "status":
            through = parse_time(args.through) if args.through else datetime.now(timezone.utc)
            print(json.dumps(freshness(conn, through=through), sort_keys=True))
        elif args.command == "work":
            print(json.dumps(work(conn, limit=args.limit), sort_keys=True))
        else:
            replay_dead(conn, args.id, reason=args.reason)
            print("DEAD event returned to pending with recorded operator reason")


if __name__ == "__main__":
    main()
