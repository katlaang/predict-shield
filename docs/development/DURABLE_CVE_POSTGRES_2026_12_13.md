# Durable CVE / CISA KEV inbox: scope and reviewer notes

**Status: optional operator-hosted PostgreSQL implementation, not a deployed production service.** The already merged GitHub Actions rolling-window watcher remains stateless. A persistent database must be provisioned separately. No modification to frozen forecasting studies, real customer assets or remediation systems.

## Implemented

- Module: engine/predict_shield/durable_cve_inbox.py
- Integration tests: engine/tests/test_durable_cve_inbox.py
- Real PostgreSQL 16 fault-injection workflow: .github/workflows/durable-cve-postgres.yml

The original NVD reader and CISA KEV parser are reused, not rewritten. An operator sets an explicit bootstrap date once; future invocations use a committed PostgreSQL watermark. Each bounded NVD window and fresh CISA KEV snapshot is fetched before its atomic database commit. The transaction includes source-versioned CVE/KEV events, a CISA listing/removal status table, batch evidence hashes and the advanced cursor. Upstream or database failure must leave the cursor unchanged. Repeated identical payloads are idempotent; changed source records generate distinct event versions.

Events are acquired with PostgreSQL SKIP LOCKED and a UUID lease. A lost worker may be replaced after lease expiration. Only the holder of the current, unexpired token can commit a result and DONE acknowledgement. A review result and acknowledgement commit atomically. Failures are recorded and retried with bounded delay; exhausted attempts become retained DEAD events. Manually replaying DEAD requires an explicit operator reason, recorded in a separate attempt log.

**Guarantee:** at-least-once processing and at-most-one committed read-only assessment row per source-event version. No exactly-once side effects, external patching, real asset matching, or independently verified remediation is claimed. No hidden destructive changes.

## KEV snapshot ordering and single poller (issue #244)

KEV membership is no longer tied to the NVD cursor. Each CISA snapshot must carry `catalogVersion` and a timezone-aware `dateReleased`; a snapshot without them is refused before any write. Inside the same transaction that holds the cursor lock, the stored KEV release (`ti_source_version`) is locked and compared:

- newer release: membership is updated, listing and removal events are written, the stored release advances (`APPLIED`);
- same release and same content: no change (`UNCHANGED`);
- same release with different content: kept as evidence in `ti_batches`, membership untouched (`CONFLICT_SAME_RELEASE`);
- older release: membership untouched (`STALE_SKIPPED`), while that window's NVD records are still stored and the NVD cursor still moves forward monotonically.

`poll()` also holds a PostgreSQL session advisory lock across fetch and commit, so a second poller returns `SKIPPED_ANOTHER_POLLER` without fetching. Every attempt is written to `ti_poll_log`, failures with the stage (`nvd`, `kev` or `commit`) and the error. `freshness()` (CLI: `status`) reports the watermark, NVD lag, the KEV release in force and the last attempt, and reports `caught_up` only when the cursor has reached the requested time and the latest attempt did not fail.

Review reports record `kev_membership_basis: CURRENT_AT_REVIEW` and the KEV snapshot they used, since membership is read when the review runs, which can be later than the event.

Tests (real PostgreSQL, two connections): the exact #244 interleaving with a KEV addition and a removal, the reverse arrival order, same-release conflict, unordered snapshot refusal, a concurrent second poller, and NVD then CISA outages followed by recovery.

## Running against an operator-hosted database

Requires PostgreSQL, Python 3.12 and psycopg 3.x. Set PREDICT_SHIELD_TI_DSN through a secret manager/environment (not source control). For remote database use TLS with certificate verification, backups, access controls, monitoring, and durable volumes.

    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox init
    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox poll --bootstrap '2026-12-12T00:00:00+00:00' --max-windows 2
    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox work --limit 100
    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox status

After initial bootstrap do not supply bootstrap again. Re-running poll uses the stored checkpoint. Interrupted or delayed schedules recover via one-day chunks; use an operator-managed periodic service, not an ephemeral GitHub Actions service container. A DEAD event can be explicitly requeued:

    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox replay-dead --id 123 --reason 'Reviewed failure and approved retry'

The GitHub workflow provisions only an ephemeral CI database named predict_shield_test; destructive tests refuse other database names.

## Verification expectations

Test across separate connections for persistence, replay after an upstream outage, duplicate source payloads, changed CVE versions, intentional transaction failure after one event insertion, retry after a crashed lease, stale token rejection, dead letter, manual replay audit, KEV listing and removal, and zero autonomous actions. The new runner tests with actual PostgreSQL SQL transactions rather than a mock.

**Limitations remaining:** NVD can index updates late, and a 30-minute overlap is not a no-loss guarantee. A persistent scheduled poller still needs backfill reconciliation, monitoring for ingestion lag, source failures, multi-tenant isolation and operational backups. CISA catalog changes are versioned but absence from KEV is not proof of safety. KEV ordering relies on CISA's `dateReleased`; if CISA ever republished an older release stamp, that snapshot would be skipped and recorded. Still open from #244: late NVD indexing beyond the 30-minute lookback, whole windows missed during long outages, cursor bootstrap choice, and reconciliation of the stored KEV list against a fresh full catalog. An external ingestion callback or autonomous patch does not exist. Asset applicability and remediation verification remain separate workstreams.

## External reviewer checklist

1. Verify atomic cursor advancement is conditional on complete successful upstream fetching and database writes.
2. Verify lease expiration and final-attempt crash cases, including refusal of stale acknowledgement tokens.
3. Verify duplicate CVE versions do not duplicate recorded assessments and no source overwrite loses historical evidence.
4. Inspect concurrent polling for old CISA snapshots regressing newer membership (guarded since #244 by CISA release order and a single-poller lock; check the two-connection tests).
5. Verify every test claiming durability uses a real persistent database, not the disposable CI instance.
6. Confirm frozen experiment-c prospective forecasts and results are byte-for-byte unaffected.

## Next phases

Build independently checked product/version applicability from registered asset/SBOM/vendor evidence, then connect approved changes to the existing change executor with independent post-verification. A real company pilot requires scoped partner authorization. None of those is claimed by this increment.
