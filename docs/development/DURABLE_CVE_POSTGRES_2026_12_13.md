# Durable CVE / CISA KEV inbox: scope and reviewer notes

**Status: optional operator-hosted PostgreSQL implementation, not a deployed production service.** The already merged GitHub Actions rolling-window watcher remains stateless. A persistent database must be provisioned separately. No modification to frozen forecasting studies, real customer assets or remediation systems.

## Implemented

- Module: engine/predict_shield/durable_cve_inbox.py
- Integration tests: engine/tests/test_durable_cve_inbox.py
- Real PostgreSQL 16 fault-injection workflow: .github/workflows/durable-cve-postgres.yml

The original NVD reader and CISA KEV parser are reused, not rewritten. An operator sets an explicit bootstrap date once; future invocations use a committed PostgreSQL watermark. Each bounded NVD window and fresh CISA KEV snapshot is fetched before its atomic database commit. The transaction includes source-versioned CVE/KEV events, a CISA listing/removal status table, batch evidence hashes and the advanced cursor. Upstream or database failure must leave the cursor unchanged. Repeated identical payloads are idempotent; changed source records generate distinct event versions.

Events are acquired with PostgreSQL SKIP LOCKED and a UUID lease. A lost worker may be replaced after lease expiration. Only the holder of the current, unexpired token can commit a result and DONE acknowledgement. A review result and acknowledgement commit atomically. Failures are recorded and retried with bounded delay; exhausted attempts become retained DEAD events. Manually replaying DEAD requires an explicit operator reason, recorded in a separate attempt log.

**Guarantee:** at-least-once processing and at-most-one committed read-only assessment row per source-event version. No exactly-once side effects, external patching, real asset matching, or independently verified remediation is claimed. No hidden destructive changes.

## Running against an operator-hosted database

Requires PostgreSQL, Python 3.12 and psycopg 3.x. Set PREDICT_SHIELD_TI_DSN through a secret manager/environment (not source control). For remote database use TLS with certificate verification, backups, access controls, monitoring, and durable volumes.

    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox init
    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox poll --bootstrap '2026-12-12T00:00:00+00:00' --max-windows 2
    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox work --limit 100

After initial bootstrap do not supply bootstrap again. Re-running poll uses the stored checkpoint. Interrupted or delayed schedules recover via one-day chunks; use an operator-managed periodic service, not an ephemeral GitHub Actions service container. A DEAD event can be explicitly requeued:

    PYTHONPATH=engine python -m predict_shield.durable_cve_inbox replay-dead --id 123 --reason 'Reviewed failure and approved retry'

The GitHub workflow provisions only an ephemeral CI database named predict_shield_test; destructive tests refuse other database names.

## Verification expectations

Test across separate connections for persistence, replay after an upstream outage, duplicate source payloads, changed CVE versions, intentional transaction failure after one event insertion, retry after a crashed lease, stale token rejection, dead letter, manual replay audit, KEV listing and removal, and zero autonomous actions. The new runner tests with actual PostgreSQL SQL transactions rather than a mock.

**Limitations remaining:** NVD can index updates late, and a 30-minute overlap is not a no-loss guarantee. A persistent scheduled poller still needs backfill reconciliation, monitoring for ingestion lag, source failures, multi-tenant isolation and operational backups. CISA catalog changes are versioned but absence from KEV is not proof of safety. Cursor and KEV snapshot ordering under concurrent pollers warrants further stress testing. An external ingestion callback or autonomous patch does not exist. Asset applicability and remediation verification remain separate workstreams.

## External reviewer checklist

1. Verify atomic cursor advancement is conditional on complete successful upstream fetching and database writes.
2. Verify lease expiration and final-attempt crash cases, including refusal of stale acknowledgement tokens.
3. Verify duplicate CVE versions do not duplicate recorded assessments and no source overwrite loses historical evidence.
4. Inspect concurrent polling for old CISA snapshots regressing newer membership; reject if unguarded.
5. Verify every test claiming durability uses a real persistent database, not the disposable CI instance.
6. Confirm frozen experiment-c prospective forecasts and results are byte-for-byte unaffected.

## Next phases

Build independently checked product/version applicability from registered asset/SBOM/vendor evidence, then connect approved changes to the existing change executor with independent post-verification. A real company pilot requires scoped partner authorization. None of those is claimed by this increment.
