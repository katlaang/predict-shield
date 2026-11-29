# Inline exploit-oracle laboratory: implementation handoff

**Date:** 2026-11-29. **Status:** local scaffold built and four unit tests passed; not Docker-executed and not connected to the actual AI detector.

## Development artifact
The local deliverable `Paper1_Inline_Oracle_Lab_Scaffold.zip` contains:
- `compose.yml`: identical OWASP Juice Shop image digests in control and experimental replicas, with CRS/ModSecurity `On` in control and `DetectionOnly` in experimental path;
- `Dockerfile.gateway` and `lab/experimental_gateway.py`: minimal gateway, null actual AI and CRS scores until real adapters are connected;
- `lab/evidence.py`: append-only SQLite ledger, canonical SHA-256 hash chain and JSONL exporter with four-way oracle outcome;
- `lab/oracles.py` and `lab/oracle_cli.py`: conservative Juice Shop challenge-state delta and ownership oracle;
- `lab/trials.py`: localhost-only paired smoke request logger;
- `config/trial-event.schema.json`: event schema;
- `tests/test_evidence.py`: four passing local unit tests;
- `README.md`, `scripts/validate_env.sh` and `.env.example`: Windows Docker Desktop / WSL2 instructions and deliberately blank image digests.

The local container does not have Docker or GitHub network access, so a **live Docker execution was not performed here**. Do not interpret unit tests as an experiment.

**Important:** source files have not yet been committed into this branch because the implementation was packaged in the execution container separately. The user can extract the ZIP into `experiment-b/inline-oracle-lab/` and commit them, or the next connected development environment can apply the source. Do not merge this branch on the assumption that runnable code is already present in the repository.

## Issues
- [#222](https://github.com/katlaang/predict-shield/issues/222) evidence ledger and oracle schema
- [#223](https://github.com/katlaang/predict-shield/issues/223) equivalent inline WAF/AI comparison
- [#224](https://github.com/katlaang/predict-shield/issues/224) independent app oracles and E1-E6 tests

## Scientific cautions
1. A challenge solved state is not a per-request exploit oracle unless isolated and independently corroborated.
2. CRS in `DetectionOnly` still needs a real log-to-request correlation adapter, with native rule scores and IDs.
3. The experimental gateway is not yet an AI detector; its score values are intentionally null.
4. The two application replicas need explicit state resets and comparison checks for experimental equivalence.
5. The four oracle states are `verified_success`, `verified_failure`, `inconclusive`, `not_applicable`.
6. Preserve Paper 1/Paper 2 results and PRs without altering previous measurements.

## Current exit status
Milestone 1: partial software implementation with local unit tests. Milestones 2 and 3: scaffolding/interfaces only. No completed live exploit-verified comparison yet.
