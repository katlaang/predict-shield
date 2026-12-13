# Mechanism-v3.1 historical registration reconciliation (retrospective intake, 2026-12-13)

**Status: OPEN, NOT RECONCILED.** This dated review is written after the original trials. It is NOT a preregistration, not a replacement for `PREREGISTRATION.lock.json`, and not authorization to score with the historical lock. Issue #188 remains open.

## Directly inspected files on default branch (2026-12-13)

- `experiment-b/mechanism-lab/PREREGISTRATION.lock.json`: declares status `LOCKED`, timestamp `2026-11-21T06:21:13.073107+00:00`, historical lock SHA256 `52c22efebf40f5666f96db8785eb879e4906487209d5d44132c72c8eb1e92259`. The file manifest has no `outcome_report.py`.
- `experiment-b/mechanism-lab/DEVIATIONS.md`: one entry dated `2026-11-21T06:46:02Z` for addition of `outcome_report.py` to covered code and `prereg_gate.py`, declaring `new_lock_sha256: 9422667f129b2da8d1d121387f2f8dc0a2b0f40777d6f4b7c635bf39243f973b`. This is an assertion in a repository document; its chronology has NOT been independently verified against commit and CI histories here.
- `experiment-b/mechanism-lab/prereg_gate.py`: includes `outcome_report.py` in `COVERED_FILES` and permits a changed state only if it matches the last deviation hash. The gate's source currently states `PLAN_VERSION = "v3.1"`.

Issue #188 reports a CI provenance mismatch for `outcome_report.py`, `pilot.py`, and `prereg_gate.py`. Current file text alone is **insufficient to establish exactly which bytes executed in each historical scored workflow**, which commits changed each file, or whether model outcomes were viewed before a change. Do not treat issue #188 as closed based on the above file inspection.

## Required forensic reconciliation before closure

1. Retrieve every historical scored workflow's exact checkout SHA, job execution timestamps, raw run logs and artifact digests, plus the original lock and any commits changing `pilot.py`, `prereg_gate.py` and `outcome_report.py`.
2. Compute SHA256 of those files at each **actual run checkout**, and compare against original lock `files`, the declared deviation `942266...`, and any later state. Distinguish content hash, combined state hash, and Git blob SHA.
3. Build a table of run ID, checked-out SHA, executed file digests, registration/deviation artifact and timestamp, result-viewing chronology, and classification (predeclared, documented deviation, retrospective/unregistered, unknown).
4. Append, without rewriting old files or backdating, a dated retrospective note for every discrepancy. Explicitly downgrade provenance claims where temporal order is unverified. Keep failed historical CI visible.
5. For any **future scored mechanism-v3.1** comparison, create a NEW prospective registration, lock its actual code and analysis scripts, and enforce the lock in CI before first heldout outcome. Do not bypass the original gate.
6. Independently inspect the reconciliation table and CI evidence before resolving #188.

## Separation from other studies

The completed Stage 6 study in `katlaang/port-testbed` (PR #8) is a *different repository and registered experiment*: its hybrid selected the evidence rule, with no demonstrated learned-selector benefit. The merged historical KEV forecasting work in PREDICT-SHIELD PR #208 is likewise distinct. Neither resolves the mechanism-v3.1 evidence integrity gap. CTX-1 prospective live attack detection must have its own immutable provenance gate and **must not** inherit an unverified statement that issue #188 has been reconciled.


## Additional repository commit anchors inspected on 2026-12-13

- [Original lock commit 0b17715](https://github.com/katlaang/predict-shield/commit/0b17715e115f27eec8d64726c5bac3df67c7a48d) includes `PREREGISTRATION.lock.json` and `DEVIATIONS.md`. Its lock-file contents record `locked_at=2026-11-21T06:21:13.073107+00:00` and omit `outcome_report.py`.
- [Merge commit 4f154d3](https://github.com/katlaang/predict-shield/commit/4f154d399d7a3f88087d200be7299fd05b9b9016), described as PR #145, includes the lock, deviation record, `pilot.py`, `prereg_gate.py`, and `outcome_report.py`. The lock content at this merge commit matches the original lock content inspected at 0b17715. The deviation document at the merge reports a new combined hash `9422667f129b2da8d1d121387f2f8dc0a2b0f40777d6f4b7c635bf39243f973b`.
- The presence of a deviation at a later Git commit is **not by itself proof** that the deviation preceded the first scored outcome. Commit ordering and authenticated CI checkout/run metadata are still required.

### Reproducible audit program introduced on PR #235

`tools/audit_mechanism_history.py` reads an investigator-supplied JSON manifest of `run_id` and full `checkout_sha`, compares the three implicated file contents at each Git checkout with the original locked SHA256 values, and writes a JSON report that **always** says `issue188_resolved=false`. The original locked manifest has no `outcome_report.py`, so its match status is null. Unit tests are in `tools/test_audit_mechanism_history.py`; the read-only CI check is `.github/workflows/mechanism-provenance-audit.yml`. No historical runs have yet been mapped or independently reconciled through this program.


## First scored-run checkout independently recovered from GitHub Actions (2026-12-13 review)

[Workflow run #44879497946](https://github.com/katlaang/predict-shield/actions/runs/44879497946), job `136771445615`, completed successfully on 2026-11-21 UTC. The archived job log shows checkout fetching exact commit `4f154d399d7a3f88087d200be7299fd05b9b9016` and `git log -1 --format=%H` returning that same SHA at 07:16:56 UTC. The gate ran at 07:16:57 UTC and printed **`PASS: differs from the lock; change recorded in DEVIATIONS.md`** at 07:16:58 UTC. It printed combined current hash `9422667f129b2da8d1d121387f2f8dc0a2b0f40777d6f4b7c635bf39243f973b`, identical to the deviation entry's declared combined hash. The workflow's controls and scored-trial steps also concluded success. The workflow created results commit `e8535efe65c10d56a7045dd00775ee134482b120` for run #44879497946.

This independently documents **one** scored run whose gate accepted the pre-existing documented deviation. It does NOT independently prove when the deviation was first authored, whether all runs were held to the same lock, or whether a later PR #187 CI mismatch represents historical result contamination. The recorded control and trial outputs must still be audited against the intended source/plan and any subsequent historical runs. No alteration to the original lock or reported measurements is justified.

The checked checkout has been added to `docs/evidence/mechanism-v31-confirmed-run-manifest.json`. The read-only Git file comparison tool will also process this manifest in CI. The tool's internal `source=UNVERIFIED_INVESTIGATOR_MANIFEST` is intentionally conservative: independent verification here comes from the linked GitHub Actions job log, not from a manifest flag.
