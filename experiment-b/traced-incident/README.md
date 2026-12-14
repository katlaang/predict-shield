# Traced incidents: discovery through outcome

`run.py` runs three cases on a real localhost nginx and records every stage of each in the case trace ledger (`engine/predict_shield/case_trace.py`). It then reads the traces back through the authenticated read-only trace API (`engine/predict_shield/trace_api.py`), which also serves the trace dashboard (`dashboard/trace.html`).

| Case | Inputs | Stages | Expected outcome |
|---|---|---|---|
| Real CVE | Discovered nginx build and configuration, published CVE-2024-7347 record (SHA-256 pinned), frozen exploitation model, pinned CISA KEV snapshot 2026.11.18 | discovered, correlated, predicted, assessed, decided, closed | `NO_ACTION_NOT_APPLICABLE` |
| Fixture quarantine | Same discovery; FICTIONAL applicability signed by a lab reviewer; FIXTURE rank | adds signed change approval, #245 dispatch, signed HTTP verification | `CONTAINED_VERIFIED` |
| Fixture rollback | As above, with the verification service reporting failure | as above | `CHANGE_ROLLED_BACK` |

## What the real case shows

Discovery is read-only: `nginx -V`, `nginx -T` and HTTP GETs. On Ubuntu's nginx 1.24.0 the upstream version is inside CVE-2024-7347's affected range and the mp4 module is built in. The advisory states the weakness needs the `mp4` directive in the configuration; the discovered configuration does not use it, so the case closes with no action. The frozen model ranks the record in the top 37% of 2025 CVEs and it is not in the KEV snapshot. The trace keeps the caveat that Ubuntu may backport fixes without changing the upstream version, so the version match alone would not have been proof either way.

## What the fixture cases show

The containment path with signed reviewer, signed approver and a separately keyed HTTP verification service, executed through the #245 dispatch on real nginx: route blocked with health preserved (403/200), and on a failed check, rollback to 200/200. The applicability statement and rank are fixtures and are labelled so in the trace.

## Limits

- One product and one CVE in the real case. The correlation reads CVE 5 affected entries with branch-aware fixed releases for NGINX; other vendors' version schemes need their own handling.
- The configuration check is specific to the condition this advisory states.
- Issue #253, found while building this lab: a quarantine prefix can be shadowed by a longer existing nginx location. The lab configuration has no such location.

## Running

    PYTHONPATH=engine python experiment-b/traced-incident/run.py traced-output
    PREDICT_SHIELD_DASHBOARD_TOKEN='<32+ characters>' PYTHONPATH=engine \
      python -m predict_shield.trace_api --traces traced-output/traces

Requires nginx, `cryptography`, and the frozen model's pinned stack (scikit-learn 1.7.2, pandas 2.3.3, numpy 2.3.4, scipy 1.16.3).
