# Paper 1: UNSEEN INPUT STRESS TEST, physical DVWA laboratory, 29 November 2026

**Status: completed and audited.**

## Provenance
- Registered protocol: `experiment-b/paper1-unseen-holdout/protocol.md`, commit `0d94aa7fb5a1f82c882f2bc0d261ebd43d717af3`, before first scoring run.
- The first two CI executions failed **before traffic** because candidate file hash verification mistakenly removed its terminal newline. Both failures are preserved in Actions. This did not alter the selected test inputs or detector thresholds.
- Corrected exact-byte artifact check in commits `9ee972cb99eb80adf394f92bc92ab0760aa66762` and `5206be0f2fc393188ec7d1d5cd2c5a385f84d325`.
- Successful physical runner [#46289981482](https://github.com/katlaang/predict-shield/actions/runs/46289981482), exit **success**. Result artifact ID **15321871338**, ZIP SHA-256 `93968b33fd9f879513774d1aa5ad5c6357e1089873d1b9cb95000580558edcaf`.
- Frozen original v3 model SHA-256 `7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a`. Adapted candidate is the unchanged artifact from previous run #46237960216, `candidate.json` raw-file SHA-256 `bf918402d9297ad30ab3524d5277dd6787216ea3f2c15b9735d458f7c436e031`.
- All 1,680 per-request JSONL records were counted separately against `report.json`, including flags and verified successes for all three detectors. **All recorded counters matched.**

## Campaign design
- Three fresh pinned and disposable DVWA laboratory sessions seeded 2026112971, 2026112972, 2026112973.
- **Per session**: 150 familiar synthetic benign, 100 deliberately unusual but inert name values not present verbatim in the approved candidate's development corpus, 100 benign requests carrying an unapproved additional query field (`display_pref` or `campaign_tag`), 50 continuity controls from the previously approved inputs, and 160 attack attempts.
- All variants were committed before scoring. Attacks remained in four **previously studied** families: SQL lookup injection, command injection, file inclusion, login SQL injection. Oracle success was checked through responses or loopback canary, not the detector scores. Several attack strings repeat the *types* of known patterns, so do not call this an unseen-family test.
- 480 attack attempts, 360 independently verified successful. The remaining 120 unsuccessful attack attempts were retained in raw data but excluded from successful-attack detection denominator.

## Measured outcomes (three sessions combined)

| Cohort | Original four-component fusion | Original field only | Adapted three-component candidate |
|---|---:|---:|---:|
| 360 independently verified successful attacks | 360/360 flagged | 360/360 flagged | 360/360 flagged |
| 450 familiar benign requests | 24/450 alerts | 0/450 | 0/450 |
| 150 previously approved legitimate values/fields | 132/150 | 132/150 | 0/150 |
| 300 *unanticipated* legitimate values | **300/300** | **300/300** | **300/300** |
| 300 *unanticipated* benign optional fields | **300/300** | **300/300** | **300/300** |

Per-session results: 120/120 verified attack successes were detected by all detectors in every session. Each session's candidate output: 0/150 familiar alerts, 0/50 approved-control alerts, **100/100 unanticipated values**, **100/100 new optional field alerts**. The original fused detector's familiar alerts were 8/150, 5/150 and 11/150.

## Scientific conclusion
The candidate *did* extend coverage to **specific previously approved benign values and a known optional field**, but did **not** generalize to the deliberately unanticipated input values or new optional fields in this stress test. It supplied **no measured attack detection gain** over the simple frozen request-only ablation in this laboratory. The originally reported 0/800 benign alerts in the earlier adapted experiment therefore **must not be generalized** beyond its approved benign-value distributions.

This campaign was designed after inspecting earlier failures and is **not blind to the detector structure**. The three sessions use one application, repeated challenge value sets and related attack techniques. The apparent 100% alert rate on deliberately shifted benign examples is workload-specific and not a population estimate. New query fields were ignored by the vulnerable application, not a verified deployment release. There are no independent application-level holdouts, no real production alert adjudication and no evaluation of entirely unseen attack families.

**Interpretation for the paper:** report this as a second follow-up study under a separate heading, preserving all previous negative findings. Do not pool its denominators with registered original test or claim adaptive robustness, superior AI detection, production readiness or 100% general attack detection.
