# Paper 1: prospective benign-profile adaptation experiment

Registration date: 2026-11-29. Status: exploratory follow-up designed after seeing measured campaign #46236690153. **Not an independent preregistered confirmation of the earlier research question.**

## Intervention
The previously frozen four-component DVWA-v3 model remains unchanged as a baseline. The candidate performs *governed benign-profile adaptation* (adding character-class and length support for newly approved legitimate input formats and a new optional `ui_locale` field). It then recalibrates a three-component detector (request novelty, host novelty, response shift) on separate verified-benign development traffic. The forest is removed because previous measured ablations did not establish a detection advantage and it generated additional benign alerts.

The proposed algorithm does not mark an unknown field as safe: fields absent from the approved profile remain high-novelty. All adaptation samples are explicitly curated as legitimate and come **before** any candidate test or attack scoring. This is not autonomous attack learning.

## Frozen and prospective conditions
- Original frozen model hash `7ae09d7d4d4a39d762f1edf3ca214aa89c6ebe2f23e851c865e02a2ae4eda97a`; never alter original model or code.
- Development session: 1200 physically served verified-benign requests; first 400 establish expanded profile, last 800 calibrate the three-component fused statistic. No attack labels or attack data enter development.
- Two new independently reset sessions (seeds 2026112941 and 2026112942), each 200 familiar benign, 100 novel safe values, 100 new authorized `ui_locale` field, 160 controlled attack attempts (40 each in four previously studied families). All tests use pinned DVWA on 127.0.0.1.
- Candidate alert threshold: 99th percentile using 800 benign calibration rows (1% nominal), determined before testing.
- Comparators: (A) original frozen four-component detector and (B) original frozen field-only detector. No learned model refitting; candidate updates only approved field profiles and its three-component calibration. All evaluation outcomes remain separate from development.
- Primary outcomes: per-session **verified successful-attack detection**, **familiar-benign alert rate**, **novel-valid-value alert rate**, and **new approved field alert rate**. Report all four jointly; reduced benign alerts do not count as success if verified attack detection declines.
- Attack outcomes independently determined from the original DVWA oracle and canary.
- Explicit failure if verified attack detection falls more than 5 percentage points from original field-only or if known-family attack detection less than 90%. No post-hoc threshold tuning.
- No claims of unseen attack family generalization, true production false positives, cross-application generalization or calibrated error guarantees from any observed result. The trusted development vocabulary was selected after seeing the earlier benign-drift problem, so validation is **exploratory**, not blind to the broad benign cohort types.

## Safety
Own isolated DVWA, loopback connections only; no public site scanning. Code, protocol, seeds and outcome criteria recorded before execution. All negative outcomes retained.