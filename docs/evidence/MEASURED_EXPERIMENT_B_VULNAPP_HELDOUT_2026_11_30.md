# MEASURED: VA-CMDI-1 independent application zero-shot CRS vs frozen AI

**Successful physical run:** [GitHub Actions #46444390227](https://github.com/katlaang/predict-shield/actions/runs/46444390227), 17 unit tests passing. Downloadable artifact `15390922848`, ZIP SHA256 `b78df9acc17f7aa4da0fb2120f3dbf5a54a8fa53c2d8caeadffd4b98b8177134`.

Registered protocol: `experiment-b/inline-oracle-lab/vulnapp_paired_protocol_v1.md` committed before the first physical run, unchanged request cases/model thresholds in the corrected execution.

## Execution provenance and setup failure

Original workflow [#46444009787](https://github.com/katlaang/predict-shield/actions/runs/46444009787) failed without results when Python followed the ordinary application landing-page redirect to the synthetic `Host: lab.example.invalid`, which cannot resolve outside the isolated lab. The harness was corrected to record the 302 response without following that redirect. No request labels, model configuration, application vulnerabilities or denominator criteria changed. This invalid setup attempt is retained and excluded from results.

Three independently restarted application pairs used identical resolved OWASP VulnerableApp unsafe-profile images (digest present in downloaded artifact), and identical OWASP CRS PL1 configurations. Control CRS On; experimental CRS DetectionOnly followed by original frozen Juice Shop request-novelty AI in observe-only mode. This is **zero-shot application transfer**, not per-app retraining.

Exactly **15 request pairs / 30 physical HTTP requests**: four registered legitimate UI/input requests and one independent command-injection attempt per session. Canonical request hashes matched in all 15 pairs. All six CRS audits (control and experimental) and three individual 10-record SQLite hash chains are archived and independently recalculated. All six per-arm container sentinel observations were independently hashed and verified against their proof artifact digests.

For each of the three controlled command-injection attempts, the experimental application sentinel was absent before and independently present afterward using a separate `docker exec test -f` check. **3/3 verified successful exploit outcomes.**

## Measured results

| Classification | Verified exploit cases flagged | Benign cases alerted or blocked |
|---|---:|---:|
| Native CRS actual inline block | **3/3** | **0/12** |
| Original frozen Juice Shop request-AI shadow alert | **3/3** | **12/12** |
| Native libinjection shadow SQLi tokenizer | **0/3** | **0/12** |
| Counterfactual CRS OR AI hybrid | **3/3** | **12/12** |

- **Actual CRS misses on oracle-verified command injections: zero.** Incremental AI detection denominator 0; `ΔAI=0/0` is **undefined**, not 0% improvement.
- AI's cross-application score flagged every legitimate tested endpoint. This is a severe application-transfer false-alert result in the selected lab.
- The OR hybrid produced **12 extra benign alerts** and **zero added verified exploit identifications** compared with CRS.
- The control-arm CRS 403 is an observed block, not proof that the application would have successfully executed the command on that same blocked path. The attack success oracle is independently verified on the detection-only experimental replica.
- Descriptive request-level Wilson 95% intervals ignore clustering within three runs; no significance claims.

## Limitations

One different application, **one repeated command-injection family**, three app-restart sessions, and 12 scripted benign requests, some with legitimate application handling/redirects. This does not prove the same performance for the entire attack family, general applicability of CRS, global AI incompetence, or usefulness of a new model trained specifically for VulnerableApp. The model was frozen on Juice Shop and never saw this application's normal profile. No full post-execution fusion was used as preventive classification. No model/profile thresholds were modified after seeing results.

The follow-up crAPI owner/non-owner test is registered separately and is not included in these denominators.
