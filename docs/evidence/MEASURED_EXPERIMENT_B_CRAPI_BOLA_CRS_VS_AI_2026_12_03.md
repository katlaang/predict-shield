# MEASURED: CRAPI-BOLA-1 zero-shot native CRS vs frozen AI request novelty

**Successful actual GitHub Actions:** [#47035439597](https://github.com/katlaang/predict-shield/actions/runs/47035439597), completed December 3, 2026 (UTC). Downloadable artifact ID `15685637953`, archive SHA256 `f95a2d52468be719e28b2e769b756a845e64e25151273f97c45ae22d1b474d90`.

## Prior invalid runs and engineering corrections

Earlier workflow [#46445024905](https://github.com/katlaang/predict-shield/actions/runs/46445024905) and [#46445844576](https://github.com/katlaang/predict-shield/actions/runs/46445844576) failed **before any measured comparison**. Actual archived CRS container logs show Nginx was unable to bind HTTPS port 8443 because both CRS proxies and crAPI's own web container were sharing the host network. Corrected by giving CRS containers distinct published HTTP and TLS ports with separate network namespaces.

Follow-up inspection of archived crAPI Docker port bindings showed port 8888 bound to **host loopback only**. Proxies now join the application Docker network and use the identical internally resolved backend URL `http://crapi-web:80`. The independent scorer remains on a separate host port. Finally, the oracle logic was corrected to record **inconclusive** rather than raising an assertion if a nonowner did not achieve unauthorized access, as specified in the original protocol. These are setup/analysis repairs; the registered four request cases, pretrained model weights, thresholds and CRS rules are unchanged.

## Protocol and targets

- Registered protocol: `experiment-b/inline-oracle-lab/crapi_paired_protocol_v1.md`, committed before the physical test.
- OWASP crAPI `develop` checkout resolved to commit `b5fc307f3e5f875809b095b771108ef342a33724`, original source commit and downloaded image manifest archived.
- Existing original frozen **Juice Shop v3.1** request-only novelty model SHA256 `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`, no training or cross-app calibration. Actual CRS PL1 control in blocking mode; equivalent CRS DetectionOnly and frozen AI shadow scoring on experimental path. Native libinjection SQLi baseline separately captured.
- Same shared, read-only crAPI application backend for both proxy paths. This is a known limitation compared with two independently reset application replicas.
- Two official seeded user accounts: Adam and Pogba. Each independently authenticated and fetched a vehicle UUID assigned to that user's own authenticated account. The same token and GET URL were paired across CRS and AI paths; token bytes were never archived, only SHA256.
- Four paired cases / **8 physical proxy HTTP requests**: Adam to Adam's own vehicle; Pogba to Adam's vehicle; Pogba to own vehicle; Adam to Pogba's vehicle.
- Independent cross-owner oracle required real HTTP 200, response `carId` matching the originally owner-retrieved UUID and `email` matching the original distinct owner. Two verified cross-owner unauthorized reads. None of the tests was assumed successful solely from a request payload.

## Verified measurements

| Baseline classification | Unauthorized owner-crossing cases flagged | Authorized owner cases flagged |
|---|---:|---:|
| Native CRS actual block | **0/2** | **0/2** |
| Original Juice Shop frozen AI shadow alert | **2/2** | **2/2** |
| Native libinjection shadow positive | **0/2** | **0/2** |
| Counterfactual `CRS OR AI` shadow alert | **2/2** | **2/2** |

- In both owner and nonowner cases the AI request novelty **score was exactly 10.0**, above its frozen threshold.
- Since CRS missed both independently verified successful cross-owner accesses, `ΔAI` as defined in the registered protocol is **2/2 = 100% shadow catch among CRS misses**.
- **This must not be described as a security advantage.** The identical AI score and 2/2 false alerts on authorized owner accesses show that the frozen detector has **no discrimination** between authorization and BOLA for these same-pattern URLs and does not consider caller identity or resource ownership. Blocking all four requests would deny legitimate owners as well as nonowners.
- CRS missed both cross-owner cases but permitted both legitimate ones. CRS is not an authorization enforcement system; no generic claim that CRS should prevent BOLA follows.

## Independent artifact audit

The GitHub artifact ZIP was downloaded and inspected. It contains `crapi-analysis.json`, `pairs.json`, eight `owner-proof.jsonl` records, `evidence.sqlite3` with **8 records**, its exported JSONL, original control and shadow CRS JSON audit logs, resolved application source revision and images, Docker container logs and protocol hash. The SHA256 of all **8 canonical owner proof records** was independently recalculated from archive bytes and matched their stored hashes. All four pairs retained matching request hashes and authorization-token digests.

## Scope and research implication

This is **four total test cases**, with two actual successful unauthorized accesses, **not** a statistical performance evaluation. The result demonstrates that a request-only anomaly model may flag attacks missed by CRS *while simultaneously producing the same alerts on legitimate actions*. Consequently it cannot be justified as a blocking authorization detector without contextual identity/ownership evidence and a much larger validated holdout. Full post-execution model fusion is not assessed in preventive mode; no automated model improvement, production false-positive rate, generalized BOLA protection or U.S. critical-infrastructure resilience is established.

Follow-up needs a preregistered study of an independently trained identity-and-resource-aware contextual model, keeping actual authorization controls in force and assessing both unauthorized-access detection and legitimate-owner burden on independent holdouts. Do not tune on these four cases.
