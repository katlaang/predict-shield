# Measured inline hybrid integration and governed-profile controls, 2026-11-29

**Status:** completed physical integration smoke, **not** a prospective detector superiority or adaptive-drift study.

## Reproducibility and artifacts
- GitHub Actions: [run 46309647830](https://github.com/katlaang/predict-shield/actions/runs/46309647830) **SUCCESS**; 14 unit tests completed, physical paired trials and separate live enforcement smoke completed.
- Artifact ID **15329845124**, ZIP SHA-256 **64cfe00831bbacd038f0d8bb74189b6c0bf975ca091bd12ce4a470bd4ad62534**.
- Both application replicas: `bkimminich/juice-shop@sha256:b3450d951d98b607805b21a4b9b4da7451b334c804ad93a79fcee490b3a7c5ad`.
- Both CRS instances: `owasp/modsecurity-crs@sha256:74f1f18c20d3d3bdf968db8a957ac798c9c24d15144751ae12d4c0e9b9270d9f`. Control blocking mode; experimental detection-only mode.
- Verified frozen Juice Shop v3.1 detector **request novelty and response shift only**, freeze SHA-256 `fd5d1b9314c3d2e0e14d7ccb62a63d7eb5cec0c05e34f3aa4adae09bb4550447`.
- SQLite ledger **4 records**, chain head `6f00e58a1147c8a5fc66dcf2f05e9974fd4cc43cf1732ea2c64eaa05b85525c0`; JSONL SHA-256 `ec4f2646f57142dab2192f42d065eca66be272b6a44300a19738b790946d1137`.
- Artifact includes `oracle-proofs.jsonl`; both canonical proof SHA-256 digests verified against their individual proof records. Raw authentication tokens are **not** stored.

## Physical paired trials

| Trial | Control native CRS On | Experimental CRS DetectionOnly / PREDICT-SHIELD observation |
|---|---|---|
| Benign product search | HTTP 200; CRS matches 0, numeric score not reported | HTTP 200; request novelty **0.0**; libinjection **false**; post-response shift **0.2877387129**; policy observe |
| Isolated login-injection attempt | HTTP **403**, CRS **5.0**, rules **942100**, **949110** | HTTP **200**, CRS **5.0**, same rules; request novelty **9.7004397181**; libinjection **true**; post-response shift **0.0808438290**; policy observe; application-state+authentication proof `verified_success` |

Canonical request hashes matched per pair:
- Benign: `012fc9e4af2199f078f850566f77bb3b9db9dcf24260c9f0f7b9fcfaa22840a3`
- Attack attempt: `339bce45365bf41ba1cc52c095d9651718b0fe28135b1b6861c663166f401447`

The CRS control block is **inconclusive** as an independently confirmed exploit outcome; its HTTP 403 does not establish exploit success or failure by application-side oracle.

### Separate enforced-policy smoke
The workflow restarted **only the experimental gateway** with `POLICY_MODE=enforce` after the paired observe-only trial. A controlled login-injection request returned HTTP **403**, `X-PS-Libinjection=true`, `X-PS-Policy=block`, and `X-PS-Policy-Mode=enforce`. The application challenge state before and after was unchanged. This demonstrates **a real gateway policy block** and no observed challenge transition on that test, not a general exploit-prevention rate.

## Implemented tested controls
- Native libinjection-python 1.1.6, separate from original request-only novelty and CRS scoring.
- Explicit `observe` default; `enforce` blocks signature-positive requests, but does not automatically learn novel values.
- Signed profile-governance proposals with independent validation digest, expansion budget and atomic compare-and-swap SQLite revision; authorized rollback. Unit tested, **not wired to a live adaptation decision**.
- Deterministic oracle primitives for independently owned objects (crAPI-like BOLA) and state/callback canaries (VulnerableApp-like cases). Unit tested **without live crAPI or VulnerableApp instances**.
- Host telemetry and isolation forest **are not integrated**. The request-only novelty is a pre-forward score; response shift is computed **after** the vulnerable app executes and cannot be claimed as a preventive inline feature.

## Publication limits and next engineering requirements
This experiment contains **two paired requests only**, plus a separate signature enforcement smoke. It does not measure an operating FPR, verified exploit detection rate, incremental AI value, adaptive drift recovery, poisoning rejection or full four-component model superiority. Do not pool with Paper 1's confirmed-attack denominators.

To fully test the original four-component fusion, instrument host process telemetry with request correlation, preserve post-response scoring semantics, and execute a frozen paired campaign with baseline policy choices and independent oracles. To prove automatic safe adaptation, wire the signed registry through release attestation and independent validation, execute actual version upgrades and distributed adversarial profile-poisoning attempts. To evaluate application generalization, deploy and run the real crAPI and VulnerableApp cases.
