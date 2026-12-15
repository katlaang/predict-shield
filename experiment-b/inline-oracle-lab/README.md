# PREDICT-SHIELD inline evidence/oracle lab

**Independent experimental sandbox.** It does not alter Paper 1/2 frozen artifacts. Intended for isolated, authorized research using self-hosted OWASP Juice Shop.

### Status
- Implemented: immutable run-time OCI digest capture; parallel CRS `On` / `DetectionOnly` proxies; persistent process loading original **frozen request-novelty scorer only**; CRS JSON audit transaction correlation by `X-Trial-ID`; paired benign and controlled login-probe smoke; SQLite append-only evidence and exported JSONL; conservative application-side oracle.
- NOT established: full four-component AI scoring, verified exploit-success detection, measured incremental AI benefit, automated drift resistance, synchronized browser session equivalence, CRS numeric score if missing from audit records.
- The smoke makes no attempt to infer a successful exploit from the request payload. A challenge transition requires separate response evidence and isolated trial attribution. A blocked request is not automatically classified as a verified failed exploit.

### Run in GitHub Actions
Open the `Experiment B inline golden-trial smoke` Actions workflow on branch `feat/experiment-b-inline-oracle-lab-20261129`, or push the workflow branch to start its automatic workflow. The workflow pulls published images, **resolves full registry digests before Compose**, writes an image manifest, starts fresh replicas, exercises only localhost-bound lab ports, and uploads the evidence database / JSONL / CRS audits and logs.

### Run locally with Docker Desktop + WSL
From `experiment-b/inline-oracle-lab`:
```bash
mkdir -p artifacts
touch artifacts/crs-control.json artifacts/crs-experimental.json
chmod 666 artifacts/crs-control.json artifacts/crs-experimental.json
docker pull bkimminich/juice-shop:v19.2.1
docker pull owasp/modsecurity-crs:nginx
export JUICE_IMAGE="$(docker image inspect bkimminich/juice-shop:v19.2.1 --format '{{index .RepoDigests 0}}')"
export CRS_IMAGE="$(docker image inspect owasp/modsecurity-crs:nginx --format '{{index .RepoDigests 0}}')"
docker compose -f compose.yml up -d --build
python3 -m unittest discover -s tests -v
python3 -m lab.golden_trial --image-manifest artifacts/images.json --out artifacts
docker compose -f compose.yml down -v
```
Create `artifacts/images.json` with keys `juice_digest` and `crs_digest` from the exports before invoking the trial. Both published tags are used only for **resolving immutable content digests at the beginning of each run**. That is not the same as a pre-registered constant digest across different future CI runs.

### Scientific limitations
The control route and experimental route use separate application replicas and each sees the same synthetic HTTP request. Application state and session continuity are not yet independently synchronized. `X-Trial-ID` is excluded from the canonical request hash. CRS numeric anomaly score is null when unavailable in the audit evidence. A successful CI job is a reproducible **integration smoke**, not an exploit verification or AI superiority experiment.
