# Paper 1 local Docker Desktop laboratory
These files run the **existing physically instrumented** DVWA experiment on the original frozen detector and an adaptation candidate. This is not a synthetic unit-test evaluation.

## Windows / WSL2
Use Docker Desktop in Linux-container mode with Docker Desktop > Settings > Resources > WSL Integration enabled for Ubuntu. Use Ubuntu/WSL (rather than Windows checkout) so the frozen model's source SHA-256 checks survive unchanged line endings. From WSL:

```bash
git config --global core.autocrlf input
git clone https://github.com/katlaang/predict-shield.git
cd predict-shield
git fetch origin research/paper1-benign-coverage-v4-20261129
git switch research/paper1-benign-coverage-v4-20261129
cd experiment-b/paper1-benign-adaptation
docker info
docker compose version
bash run-local.sh
```

The lab uses disposable MariaDB and intentionally vulnerable DVWA in container namespaces; no database ports are published on your host. The lab container shares its database container's network namespace to maintain the existing frozen harness's 127.0.0.1 assumption, and permits local strace only in the disposable lab. External networking is required to download the DVWA source at its pinned git commit and to fetch images. Keep this off production networks and never expose DVWA publicly.

`output/` contains candidate, report, summaries, and per-request records. Preserve it and hash files before a rerun. The script refuses to overwrite an existing `output/`.
