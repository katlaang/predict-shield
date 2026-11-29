#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker CLI unavailable. Enable Docker Desktop's WSL Integration for Ubuntu." >&2
  exit 2
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker Engine unavailable from this shell; start Docker Desktop and enable WSL integration." >&2
  exit 2
fi
if [[ -e output ]]; then
  echo "Archive existing output/ before rerunning; never overwrite experimental results." >&2
  exit 3
fi
cleanup() { docker compose -f compose.local.yml down -v --remove-orphans || true; }
trap cleanup EXIT
docker compose -f compose.local.yml run --build --rm lab
printf 'Results: %s/output/\n' "$(pwd)"
