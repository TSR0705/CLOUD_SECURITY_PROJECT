#!/usr/bin/env bash
# Secure Upload Gateway - update a running deployment to the latest commit of the checked-out
# branch: pull, rebuild, apply migrations, restart. Data volumes and secrets are kept.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
git -C ../.. pull --ff-only
docker compose build
docker compose up -d
docker compose ps
