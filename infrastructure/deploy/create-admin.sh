#!/usr/bin/env bash
# Secure Upload Gateway - create (or reset) the platform-owner / operator admin account.
# You type the password; it is passed to the bootstrap script through the environment of a
# one-off container and is not stored in any file or shell history.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
read -r -p "Admin name: " NAME
read -r -p "Admin e-mail: " EMAIL
read -r -s -p "Admin password (12+ characters, upper, lower, digit): " PASS; echo
read -r -s -p "Repeat password: " PASS2; echo
[ "$PASS" = "$PASS2" ] || { echo "Passwords differ." >&2; exit 1; }
RESET=""
[ "${1:-}" = "--reset" ] && RESET=1
ADMIN_DB_PW="$(cat secrets/db_admin_password)"
SUG_ADMIN_NAME="$NAME" SUG_ADMIN_EMAIL="$EMAIL" SUG_ADMIN_PASSWORD="$PASS" SUG_ADMIN_RESET_PASSWORD="$RESET" \
DATABASE_URL="postgres://sug_admin:${ADMIN_DB_PW}@postgres:5432/sug" \
  docker compose run --rm --no-deps -T \
    -e SUG_ADMIN_NAME -e SUG_ADMIN_EMAIL -e SUG_ADMIN_PASSWORD -e SUG_ADMIN_RESET_PASSWORD -e DATABASE_URL \
    --entrypoint node api scripts/bootstrap-dashboard.mjs
unset PASS PASS2 ADMIN_DB_PW
