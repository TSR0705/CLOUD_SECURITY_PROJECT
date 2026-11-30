#!/usr/bin/env bash
# Secure Upload Gateway - consistent local backup: PostgreSQL dump + MinIO data + secrets.
# Writes /var/backups/sug/<timestamp>/ (0700). Copy it off the VM; a backup that only lives on
# the same disk does not survive the loss of the VM.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
OUT="/var/backups/sug/$(date -u +%Y%m%dT%H%M%SZ)"
umask 077; mkdir -p "$OUT"
docker compose exec -T postgres pg_dump -U sug_admin -d sug -Fc > "$OUT/sug.pgdump"
docker run --rm -v sug_minio_data:/data:ro -v "$OUT":/out alpine tar -czf /out/minio-data.tgz -C /data .
tar -czf "$OUT/secrets.tgz" secrets .env
echo "backup written to $OUT (contains the encryption key - keep it private)"
