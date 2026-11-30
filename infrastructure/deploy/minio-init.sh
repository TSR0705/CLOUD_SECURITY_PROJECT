#!/bin/sh
# Secure Upload Gateway - MinIO bootstrap (runs once per "docker compose up", idempotent).
# Creates the versioned buckets and one access key per service with the same S3 permissions as
# the AWS IAM roles in infrastructure/aws/iam.tf. Secret values are read from /run/secrets and
# are never printed.
set -eu
ROOT_USER="$(cat /run/secrets/minio_root_user)"
ROOT_PASS="$(cat /run/secrets/minio_root_password)"
mc alias set sug http://minio:9000 "$ROOT_USER" "$ROOT_PASS" >/dev/null

Q="$S3_QUARANTINE_BUCKET"; C="$S3_CLEAN_BUCKET"; A="$S3_AUDIT_BUCKET"
for b in "$Q" "$C" "$A"; do
  mc mb --ignore-existing "sug/$b" >/dev/null
  mc version enable "sug/$b" >/dev/null
  mc anonymous set none "sug/$b" >/dev/null
done

policy() { # name json
  printf '%s' "$2" > "/tmp/$1.json"
  mc admin policy create sug "$1" "/tmp/$1.json" >/dev/null
}
# API: upload into quarantine, health check, read clean files for downloads, audit checkpoints.
policy sug-api "{\"Version\":\"2012-10-17\",\"Statement\":[
 {\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\",\"s3:GetObject\",\"s3:GetObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$Q/*\"]},
 {\"Effect\":\"Allow\",\"Action\":[\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::$Q\"]},
 {\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:GetObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$C/*\"]},
 {\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\",\"s3:GetObject\",\"s3:GetObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$A/*\"]}]}"
# Scanner: read the exact quarantined version only. No write anywhere.
policy sug-scanner "{\"Version\":\"2012-10-17\",\"Statement\":[
 {\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:GetObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$Q/*\"]}]}"
# Promoter: read the scanned version, write the encrypted copy to clean storage (the only writer).
policy sug-promoter "{\"Version\":\"2012-10-17\",\"Statement\":[
 {\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:GetObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$Q/*\"]},
 {\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\",\"s3:GetObject\",\"s3:GetObjectVersion\"],\"Resource\":[\"arn:aws:s3:::$C/*\"]}]}"

for svc in api scanner promoter; do
  SECRET="$(cat "/run/secrets/s3_secret_${svc}")"
  mc admin user add sug "sug-${svc}" "$SECRET" >/dev/null
  mc admin policy attach sug "sug-${svc}" --user "sug-${svc}" >/dev/null 2>&1 || true
done
rm -f /tmp/sug-*.json
echo "[minio-init] versioned buckets and per-service access keys are ready"
