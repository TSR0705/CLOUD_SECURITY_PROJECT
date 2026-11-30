# =============================================================================
# Secure Upload Gateway - Track 4 (P27): cross-cloud replication status and consistency
#
# Usage (project root, PowerShell, AWS + GCP mode running: start-dashboard.ps1 -Aws -Gcp):
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-p27-verify.ps1             # report only
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-p27-verify.ps1 -Backfill   # also queue
#                                       replication for files promoted before replication existed
#
# 1. (only with -Backfill) queues one replication job per promoted object that has none yet
#    (INSERT ... ON CONFLICT DO NOTHING - nothing is changed or removed).
# 2. Shows the replication queue and the replica records from the database.
# 3. For every promoted object compares the database record, the AWS S3 clean version (read with
#    the read-only sug-auditor role) and the GCS replica generation (read with sug-replica-audit
#    via Workload Identity Federation): CONSISTENT / PENDING / MISSING_REPLICA / mismatch.
# Output: docs\track4\gcp-p27-verify.txt
# =============================================================================
param([switch]$Backfill, [string]$Db = 'sug_aws')
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Out = Join-Path $Root 'docs\track4\gcp-p27-verify.txt'
function Mask([string]$s) {
  if (-not $s) { return $s }
  $s = $s -replace 'ya29\.[\w.-]+', '<token>'
  return ($s -replace '\b\d{8}(\d{4})\b', '********$1')
}
$log = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $m = Mask $s; Write-Host $m; $log.Add($m) }
function Q([string]$sql) { (& docker exec sug-postgres psql -U sug_admin -d $Db -P pager=off -P footer=off -c $sql) | ForEach-Object { Say "  $_" } }
$portLine = (Select-String -Path .env -Pattern '^POSTGRES_PORT=(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1)
$PgPort = if ($portLine) { $portLine.Matches[0].Groups[1].Value } else { '5433' }

Say "Secure Upload Gateway - P27 replication verification on $env:COMPUTERNAME (database $Db)"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
foreach ($file in (Join-Path $Root 'secrets\gcp\gcp.env'), (Join-Path $Root 'secrets\aws\aws.env')) {
  if (-not (Test-Path $file)) { Say "missing $file"; $log | Set-Content -Path $Out -Encoding utf8; exit 1 }
  Get-Content $file | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { Set-Item -Path "Env:$($Matches[1])" -Value $Matches[2] } }
}

if ($Backfill) {
  Say ''; Say '== Backfill: queue replication for promoted objects without a job =='
  Q "INSERT INTO replication_jobs (source_cloud_object_id, target_provider, target_bucket) SELECT id, 'gcp', '$env:GCS_REPLICA_BUCKET' FROM cloud_objects WHERE zone = 'clean' AND provider = 'aws' ON CONFLICT DO NOTHING;"
}

Say ''; Say '== Replication queue =='
Q "SELECT status, count(*) AS jobs, max(attempts) AS max_attempts FROM replication_jobs GROUP BY status ORDER BY status;"
Q "SELECT left(last_error, 90) AS last_error, count(*) FROM replication_jobs WHERE status IN ('FAILED','DEAD') GROUP BY 1;"
Say ''; Say '== Replica records (cloud_objects zone = replica) =='
Q "SELECT left(object_key, 60) AS object_key, storage_version_id AS gcs_generation, size_bytes, left(encode(sha256_cipher,'hex'),16) AS sha256_cipher, created_at FROM cloud_objects WHERE zone = 'replica' ORDER BY created_at DESC LIMIT 20;"
Say ''; Say '== Audit events =='
Q "SELECT action, count(*) FROM audit_events WHERE action LIKE 'REPLICATION%' OR action = 'FILE_REPLICATED' GROUP BY action ORDER BY action;"

Say ''; Say '== Three-way consistency: database vs S3 clean vs GCS replica (read-only identities) =='
$env:SUG_AWS_SECRETS_DIR = Join-Path $Root 'secrets\aws'
$env:AUDITOR_DATABASE_URL = "postgres://sug_auditor:sug_auditor_dev_password@127.0.0.1:$PgPort/$Db"
Remove-Item Env:\AWS_PROFILE, Env:\AWS_ACCESS_KEY_ID, Env:\AWS_SECRET_ACCESS_KEY -ErrorAction SilentlyContinue
$r = & node services/replication/dist/verify-replicas.js 2>&1
$code = $LASTEXITCODE
$r | ForEach-Object { Say "  $_" }
Remove-Item Env:\AUDITOR_DATABASE_URL -ErrorAction SilentlyContinue
$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved to docs\track4\gcp-p27-verify.txt" -ForegroundColor Green
if ($code -ne 0) { exit 1 }
