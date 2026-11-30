# =============================================================================
# Secure Upload Gateway - show the journey of ONE uploaded file, step by step, from the database
# and from the real S3 buckets on AWS (read-only).
#
# Usage (project root, PowerShell, AWS mode running):
#   powershell -ExecutionPolicy Bypass -File scripts\show-file-journey.ps1                      # newest upload
#   powershell -ExecutionPolicy Bypass -File scripts\show-file-journey.ps1 -File clean-report.pdf
#   ... -Db sug                                                                                   # local mode
# =============================================================================
param([string]$File = '', [string]$Db = 'sug_aws')
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
function Q([string]$sql) { & docker exec sug-postgres psql -U sug_admin -d $Db -P pager=off -P footer=off -c $sql }
function V([string]$sql) { ((& docker exec sug-postgres psql -U sug_admin -d $Db -tA -c $sql) | Out-String).Trim() }
# (not called "H": that is a built-in PowerShell alias for Get-History)
function Show-Step([string]$t) { Write-Host "`n==== $t ====" -ForegroundColor Cyan }

$where = if ($File) { "WHERE display_filename = '" + $File.Replace("'", "''") + "'" } else { '' }
$fid = V "SELECT id FROM files $where ORDER BY created_at DESC LIMIT 1"
if (-not $fid) { Write-Host "No uploaded file found $(if ($File) { "named '$File' " })in database $Db." -ForegroundColor Red; exit 1 }
$fv = V "SELECT current_version_id FROM files WHERE id = '$fid'"

Show-Step "1. Upload session - the API checked the policy BEFORE accepting any byte"
Q "SELECT us.original_filename, us.declared_mime, us.declared_size, us.status, us.policy_version, us.created_at FROM upload_sessions us JOIN files f ON f.upload_session_id = us.id WHERE f.id = '$fid';"

Show-Step "2. Quarantine - bytes streamed into the S3 QUARANTINE bucket; server-computed SHA-256 + S3 version"
Q "SELECT fv.provider, fv.bucket, fv.object_key, fv.storage_version_id AS s3_version_id, fv.size_bytes, encode(fv.sha256_ingest,'hex') AS sha256 FROM file_versions fv WHERE fv.id = '$fv';"

Show-Step "3. Scan job - the scanner container claimed the job (PostgreSQL queue, FOR UPDATE SKIP LOCKED)"
Q "SELECT status, attempts, locked_by AS scanner, created_at, finished_at FROM scan_jobs WHERE file_version_id = '$fv' ORDER BY created_at;"

Show-Step "4. Findings - every check is bound to the exact S3 version it scanned"
Q "SELECT check_id, engine, outcome, reason_code, severity, left(scanned_storage_version_id,12) AS scanned_version FROM scan_results WHERE file_version_id = '$fv' ORDER BY check_id;"

Show-Step "5. Decision - deterministic rules R1-R7, bound to bucket + key + version + SHA-256 + size"
Q "SELECT decision, primary_reason, severity, risk_score, decided_by, left(bound_storage_version_id,12) AS bound_version, left(encode(bound_sha256,'hex'),16) AS bound_sha256, created_at FROM security_decisions WHERE file_version_id = '$fv' ORDER BY created_at;"

Show-Step "6. Promotion - only for ALLOW: re-download exact version, re-hash, AES-256-GCM, write to S3 CLEAN"
Q "SELECT pj.status, pj.outcome, pj.attempts, pj.finished_at FROM promotion_jobs pj JOIN security_decisions sd ON sd.id = pj.decision_id WHERE sd.file_version_id = '$fv';"
Q "SELECT zone, provider, bucket, object_key, storage_version_id AS version_id, size_bytes, enc_alg, left(encode(sha256_cipher,'hex'),16) AS sha256_ciphertext FROM cloud_objects WHERE file_version_id = '$fv' ORDER BY created_at;"

Show-Step "7. Final status of the file"
Q "SELECT display_filename, status, created_at FROM files WHERE id = '$fid';"

Show-Step "8. Hash-chained audit trail for this file"
Q "SELECT seq, occurred_at, actor_type, action, left(encode(event_hash,'hex'),12) AS event_hash FROM audit_events WHERE file_id = '$fid' OR file_version_id = '$fv' ORDER BY seq;"

# ---- the same objects, read from AWS S3 with the read-only auditor role ----------------------
$awsEnv = Join-Path $Root 'secrets\aws\aws.env'
if ($Db -eq 'sug_aws' -and (Test-Path $awsEnv)) {
  $a = @{}; Get-Content $awsEnv | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $a[$Matches[1]] = $Matches[2] } }
  $env:AWS_CONFIG_FILE = Join-Path $Root 'secrets\aws\config'
  $env:AWS_SHARED_CREDENTIALS_FILE = Join-Path $Root 'secrets\aws\auditor.credentials'
  Show-Step "9. Proof on AWS - the same objects in S3 ($($a.AWS_REGION)), read with the read-only sug-auditor role"
  $rows = V "SELECT 'quarantine|' || bucket || '|' || object_key || '|' || storage_version_id FROM file_versions WHERE id = '$fv' UNION ALL SELECT zone || '|' || bucket || '|' || object_key || '|' || storage_version_id FROM cloud_objects WHERE file_version_id = '$fv' AND provider = 'aws' AND zone <> 'quarantine'"
  foreach ($r in ($rows -split "`n")) {
    if (-not $r.Trim()) { continue }
    $z, $b, $k, $ver = $r.Trim() -split '\|'
    Write-Host "  [$z] s3://$b/$k" -ForegroundColor Yellow
    cmd /c "aws s3api head-object --bucket $b --key $k --version-id $ver --region $($a.AWS_REGION) --profile sug-auditor --query ""{VersionId:VersionId,Size:ContentLength,LastModified:LastModified,Encryption:ServerSideEncryption}"" --output table 2>&1"
  }
  Remove-Item Env:\AWS_CONFIG_FILE, Env:\AWS_SHARED_CREDENTIALS_FILE
}
Write-Host "`nRead-only: nothing was changed." -ForegroundColor Green
