# =============================================================================
# Secure Upload Gateway - P25 evidence: files uploaded through the dashboard in AWS mode
#
# Usage (project root, PowerShell, after uploading files with start-dashboard.ps1 -Aws):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-p25-evidence.ps1
#
# Read-only. Joins what the database recorded (sug_aws) with what is really in the S3 buckets,
# read through the read-only auditor role. Saves docs\track4\p25-pipeline-evidence.txt
# (account ID masked).
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Dir = Join-Path $Root 'secrets\aws'
$Out = Join-Path $Root 'docs\track4\p25-pipeline-evidence.txt'
$log = New-Object System.Collections.Generic.List[string]
function Mask([string]$s) { if ($s) { return ($s -replace '\b\d{8}(\d{4})\b', '********$1') } else { return $s } }
function Say([string]$s) { $m = Mask $s; Write-Host $m; $log.Add($m) }
$cfg = @{}
Get-Content (Join-Path $Dir 'aws.env') | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $cfg[$Matches[1]] = $Matches[2] } }
$Region = $cfg.AWS_REGION

Say "Secure Upload Gateway - P25 pipeline evidence on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')   Region: $Region   Database: sug_aws"
Say ''
Say '== 1. Decisions recorded by the gateway (database) =='
$sql = @"
SELECT f.display_filename AS file, f.status, d.decision, d.primary_reason AS reason,
       fv.bucket AS quarantine_bucket, left(fv.storage_version_id, 12) AS s3_version,
       left(encode(fv.sha256_ingest, 'hex'), 16) AS sha256_prefix,
       (SELECT co.bucket || ' v=' || left(co.storage_version_id, 12) FROM cloud_objects co
         WHERE co.file_version_id = fv.id AND co.zone = 'clean' LIMIT 1) AS clean_copy
FROM files f
JOIN file_versions fv ON fv.id = f.current_version_id
LEFT JOIN LATERAL (SELECT * FROM security_decisions sd WHERE sd.file_version_id = fv.id
                   ORDER BY sd.created_at DESC LIMIT 1) d ON true
ORDER BY f.created_at;
"@
$rows = & docker exec sug-postgres psql -U sug_admin -d sug_aws -P pager=off -c $sql 2>&1
$rows | ForEach-Object { Say ([string]$_) }
Say ''

$env:AWS_CONFIG_FILE = Join-Path $Dir 'config'
$env:AWS_SHARED_CREDENTIALS_FILE = Join-Path $Dir 'auditor.credentials'
Say '== 2. Objects actually in S3 (read with the read-only sug-auditor role) =='
foreach ($b in $cfg.S3_QUARANTINE_BUCKET, $cfg.S3_CLEAN_BUCKET, $cfg.S3_AUDIT_BUCKET) {
  Say "-- $b"
  $v = cmd /c "aws s3api list-object-versions --bucket $b --region $Region --profile sug-auditor --query Versions[].[Key,VersionId,Size,LastModified] --output text 2>&1"
  if (-not $v) { Say '   (empty)' }
  $v | ForEach-Object { Say ('   ' + [string]$_) }
}
Remove-Item Env:\AWS_CONFIG_FILE, Env:\AWS_SHARED_CREDENTIALS_FILE
Say ''
Say 'Read-only. Nothing was created or changed.'
$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved to docs\track4\p25-pipeline-evidence.txt" -ForegroundColor Green
