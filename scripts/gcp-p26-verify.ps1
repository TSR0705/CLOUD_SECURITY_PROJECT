# =============================================================================
# Secure Upload Gateway - Track 4 (P26): verify the REAL Google Cloud setup after gcp-tf-apply.ps1
#
# Usage (project root, PowerShell, after `gcloud auth login`; Docker not needed):
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-p26-verify.ps1
#
# Part A - identity checks W1-W8 with the real AWS roles and Workload Identity Federation
#          (services\replication\src\verify-wif.ts): write-once, create-only replicator,
#          read-only auditor, outsider role refused, no cross-impersonation.
# Part B - the GcsProvider contract tests against the real scratch bucket sug-ci-<suffix>
#          (random keys, auto-deleted after one day), authenticated with a short-lived gcloud
#          access token held only in this process.
# Writes small test objects only; deletes nothing. Output: docs\track4\gcp-p26-verify.txt
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Out = Join-Path $Root 'docs\track4\gcp-p26-verify.txt'
function Mask([string]$s) {
  if (-not $s) { return $s }
  $s = $s -replace 'ya29\.[\w.-]+', '<token>'
  $s = $s -replace '\b\d{8}(\d{4})\b', '********$1'
  return [regex]::Replace($s, '([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)@([A-Za-z0-9.-]+)', {
    param($m) if ($m.Groups[3].Value -match 'gserviceaccount\.com$') { $m.Value } else { $m.Groups[1].Value + '***@' + $m.Groups[3].Value } })
}
$log = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $m = Mask $s; Write-Host $m; $log.Add($m) }
function Stop-With([string]$msg) { Say $msg; $log | Set-Content -Path $Out -Encoding utf8; exit 1 }
$Sdk = Join-Path $env:LOCALAPPDATA 'Google\Cloud SDK\google-cloud-sdk'
$Gcloud = if (Get-Command gcloud -ErrorAction SilentlyContinue) { 'gcloud' } else { '"' + (Join-Path $Sdk 'bin\gcloud.cmd') + '"' }
if (-not $env:CLOUDSDK_PYTHON) { $env:CLOUDSDK_PYTHON = Join-Path $Sdk 'platform\bundledpython\python.exe' }

Say "Secure Upload Gateway - P26 Google Cloud verification on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
$gFile = Join-Path $Root 'secrets\gcp\gcp.env'
$aFile = Join-Path $Root 'secrets\aws\aws.env'
if (-not (Test-Path $gFile)) { Stop-With 'secrets\gcp\gcp.env is missing - run scripts\gcp-tf-apply.ps1 first.' }
foreach ($f in 'replicator', 'auditor', 'api') {
  if (-not (Test-Path (Join-Path $Root "secrets\aws\$f.credentials"))) { Stop-With "secrets\aws\$f.credentials is missing - apply the AWS P26 plan, then run scripts\aws-p25-keys.ps1." }
}
foreach ($file in $gFile, $aFile) {
  Get-Content $file | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { Set-Item -Path "Env:$($Matches[1])" -Value $Matches[2] } }
}
$env:SUG_AWS_SECRETS_DIR = Join-Path $Root 'secrets\aws'
Remove-Item Env:\AWS_PROFILE, Env:\AWS_ACCESS_KEY_ID, Env:\AWS_SECRET_ACCESS_KEY, Env:\GCS_ENDPOINT -ErrorAction SilentlyContinue
Say "Project $env:GCP_PROJECT_ID   replica gs://$env:GCS_REPLICA_BUCKET   scratch gs://$env:GCS_CONTRACT_TEST_BUCKET"
Say ''

Say '== Build =='
& corepack pnpm exec tsc -b
if ($LASTEXITCODE -ne 0) { Stop-With 'tsc -b failed' }

Say ''
Say '== Part A: identity checks with the real AWS roles + Workload Identity Federation =='
$a = & node services/replication/dist/verify-wif.js 2>&1
$aCode = $LASTEXITCODE
$a | ForEach-Object { Say "  $_" }

Say ''
Say '== Part B: GcsProvider contract tests on the REAL scratch bucket =='
$codeB = 1
if ($env:GCS_CONTRACT_TEST_BUCKET) {
  $tok = ((cmd /c "call $Gcloud auth print-access-token 2>&1") | Out-String).Trim()
  if ($tok -notmatch '^ya29\.') { Say '  skipped: not signed in to gcloud (gcloud auth login)' }
  else {
    $env:SUG_GCS_ACCESS_TOKEN = $tok
    $env:SUG_GCS_REAL_BUCKET = $env:GCS_CONTRACT_TEST_BUCKET
    $b = & corepack pnpm exec vitest run tests/integration/storage/gcs-provider.test.ts 2>&1
    $codeB = $LASTEXITCODE
    Remove-Item Env:\SUG_GCS_ACCESS_TOKEN, Env:\SUG_GCS_REAL_BUCKET -ErrorAction SilentlyContinue
    $b | Where-Object { $_ -match 'GCS-P\d|Test Files|Tests |FAIL|Error' } | ForEach-Object { Say "  $_" }
  }
} else { Say '  skipped: no scratch bucket (enable_contract_test_bucket = false)' }

Say ''
Say ("Result: Part A " + $(if ($aCode -eq 0) { 'PASS' } else { 'FAIL' }) + ", Part B " + $(if ($codeB -eq 0) { 'PASS' } else { 'FAIL / not run' }))
$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved to docs\track4\gcp-p26-verify.txt" -ForegroundColor Green
if ($aCode -ne 0 -or $codeB -ne 0) { exit 1 }
