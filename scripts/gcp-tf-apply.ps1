# =============================================================================
# Secure Upload Gateway - Track 4 (P26): apply exactly the reviewed Google Cloud plan
#
# Usage (project root, PowerShell, after scripts\gcp-tf-plan.ps1 has been reviewed):
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-tf-apply.ps1
#
# Applies infrastructure\gcp\gcp-p26.tfplan and nothing else. Refuses a plan that destroys or
# replaces anything. Saves masked output to docs\track4\gcp-p26-apply.txt and the non-secret
# identifiers the replication worker needs to secrets\gcp\gcp.env (gitignored).
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Tf = Join-Path $Root 'infrastructure\gcp'
$Out = Join-Path $Root 'docs\track4\gcp-p26-apply.txt'
$PlanFile = 'gcp-p26.tfplan'
function Mask([string]$s) {
  if (-not $s) { return $s }
  $s = $s -replace '\b\d{8}(\d{4})\b', '********$1'
  return [regex]::Replace($s, '([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)@([A-Za-z0-9.-]+)', {
    param($m) if ($m.Groups[3].Value -match 'gserviceaccount\.com$') { $m.Value } else { $m.Groups[1].Value + '***@' + $m.Groups[3].Value } })
}
function Stop-With([string]$msg) { Write-Host $msg -ForegroundColor Red; exit 1 }
$Sdk = Join-Path $env:LOCALAPPDATA 'Google\Cloud SDK\google-cloud-sdk'
$Gcloud = if (Get-Command gcloud -ErrorAction SilentlyContinue) { 'gcloud' } else { '"' + (Join-Path $Sdk 'bin\gcloud.cmd') + '"' }
if (-not $env:CLOUDSDK_PYTHON) { $env:CLOUDSDK_PYTHON = Join-Path $Sdk 'platform\bundledpython\python.exe' }
if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
  $tfDir = Join-Path $env:LOCALAPPDATA 'Programs\terraform'
  if (Test-Path (Join-Path $tfDir 'terraform.exe')) { $env:Path = "$env:Path;$tfDir" } else { Stop-With 'terraform not found' }
}
if (-not (Test-Path (Join-Path $Tf $PlanFile))) { Stop-With 'No saved plan - run scripts\gcp-tf-plan.ps1 first.' }
$show = & terraform "-chdir=$Tf" show -no-color $PlanFile
if (@($show | Where-Object { $_ -match 'will be destroyed|must be replaced' }).Count -gt 0) { Stop-With 'The saved plan destroys or replaces something - refusing to apply.' }
$tok = ((cmd /c "call $Gcloud auth print-access-token 2>&1") | Out-String).Trim()
if ($tok -notmatch '^ya29\.') { Stop-With 'Not signed in to gcloud - run: gcloud auth login' }
$env:GOOGLE_OAUTH_ACCESS_TOKEN = $tok

$log = New-Object System.Collections.Generic.List[string]
$log.Add("Secure Upload Gateway - GCP P26 apply on $env:COMPUTERNAME"); $log.Add("Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"); $log.Add('')
Write-Host "`n==== 1/2  terraform apply $PlanFile ====" -ForegroundColor Cyan
$applyOut = & terraform "-chdir=$Tf" apply -input=false -no-color $PlanFile 2>&1
$code = $LASTEXITCODE
$applyOut | ForEach-Object { $line = Mask ([string]$_); Write-Host $line; $log.Add($line) }
if ($code -ne 0) { $log | Set-Content -Path $Out -Encoding utf8; Stop-With 'terraform apply failed - send this output to Claude.' }
Remove-Item (Join-Path $Tf $PlanFile) -ErrorAction SilentlyContinue

Write-Host "`n==== 2/2  terraform output ====" -ForegroundColor Cyan
$log.Add(''); $log.Add('== terraform output ==')
$json = (& terraform "-chdir=$Tf" output -json) | Out-String
$o = $json | ConvertFrom-Json
foreach ($p in $o.PSObject.Properties) { $line = Mask ("{0} = {1}" -f $p.Name, $p.Value.value); Write-Host $line; $log.Add($line) }
$GDir = Join-Path $Root 'secrets\gcp'
New-Item -ItemType Directory -Force -Path $GDir | Out-Null
@(
  "GCP_PROJECT_ID=$($o.project_id.value)",
  "GCP_PROJECT_NUMBER=$($o.project_number.value)",
  "GCS_REPLICA_BUCKET=$($o.replica_bucket.value)",
  "GCS_CONTRACT_TEST_BUCKET=$($o.contract_test_bucket.value)",
  "GCP_SERVICE_ACCOUNT=$($o.replicator_service_account.value)",
  "GCP_AUDITOR_SERVICE_ACCOUNT=$($o.replica_auditor_service_account.value)",
  "GCP_WIF_POOL_ID=$($o.wif_pool_id.value)",
  "GCP_WIF_PROVIDER_ID=$($o.wif_provider_id.value)"
) | Set-Content -Path (Join-Path $GDir 'gcp.env') -Encoding ascii
$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved docs\track4\gcp-p26-apply.txt and secrets\gcp\gcp.env (identifiers only, no secrets)." -ForegroundColor Green
