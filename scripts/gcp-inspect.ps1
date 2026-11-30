# =============================================================================
# Secure Upload Gateway - READ-ONLY inspection of an existing Google Cloud project before any
# SUG resource is added to it. Nothing is created, changed, enabled or disabled.
#
# Usage (project root, PowerShell, after `gcloud auth login`):
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-inspect.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-inspect.ps1 -Project rolebasedauth0705
#
# Every command passes --project explicitly, so your gcloud default project is NOT changed.
# Personal e-mail addresses are masked in the saved file (service-account addresses are kept,
# because they are resource names, not personal data).
# Output: docs\track4\gcp-inspect-<project>.txt
# =============================================================================
param([string]$Project = 'rolebasedauth0705')
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Out = Join-Path $Root "docs\track4\gcp-inspect-$Project.txt"
$lines = New-Object System.Collections.Generic.List[string]
function Mask([string]$s) {
  if (-not $s) { return $s }
  return [regex]::Replace($s, '([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)@([A-Za-z0-9.-]+)', {
    param($m) if ($m.Groups[3].Value -match 'gserviceaccount\.com$|iam\.gserviceaccount') { $m.Value } else { $m.Groups[1].Value + '***@' + $m.Groups[3].Value } })
}
function Say([string]$s) { $m = Mask $s; Write-Host $m; $lines.Add($m) }
$Sdk = Join-Path $env:LOCALAPPDATA 'Google\Cloud SDK\google-cloud-sdk'
$Gcloud = if (Get-Command gcloud -ErrorAction SilentlyContinue) { 'gcloud' } else { '"' + (Join-Path $Sdk 'bin\gcloud.cmd') + '"' }
if (-not $env:CLOUDSDK_PYTHON) {
  $env:CLOUDSDK_PYTHON = [Environment]::GetEnvironmentVariable('CLOUDSDK_PYTHON', 'User')
  if (-not $env:CLOUDSDK_PYTHON) { $env:CLOUDSDK_PYTHON = Join-Path $Sdk 'platform\bundledpython\python.exe' }
}
function G([string]$a) { $o = cmd /c "call $Gcloud $a 2>&1"; return @{ ok = ($LASTEXITCODE -eq 0); text = ($o | Out-String).TrimEnd() } }
function Show([string]$title, [string]$a, [int]$max = 200) {
  Say "== $title =="
  $r = G $a
  if (-not $r.ok) { Say ('  cannot read: ' + ((($r.text -split "`n") | Where-Object { $_ -match 'ERROR|denied|PERMISSION|not enabled|has not been used' } | Select-Object -First 2) -join ' | ')); if (-not ($r.text -match 'ERROR')) { Say ('  ' + (($r.text -split "`n") | Select-Object -Last 1)) } }
  elseif (-not $r.text) { Say '  (none)' }
  else { $r.text -split "`n" | Select-Object -First $max | ForEach-Object { Say "  $_" } }
  Say ''
  return $r
}

Say "Secure Upload Gateway - read-only inspection of Google Cloud project '$Project' on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
Say ''
$acct = (G 'auth list --filter=status:ACTIVE --format=value(account)').text
Say "Signed in as: $acct"
Say "gcloud default project (unchanged): $((G 'config get-value project').text)"
Say ''
[void](Show '1. Project' "projects describe $Project --format=value(projectId,name,projectNumber,lifecycleState,parent.type,parent.id,createTime)")
$bill = Show '2. Billing link' "billing projects describe $Project --format=value(billingEnabled,billingAccountName)"
$baId = $null
$ba = (($bill.text -split "`t") | Where-Object { $_ -match 'billingAccounts/' } | Select-Object -First 1)
if ($ba) {
  $baId = ($ba.Trim() -replace '^billingAccounts/', '')
  [void](Show '2a. That billing account' "billing accounts describe $baId --format=value(displayName,open,masterBillingAccount)")
}
[void](Show '3. My roles on the project' "projects get-iam-policy $Project --flatten=bindings[].members --filter=bindings.members:user:$acct --format=value(bindings.role)")
[void](Show '4. Whole project IAM policy (role <tab> member)' "projects get-iam-policy $Project --flatten=bindings[].members --format=value(bindings.role,bindings.members)")
$apis = Show '5. Enabled APIs' "services list --enabled --project=$Project --format=value(config.name)"
$on = @(); if ($apis.ok) { $on = $apis.text -split "`n" | ForEach-Object { $_.Trim() } }
# A gcloud command against a disabled API offers to enable it. To stay strictly read-only, each
# section below runs only when its API is already enabled.
function Gated([string]$api, [string]$title, [string]$a, [int]$max = 200) {
  if ($on -contains $api) { [void](Show $title $a $max) } else { Say "== $title =="; Say "  skipped: $api is not enabled (not enabling it - read-only)"; Say '' }
}
Gated 'storage.googleapis.com' '6. Cloud Storage buckets' "storage buckets list --project=$Project --format=value(name,location,storageClass,iamConfiguration.uniformBucketLevelAccess.enabled,iamConfiguration.publicAccessPrevention)"
Gated 'iam.googleapis.com' '7. Service accounts' "iam service-accounts list --project=$Project --format=value(email,displayName,disabled)"
Gated 'iam.googleapis.com' '8. Workload identity pools' "iam workload-identity-pools list --location=global --project=$Project --format=value(name,state)"
Gated 'run.googleapis.com' '9. Cloud Run services (other workloads)' "run services list --project=$Project --format=value(metadata.name,region)" 50
Gated 'cloudfunctions.googleapis.com' '10. Cloud Functions (other workloads)' "functions list --project=$Project --format=value(name,state)" 50
Gated 'compute.googleapis.com' '11. Compute instances (other workloads)' "compute instances list --project=$Project --format=value(name,zone,status)" 50
Gated 'firestore.googleapis.com' '12. Firestore databases (other workloads)' "firestore databases list --project=$Project --format=value(name,locationId,type)" 20
if ($baId) { Gated 'billingbudgets.googleapis.com' '13. Budgets on the linked billing account' "billing budgets list --billing-account=$baId --format=value(displayName,amount.specifiedAmount.units,amount.specifiedAmount.currencyCode)" }
Say 'Read-only inspection finished. Nothing was created, changed, enabled or disabled.'
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
$lines | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved to docs\track4\gcp-inspect-$Project.txt" -ForegroundColor Green
