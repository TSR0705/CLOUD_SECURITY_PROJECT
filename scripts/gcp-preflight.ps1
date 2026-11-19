# =============================================================================
# Secure Upload Gateway - Track 4 (P26) Google Cloud pre-flight check (READ-ONLY, no cost)
#
# Usage (any folder; run from the project root to save the file in docs\track4):
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-preflight.ps1
#
# Lists what the signed-in Google account can see: projects, billing accounts and whether each
# project has billing enabled. Nothing is created or changed. E-mail addresses are masked in the
# saved file. Output: docs\track4\gcp-preflight.txt
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Out = Join-Path $Root 'docs\track4\gcp-preflight.txt'
$lines = New-Object System.Collections.Generic.List[string]
function Mask([string]$s) { if ($s) { return ($s -replace '([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+)', '$1***@$2') } else { return $s } }
function Say([string]$s) { $m = Mask $s; Write-Host $m; $lines.Add($m) }
# Find gcloud even in a PowerShell window opened before the install (PATH not refreshed yet).
$Sdk = Join-Path $env:LOCALAPPDATA 'Google\Cloud SDK\google-cloud-sdk'
$Gcloud = if (Get-Command gcloud -ErrorAction SilentlyContinue) { 'gcloud' } else { '"' + (Join-Path $Sdk 'bin\gcloud.cmd') + '"' }
if (-not $env:CLOUDSDK_PYTHON) {
  $env:CLOUDSDK_PYTHON = [Environment]::GetEnvironmentVariable('CLOUDSDK_PYTHON', 'User')
  if (-not $env:CLOUDSDK_PYTHON) { $env:CLOUDSDK_PYTHON = Join-Path $Sdk 'platform\bundledpython\python.exe' }
}
# "call" first, so cmd keeps the quotes around a path that contains spaces.
function G([string]$a) { $o = cmd /c "call $Gcloud $a 2>&1"; return @{ ok = ($LASTEXITCODE -eq 0); text = ($o | Out-String).TrimEnd() } }

Say "Secure Upload Gateway - Google Cloud pre-flight (read-only) on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
Say ''
Say '== 1. gcloud =='
$r = G 'version'; ($r.text -split "`n" | Select-Object -First 2) | ForEach-Object { Say "  $_" }
$r = G 'info --format=value(basic.python_location)'; Say "  Python: $($r.text)"
$r = G 'auth list --filter=status:ACTIVE --format=value(account)'; Say "  Signed in as: $($r.text)"
Say ''
Say '== 2. Projects visible to this account =='
$r = G 'projects list --format=value(projectId,name,lifecycleState)'
if (-not $r.ok) { Say "  cannot list projects: $($r.text)" }
elseif (-not $r.text) { Say '  none' }
else { $r.text -split "`n" | ForEach-Object { Say "  $_" } }
$projects = @(); if ($r.ok -and $r.text) { $projects = $r.text -split "`n" | ForEach-Object { ($_ -split "`t")[0].Trim() } | Where-Object { $_ } }
Say ''
Say '== 3. Billing accounts =='
$b = G 'billing accounts list --format=value(name,displayName,open)'
if (-not $b.ok) { Say "  cannot list billing accounts: $($b.text)" }
elseif (-not $b.text) { Say '  none - a billing account (with a payment method) is needed before any bucket can be created' }
else { $b.text -split "`n" | ForEach-Object { Say "  $_" } }
Say ''
Say '== 4. Billing enabled per project =='
if (-not $projects) { Say '  (no projects)' }
foreach ($p in $projects) {
  $x = G "billing projects describe $p --format=value(billingEnabled,billingAccountName)"
  Say ("  {0}: {1}" -f $p, $(if ($x.ok) { $x.text } else { 'cannot read: ' + ($x.text -split "`n")[0] }))
}
Say ''
Say 'Read-only check finished. Nothing was created or changed.'
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
$lines | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved to docs\track4\gcp-preflight.txt" -ForegroundColor Green
