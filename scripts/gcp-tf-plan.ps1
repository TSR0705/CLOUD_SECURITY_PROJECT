# =============================================================================
# Secure Upload Gateway - Track 4 (P26): terraform init + validate + plan for Google Cloud
#
# Usage (project root, PowerShell, after `gcloud auth login` and `aws login`):
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-tf-plan.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-tf-plan.ps1 -Project rolebasedauth0705
#
# Creates NOTHING. Writes infrastructure\gcp\terraform.tfvars (gitignored) on first run from the
# AWS bucket suffix and AWS account ID, then saves a masked, readable plan to
# docs\track4\gcp-p26-plan.txt. Terraform authenticates with a short-lived gcloud access token
# held only in this process's environment (never printed or saved); no key file is created.
# Apply only after the plan is reviewed: scripts\gcp-tf-apply.ps1
# =============================================================================
param([string]$Project = 'rolebasedauth0705')
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Tf = Join-Path $Root 'infrastructure\gcp'
$Out = Join-Path $Root 'docs\track4\gcp-p26-plan.txt'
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
if (-not $env:CLOUDSDK_PYTHON) {
  $env:CLOUDSDK_PYTHON = [Environment]::GetEnvironmentVariable('CLOUDSDK_PYTHON', 'User')
  if (-not $env:CLOUDSDK_PYTHON) { $env:CLOUDSDK_PYTHON = Join-Path $Sdk 'platform\bundledpython\python.exe' }
}
function G([string]$a) { $o = cmd /c "call $Gcloud $a 2>&1"; return @{ ok = ($LASTEXITCODE -eq 0); text = ($o | Out-String).Trim() } }

Write-Host "`n==== 1/4  Checks ====" -ForegroundColor Cyan
if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
  $tfDir = Join-Path $env:LOCALAPPDATA 'Programs\terraform'
  if (Test-Path (Join-Path $tfDir 'terraform.exe')) { $env:Path = "$env:Path;$tfDir" } else { Stop-With 'terraform not found - run scripts\install-terraform.ps1 first.' }
}
& terraform version
$bill = G "billing projects describe $Project --format=value(billingEnabled)"
if ($bill.text -notmatch 'True') { Stop-With "Billing is not enabled on $Project (got: $(Mask $bill.text)). Storage buckets need billing; stop here." }
$tok = G 'auth print-access-token'
if (-not $tok.ok -or $tok.text -notmatch '^ya29\.') { Stop-With 'Not signed in to gcloud - run: gcloud auth login' }
$env:GOOGLE_OAUTH_ACCESS_TOKEN = $tok.text   # process-only, about 1 hour, never written anywhere
$acct = ((cmd /c 'aws sts get-caller-identity --query Account --output text 2>&1') | Out-String).Trim()
if ($acct -notmatch '^\d{12}$') { Stop-With 'AWS sign-in expired - run: aws login' }
$vars = Join-Path $Tf 'terraform.tfvars'
if (-not (Test-Path $vars)) {
  $awsEnv = @{}; Get-Content (Join-Path $Root 'secrets\aws\aws.env') | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $awsEnv[$Matches[1]] = $Matches[2] } }
  $suffix = ($awsEnv.S3_CLEAN_BUCKET -split '-')[-1]
  if ($suffix -notmatch '^[a-z0-9]{6,12}$') { Stop-With 'Cannot read the AWS bucket suffix from secrets\aws\aws.env' }
  "project_id     = `"$Project`"`nname_suffix    = `"$suffix`"`naws_account_id = `"$acct`"`n" | Set-Content -Path $vars -Encoding ascii
  Write-Host "Wrote infrastructure\gcp\terraform.tfvars (gitignored): project $Project, suffix $suffix"
} elseif (-not (Select-String -Path $vars -SimpleMatch "`"$Project`"" -Quiet)) {
  Stop-With "infrastructure\gcp\terraform.tfvars names a different project than $Project - check it."
}

Write-Host "`n==== 2/4  terraform init + validate ====" -ForegroundColor Cyan
$env:TF_PLUGIN_CACHE_DIR = Join-Path $env:LOCALAPPDATA 'terraform-plugin-cache'
New-Item -ItemType Directory -Force -Path $env:TF_PLUGIN_CACHE_DIR | Out-Null
$initOk = $false
for ($i = 1; $i -le 4 -and -not $initOk; $i++) {
  if ($i -gt 1) { Write-Host "Download interrupted - retrying ($i of 4) in 15 seconds..." -ForegroundColor Yellow; Start-Sleep -Seconds 15 }
  & terraform "-chdir=$Tf" init -input=false
  $initOk = ($LASTEXITCODE -eq 0)
}
if (-not $initOk) { Stop-With 'terraform init failed 4 times. Send this output to Claude.' }
& terraform "-chdir=$Tf" validate
if ($LASTEXITCODE -ne 0) { Stop-With 'terraform validate failed' }

Write-Host "`n==== 3/4  terraform plan (nothing is created) ====" -ForegroundColor Cyan
& terraform "-chdir=$Tf" plan -input=false "-out=$PlanFile"
if ($LASTEXITCODE -ne 0) { Stop-With 'terraform plan failed - send this output to Claude.' }

Write-Host "`n==== 4/4  Save the plan ====" -ForegroundColor Cyan
$show = & terraform "-chdir=$Tf" show -no-color $PlanFile
$destroys = @($show | Where-Object { $_ -match 'will be destroyed|must be replaced' })
$header = @("Secure Upload Gateway - GCP P26 terraform plan (not applied) on $env:COMPUTERNAME",
  "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')   Project: $Project", '')
($header + ($show | ForEach-Object { Mask $_ })) | Set-Content -Path $Out -Encoding utf8
$summary = $show | Where-Object { $_ -match '^Plan:|^No changes' } | Select-Object -First 1
Write-Host "`n$summary" -ForegroundColor Yellow
if ($destroys.Count -gt 0) { Write-Host 'WARNING: this plan destroys or replaces something. Do NOT apply; send the plan to Claude.' -ForegroundColor Red }
Write-Host "`nSaved to docs\track4\gcp-p26-plan.txt. Nothing has been created yet." -ForegroundColor Green
