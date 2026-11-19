# =============================================================================
# Secure Upload Gateway - Track 4: terraform init + validate + plan for one phase
#
# Usage (project root, PowerShell, after 'aws login'):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-tf-plan.ps1 -Name p25
#
# This script does NOT create anything: 'terraform plan' only shows what would be created.
# It saves a readable copy of the plan, with e-mail addresses and the account ID masked, to
# docs\track4\<name>-plan.txt. Apply only after the plan has been reviewed:
#   powershell -ExecutionPolicy Bypass -File scripts\aws-tf-apply.ps1 -Name <name>
# =============================================================================
param([Parameter(Mandatory = $true)][ValidatePattern('^p\d\d$')][string]$Name)
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Tf = Join-Path $Root 'infrastructure\aws'
$OutDir = Join-Path $Root 'docs\track4'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Out = Join-Path $OutDir "$Name-plan.txt"
$PlanFile = "$Name.tfplan"
function Mask([string]$s) {
  if (-not $s) { return $s }
  $s = $s -replace '\b\d{8}(\d{4})\b', '********$1'
  return ($s -replace '([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+)', '$1***@$2')
}
function Stop-With([string]$msg) { Write-Host $msg -ForegroundColor Red; exit 1 }

Write-Host "`n==== 1/4  Checks ====" -ForegroundColor Cyan
# Use terraform from PATH, or from where scripts\install-terraform.ps1 put it (a PowerShell window
# opened before the install does not see the new PATH yet).
if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
  $tfDir = Join-Path $env:LOCALAPPDATA 'Programs\terraform'
  if (Test-Path (Join-Path $tfDir 'terraform.exe')) { $env:Path = "$env:Path;$tfDir" }
  else { Stop-With 'terraform not found - run scripts\install-terraform.ps1 first.' }
}
& terraform version
$id = cmd /c 'aws sts get-caller-identity --output json 2>&1'
if ($LASTEXITCODE -ne 0) { Stop-With 'Not signed in to AWS - run: aws login' }
if (-not (Test-Path (Join-Path $Tf 'terraform.tfvars'))) {
  Stop-With "infrastructure\aws\terraform.tfvars is missing. Copy terraform.tfvars.example to terraform.tfvars and put your e-mail address in it."
}
if (Select-String -Path (Join-Path $Tf 'terraform.tfvars') -SimpleMatch 'example.com' -Quiet) {
  Stop-With "infrastructure\aws\terraform.tfvars still has the example address (your.name@example.com). Open it in Notepad, put your real e-mail address, and SAVE (Ctrl+S)."
}

Write-Host "`n==== 2/4  Existing Cost Anomaly Detection monitors (read-only) ====" -ForegroundColor Cyan
$extra = @()
$m = cmd /c 'aws ce get-anomaly-monitors --region us-east-1 --output json 2>&1'
if ($LASTEXITCODE -ne 0) {
  Write-Host ('Cannot read anomaly monitors, so the monitor is skipped: ' + (Mask (($m | Out-String).Trim()))) -ForegroundColor Yellow
  $extra += '-var=enable_anomaly_monitor=false'
} else {
  $mons = (($m | Out-String) | ConvertFrom-Json).AnomalyMonitors
  $other = @($mons | Where-Object { $_.MonitorDimension -eq 'SERVICE' -and $_.MonitorName -ne 'sug-aws-services' })
  if ($other.Count -gt 0) {
    Write-Host "An AWS-services monitor already exists ($($other[0].MonitorName)); a member account may have only one, so ours is skipped." -ForegroundColor Yellow
    $extra += '-var=enable_anomaly_monitor=false'
  } else { Write-Host 'No AWS-services monitor yet - P24 will create sug-aws-services.' }
}

Write-Host "`n==== 3/4  terraform init + validate ====" -ForegroundColor Cyan
# The AWS provider is a large download; retry if the connection drops part-way.
# A shared plugin cache means a provider that finished downloading is never fetched again.
$env:TF_PLUGIN_CACHE_DIR = Join-Path $env:LOCALAPPDATA 'terraform-plugin-cache'
New-Item -ItemType Directory -Force -Path $env:TF_PLUGIN_CACHE_DIR | Out-Null
$initOk = $false
for ($i = 1; $i -le 4 -and -not $initOk; $i++) {
  if ($i -gt 1) { Write-Host "Download interrupted - retrying ($i of 4) in 15 seconds..." -ForegroundColor Yellow; Start-Sleep -Seconds 15 }
  & terraform "-chdir=$Tf" init -input=false
  $initOk = ($LASTEXITCODE -eq 0)
}
if (-not $initOk) { Stop-With 'terraform init failed 4 times - the network keeps dropping the provider download. Send this output to Claude.' }
& terraform "-chdir=$Tf" validate
if ($LASTEXITCODE -ne 0) { Stop-With 'terraform validate failed' }

Write-Host "`n==== 4/4  terraform plan (nothing is created) ====" -ForegroundColor Cyan
# Build the argument list explicitly: Windows PowerShell passes an empty splatted array to a
# native program as an empty-string argument, which terraform rejects.
$planArgs = @("-chdir=$Tf", 'plan', '-input=false', "-out=$PlanFile")
if ($extra.Count -gt 0) { $planArgs += $extra }
& terraform @planArgs
if ($LASTEXITCODE -ne 0) { Stop-With 'terraform plan failed' }
$show = & terraform "-chdir=$Tf" show -no-color $PlanFile
$header = @(
  "Secure Upload Gateway - $Name terraform plan (not applied) on $env:COMPUTERNAME",
  "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')",
  "Extra variables: $($extra -join ' ')",
  ''
)
($header + ($show | ForEach-Object { Mask $_ })) | Set-Content -Path $Out -Encoding utf8
$summary = $show | Where-Object { $_ -match '^Plan:|^No changes' } | Select-Object -First 1
Write-Host "`n$summary" -ForegroundColor Yellow
Write-Host "`nSaved the plan to docs\track4\$Name-plan.txt. Nothing has been created yet." -ForegroundColor Green
