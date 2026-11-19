# =============================================================================
# Secure Upload Gateway - Track 4: apply exactly the reviewed plan of one phase
#
# Usage (project root, PowerShell, after scripts\aws-tf-plan.ps1 -Name <name> has been reviewed):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-tf-apply.ps1 -Name p25
#
# Applies infrastructure\aws\<name>.tfplan (nothing else), then saves terraform output, with
# e-mail addresses and the account ID masked, to docs\track4\<name>-apply.txt.
# =============================================================================
param([Parameter(Mandatory = $true)][ValidatePattern('^p\d\d$')][string]$Name)
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Tf = Join-Path $Root 'infrastructure\aws'
$Out = Join-Path $Root "docs\track4\$Name-apply.txt"
$PlanFile = "$Name.tfplan"
function Mask([string]$s) {
  if (-not $s) { return $s }
  $s = $s -replace '\b\d{8}(\d{4})\b', '********$1'
  return ($s -replace '([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+)', '$1***@$2')
}
function Stop-With([string]$msg) { Write-Host $msg -ForegroundColor Red; exit 1 }
if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
  $tfDir = Join-Path $env:LOCALAPPDATA 'Programs\terraform'
  if (Test-Path (Join-Path $tfDir 'terraform.exe')) { $env:Path = "$env:Path;$tfDir" } else { Stop-With 'terraform not found' }
}
if (-not (Test-Path (Join-Path $Tf $PlanFile))) { Stop-With "No saved plan - run scripts\aws-tf-plan.ps1 -Name $Name first." }

$log = New-Object System.Collections.Generic.List[string]
$log.Add("Secure Upload Gateway - $Name apply on $env:COMPUTERNAME")
$log.Add("Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')")
$log.Add('')

Write-Host "`n==== 1/2  terraform apply $PlanFile ====" -ForegroundColor Cyan
$applyOut = & terraform "-chdir=$Tf" apply -input=false -no-color $PlanFile 2>&1
$code = $LASTEXITCODE
$applyOut | ForEach-Object { $line = Mask ([string]$_); Write-Host $line; $log.Add($line) }
if ($code -ne 0) { $log | Set-Content -Path $Out -Encoding utf8; Stop-With 'terraform apply failed - send this output to Claude.' }
Remove-Item (Join-Path $Tf $PlanFile) -ErrorAction SilentlyContinue

Write-Host "`n==== 2/2  terraform output ====" -ForegroundColor Cyan
$log.Add(''); $log.Add('== terraform output ==')
$o = & terraform "-chdir=$Tf" output -no-color 2>&1
$o | ForEach-Object { $line = Mask ([string]$_); Write-Host $line; $log.Add($line) }

$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved the evidence to docs\track4\$Name-apply.txt" -ForegroundColor Green
