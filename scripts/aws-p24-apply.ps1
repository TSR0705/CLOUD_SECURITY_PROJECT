# =============================================================================
# Secure Upload Gateway - P24 apply: create the reviewed budgets and cost-anomaly alert
#
# Usage (project root, PowerShell, after scripts\aws-p24-plan.ps1 has been reviewed):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-p24-apply.ps1
#
# Applies exactly the saved plan infrastructure\aws\p24.tfplan (nothing else), then reads the
# results back from AWS (read-only) and saves the evidence, with e-mail addresses and the account
# ID masked, to docs\track4\p24-apply.txt.
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Tf = Join-Path $Root 'infrastructure\aws'
$Out = Join-Path $Root 'docs\track4\p24-apply.txt'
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
if (-not (Test-Path (Join-Path $Tf 'p24.tfplan'))) { Stop-With 'No saved plan - run scripts\aws-p24-plan.ps1 first.' }

$log = New-Object System.Collections.Generic.List[string]
$log.Add("Secure Upload Gateway - P24 apply on $env:COMPUTERNAME")
$log.Add("Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')")
$log.Add('')

Write-Host "`n==== 1/2  terraform apply p24.tfplan ====" -ForegroundColor Cyan
$applyOut = & terraform "-chdir=$Tf" apply -input=false -no-color p24.tfplan 2>&1
$code = $LASTEXITCODE
$applyOut | ForEach-Object { $line = Mask ([string]$_); Write-Host $line; $log.Add($line) }
if ($code -ne 0) { $log | Set-Content -Path $Out -Encoding utf8; Stop-With 'terraform apply failed - send this output to Claude.' }
Remove-Item (Join-Path $Tf 'p24.tfplan') -ErrorAction SilentlyContinue

Write-Host "`n==== 2/2  Read back from AWS (read-only) ====" -ForegroundColor Cyan
$log.Add(''); $log.Add('== Read back from AWS ==')
$acct = ((cmd /c 'aws sts get-caller-identity --query Account --output text') | Out-String).Trim()
$b = cmd /c "aws budgets describe-budgets --account-id $acct --query Budgets[].[BudgetName,BudgetLimit.Amount,BudgetLimit.Unit,TimeUnit,CostTypes.IncludeCredit] --output text 2>&1"
$log.Add('Budgets (name, limit, unit, period, includes credits):')
$b | ForEach-Object { $line = '  ' + (Mask ([string]$_)); Write-Host $line; $log.Add($line) }
$m = cmd /c 'aws ce get-anomaly-monitors --region us-east-1 --query AnomalyMonitors[].[MonitorName,MonitorType,MonitorDimension] --output text 2>&1'
$log.Add('Cost Anomaly Detection monitors (name, type, dimension):')
$m | ForEach-Object { $line = '  ' + (Mask ([string]$_)); Write-Host $line; $log.Add($line) }
$s = cmd /c 'aws ce get-anomaly-subscriptions --region us-east-1 --query AnomalySubscriptions[].[SubscriptionName,Frequency] --output text 2>&1'
$log.Add('Anomaly alert subscriptions (name, frequency):')
$s | ForEach-Object { $line = '  ' + (Mask ([string]$_)); Write-Host $line; $log.Add($line) }

$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved the evidence to docs\track4\p24-apply.txt" -ForegroundColor Green
