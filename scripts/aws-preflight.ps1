# =============================================================================
# Secure Upload Gateway - Track 4 AWS pre-flight check (READ-ONLY)
#
# Usage (project root, PowerShell):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-preflight.ps1
#
# Every command below only READS account information. Nothing is created, changed or deleted,
# so it costs nothing. The account ID is masked in the saved file (last 4 digits only), and no
# keys or secrets are printed. Output is saved to docs\track4\aws-preflight.txt.
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$OutDir = Join-Path $Root 'docs\track4'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Log = Join-Path $OutDir 'aws-preflight.txt'
$lines = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { Write-Host $s; $lines.Add($s) }
function Mask([string]$s) { if ($s) { return ($s -replace '\b\d{8}(\d{4})\b', '********$1') } else { return $s } }

Say "Secure Upload Gateway - AWS pre-flight (read-only) on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
Say ''

# 1. Tools
Say '== 1. Tools =='
$aws = Get-Command aws -ErrorAction SilentlyContinue
if ($aws) { Say ("aws CLI : " + (& aws --version 2>&1)) } else { Say 'aws CLI : NOT FOUND (install AWS CLI v2, then open a NEW PowerShell window)' }
$tf = Get-Command terraform -ErrorAction SilentlyContinue
if ($tf) { Say ("terraform: " + ((& terraform version 2>&1) | Select-Object -First 1)) } else { Say 'terraform: NOT FOUND' }
$tofu = Get-Command tofu -ErrorAction SilentlyContinue
if ($tofu) { Say ("tofu    : " + ((& tofu version 2>&1) | Select-Object -First 1)) }
$gc = Get-Command gcloud -ErrorAction SilentlyContinue
if ($gc) { Say 'gcloud  : found' } else { Say 'gcloud  : NOT FOUND (needed later for GCP, P26)' }
Say ''
if (-not $aws) { $lines | Set-Content -Path $Log -Encoding utf8; Write-Host "Saved to docs\track4\aws-preflight.txt"; exit 1 }

# 2. Who am I signed in as
Say '== 2. Identity (aws sts get-caller-identity) =='
$idRaw = & aws sts get-caller-identity --output json 2>&1
if ($LASTEXITCODE -ne 0) {
  Say ('NOT SIGNED IN: ' + (($idRaw | Out-String).Trim()))
  $lines | Set-Content -Path $Log -Encoding utf8; Write-Host "Saved to docs\track4\aws-preflight.txt"; exit 1
}
$id = ($idRaw | Out-String) | ConvertFrom-Json
$acct = [string]$id.Account
Say ("Account : " + (Mask $acct))
Say ("ARN     : " + (Mask ([string]$id.Arn)))
if ($id.Arn -match ':root$') { Say 'WARNING : signed in as the ROOT user. Track 4 should use an IAM admin user or SSO, not root.' }
Say ("Region  : " + ((& aws configure get region 2>$null) | Out-String).Trim())
Say ("Profile : " + $(if ($env:AWS_PROFILE) { $env:AWS_PROFILE } else { 'default' }))
Say ''

# 3. Account hygiene (P24)
Say '== 3. Account hygiene (aws iam get-account-summary) =='
$sumRaw = & aws iam get-account-summary --output json 2>&1
if ($LASTEXITCODE -eq 0) {
  $sum = (($sumRaw | Out-String) | ConvertFrom-Json).SummaryMap
  Say ("Root MFA enabled        : " + $(if ($sum.AccountMFAEnabled -eq 1) { 'YES' } else { 'NO  <-- enable MFA on the root user first' }))
  Say ("Root access keys present: " + $(if ($sum.AccountAccessKeysPresent -eq 1) { 'YES <-- delete root access keys' } else { 'no (good)' }))
  Say ("IAM users / roles       : $($sum.Users) / $($sum.Roles)")
} else { Say ('Cannot read IAM summary: ' + (($sumRaw | Out-String).Trim())) }
Say ''

# 4. Existing budgets and buckets (so Terraform does not clash)
Say '== 4. Budgets (aws budgets describe-budgets) =='
$bRaw = & aws budgets describe-budgets --account-id $acct --output json 2>&1
if ($LASTEXITCODE -eq 0) {
  $b = (($bRaw | Out-String) | ConvertFrom-Json).Budgets
  if ($b) { foreach ($x in $b) { Say ("  $($x.BudgetName): $($x.BudgetLimit.Amount) $($x.BudgetLimit.Unit) ($($x.TimeUnit))") } } else { Say '  none yet' }
} else { Say ('Cannot read budgets: ' + (Mask (($bRaw | Out-String).Trim()))) }
Say ''
Say '== 5. S3 buckets (aws s3api list-buckets) =='
$sRaw = & aws s3api list-buckets --output json 2>&1
if ($LASTEXITCODE -eq 0) {
  $s = (($sRaw | Out-String) | ConvertFrom-Json).Buckets
  if ($s) { foreach ($x in $s) { Say ("  $($x.Name)  created $($x.CreationDate)") } } else { Say '  none yet' }
} else { Say ('Cannot list buckets: ' + (Mask (($sRaw | Out-String).Trim()))) }
Say ''
Say 'Read-only check finished. Nothing was created or changed.'
$lines | Set-Content -Path $Log -Encoding utf8
Write-Host "`nSaved to docs\track4\aws-preflight.txt" -ForegroundColor Green
