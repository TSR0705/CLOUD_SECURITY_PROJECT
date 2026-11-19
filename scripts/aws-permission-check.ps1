# =============================================================================
# Secure Upload Gateway - Track 4 permission check (READ-ONLY, no cost)
#
# Usage (project root, PowerShell, after 'aws login'):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-permission-check.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\aws-permission-check.ps1 -Region us-east-1
#
# The account is a member of an AWS Organization whose service control policy (SCP) denied
# s3:ListAllMyBuckets. This script asks the IAM policy simulator whether each action Track 4 needs
# would be allowed, including the Organization's SCPs. The simulator only evaluates policies; it
# creates nothing. The account ID is masked in the saved file.
# Output: docs\track4\aws-permission-check.txt
# =============================================================================
param([string]$Region)
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$OutDir = Join-Path $Root 'docs\track4'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Log = Join-Path $OutDir $(if ($Region) { "aws-permission-check-$Region.txt" } else { 'aws-permission-check.txt' })
$lines = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { Write-Host $s; $lines.Add($s) }
function Mask([string]$s) { if ($s) { return ($s -replace '\b\d{8}(\d{4})\b', '********$1') } else { return $s } }
# Run aws through cmd so that stderr does not become a PowerShell NativeCommandError.
function AwsJson([string]$argsLine) {
  $out = cmd /c "aws $argsLine --output json 2>&1"
  return @{ ok = ($LASTEXITCODE -eq 0); text = ($out | Out-String) }
}
function Finish { $lines | Set-Content -Path $Log -Encoding utf8; Write-Host "`nSaved to $Log" -ForegroundColor Green }

Say "Secure Upload Gateway - Track 4 permission check (read-only) on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
Say ''

$r = AwsJson 'sts get-caller-identity'
if (-not $r.ok) { Say ('NOT SIGNED IN - run aws login first: ' + $r.text.Trim()); Finish; exit 1 }
$acct = [string](($r.text | ConvertFrom-Json).Account)
$region = if ($Region) { $Region } else { ((cmd /c 'aws configure get region') | Out-String).Trim() }
Say "Account: $(Mask $acct)   Region: $region"
Say ''

Say '== 1. Organization =='
$r = AwsJson 'organizations describe-organization --query Organization.{Id:Id,FeatureSet:FeatureSet}'
if ($r.ok) { $o = $r.text | ConvertFrom-Json; Say "Organization: $($o.Id)  FeatureSet: $($o.FeatureSet)" } else { Say ('Cannot read organization: ' + (Mask $r.text.Trim())) }
Say ''

Say '== 2. IAM roles that already exist in this account (names only) =='
$r = AwsJson 'iam list-roles --query Roles[].RoleName'
if ($r.ok) { foreach ($n in ($r.text | ConvertFrom-Json)) { Say "  $n" } } else { Say ('Cannot list roles: ' + (Mask $r.text.Trim())) }
Say ''

$r = AwsJson 'iam get-role --role-name AccountFullAccessRole --query Role.Arn'
if (-not $r.ok) { Say ('Cannot read AccountFullAccessRole: ' + (Mask $r.text.Trim())); Finish; exit 1 }
$roleArn = ($r.text | ConvertFrom-Json)

# Actions grouped by the Track 4 phase that needs them.
$groups = [ordered]@{
  'P24 budgets and alarms' = @('budgets:ViewBudget', 'budgets:ModifyBudget', 'cloudwatch:PutMetricAlarm', 'sns:CreateTopic', 'sns:Subscribe', 'ce:CreateAnomalyMonitor', 'ce:CreateAnomalySubscription')
  'P25 S3 buckets' = @('s3:ListAllMyBuckets', 's3:CreateBucket', 's3:PutBucketVersioning', 's3:PutBucketPublicAccessBlock', 's3:PutBucketOwnershipControls', 's3:PutEncryptionConfiguration', 's3:PutLifecycleConfiguration', 's3:PutBucketPolicy', 's3:PutBucketObjectLockConfiguration', 's3:PutBucketTagging', 's3:PutObject', 's3:GetObject', 's3:GetObjectVersion', 's3:DeleteBucket')
  'P25 IAM roles and users' = @('iam:CreateRole', 'iam:CreatePolicy', 'iam:AttachRolePolicy', 'iam:PutRolePolicy', 'iam:CreateUser', 'iam:CreateAccessKey', 'iam:DeleteRole', 'iam:DeleteUser', 'sts:AssumeRole')
  'P25 key in SSM' = @('ssm:PutParameter', 'ssm:GetParameter', 'kms:CreateKey')
  'P28-P30 audit and monitoring' = @('cloudtrail:LookupEvents', 'cloudwatch:PutDashboard', 'logs:CreateLogGroup')
}
$ctx = "ContextKeyName=aws:RequestedRegion,ContextKeyValues=$region,ContextKeyType=string"
$blocked = 0
Say "== 3. Simulated permissions for AccountFullAccessRole in $region (includes Organization SCPs) =="
foreach ($g in $groups.Keys) {
  Say "-- $g"
  $acts = ($groups[$g] -join ' ')
  $r = AwsJson "iam simulate-principal-policy --policy-source-arn $roleArn --action-names $acts --context-entries $ctx"
  if (-not $r.ok) { Say ('   simulator error: ' + (Mask $r.text.Trim())); continue }
  foreach ($e in (($r.text | ConvertFrom-Json).EvaluationResults)) {
    $org = $e.OrganizationsDecisionDetail
    $scp = if ($null -eq $org) { 'n/a' } elseif ($org.AllowedByOrganizations) { 'SCP ok' } else { 'SCP DENY' }
    if ($e.EvalDecision -ne 'allowed') { $blocked++ }
    Say ('   {0,-38} {1,-14} {2}' -f $e.EvalActionName, $e.EvalDecision, $scp)
  }
}
Say ''
Say "== 4. Real read-only call: aws s3api list-buckets --region $region =="
$r = AwsJson "s3api list-buckets --region $region --query Buckets[].Name"
if ($r.ok) { Say ('   allowed. Buckets: ' + (($r.text | ConvertFrom-Json) -join ', ')) } else { Say ('   ' + (Mask $r.text.Trim())) }
Say ''
Say "Actions not allowed: $blocked"
Say 'Read-only check finished. Nothing was created or changed.'
Finish
