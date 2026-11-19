# =============================================================================
# Secure Upload Gateway - find the AWS Region this project account may use (READ-ONLY, no cost)
#
# Usage (project root, PowerShell, after 'aws login'):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-find-region.ps1
#
# In an AWS Settings "project" account, global services (IAM, Budgets) work through us-east-1, but
# regional services (S3 buckets, SSM, SNS, KMS, CloudWatch) are only allowed in the Region the
# project was created with. This script asks the IAM policy simulator, Region by Region, whether
# those regional actions are allowed. It creates nothing.
# Output: docs\track4\aws-region-scan.txt
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$OutDir = Join-Path $Root 'docs\track4'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Log = Join-Path $OutDir 'aws-region-scan.txt'
$lines = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { Write-Host $s; $lines.Add($s) }
function AwsJson([string]$argsLine) {
  $out = cmd /c "aws $argsLine --output json 2>&1"
  return @{ ok = ($LASTEXITCODE -eq 0); text = ($out | Out-String) }
}

Say "Secure Upload Gateway - Region scan (read-only) on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
Say ''
$r = AwsJson 'iam get-role --role-name AccountFullAccessRole --query Role.Arn'
if (-not $r.ok) { Say ('Cannot read AccountFullAccessRole (run aws login first): ' + $r.text.Trim()); $lines | Set-Content -Path $Log -Encoding utf8; exit 1 }
$roleArn = ($r.text | ConvertFrom-Json)

$actions = @('s3:CreateBucket', 's3:PutObject', 'ssm:PutParameter', 'sns:CreateTopic', 'kms:CreateKey', 'cloudwatch:PutMetricAlarm')
$regions = @('us-east-1', 'us-east-2', 'us-west-1', 'us-west-2', 'ca-central-1', 'sa-east-1',
  'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-central-1', 'eu-north-1', 'eu-south-1',
  'ap-south-1', 'ap-south-2', 'ap-southeast-1', 'ap-southeast-2', 'ap-southeast-3', 'ap-southeast-4',
  'ap-northeast-1', 'ap-northeast-2', 'ap-northeast-3', 'ap-east-1', 'me-south-1', 'me-central-1', 'af-south-1', 'il-central-1')
Say ('Actions tested: ' + ($actions -join ', '))
Say ''
Say ('{0,-16} {1}' -f 'Region', 'Allowed / tested')
$found = @()
foreach ($reg in $regions) {
  $ctx = "ContextKeyName=aws:RequestedRegion,ContextKeyValues=$reg,ContextKeyType=string"
  $r = AwsJson "iam simulate-principal-policy --policy-source-arn $roleArn --action-names $($actions -join ' ') --context-entries $ctx"
  if (-not $r.ok) { Say ('{0,-16} simulator error' -f $reg); continue }
  $res = ($r.text | ConvertFrom-Json).EvaluationResults
  $ok = @($res | Where-Object { $_.EvalDecision -eq 'allowed' }).Count
  $mark = ''
  if ($ok -eq $actions.Count) { $mark = '  <-- ALL ALLOWED'; $found += $reg } elseif ($ok -gt 0) { $mark = '  (partly)' }
  Say ('{0,-16} {1} / {2}{3}' -f $reg, $ok, $actions.Count, $mark)
}
Say ''
if ($found.Count -gt 0) { Say ('Project Region(s) for S3/SSM/SNS/KMS/CloudWatch: ' + ($found -join ', ')) } else { Say 'No Region allows all regional actions. Ask the project owner which Region the project uses.' }
Say 'Read-only check finished. Nothing was created or changed.'
$lines | Set-Content -Path $Log -Encoding utf8
Write-Host "`nSaved to docs\track4\aws-region-scan.txt" -ForegroundColor Green
