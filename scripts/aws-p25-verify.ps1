# =============================================================================
# Secure Upload Gateway - P25 verification: real S3 + IAM, positive and negative checks
#
# Usage (project root, PowerShell, after scripts\aws-p25-keys.ps1):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-p25-verify.ps1
#
# Each service works through its own profile: bootstrap key -> sts:AssumeRole -> temporary
# credentials. The script writes three tiny test objects under p25-selftest/ (allowed writes) and
# tries writes that must be refused. Results, with the account ID masked, are saved to
# docs\track4\p25-verify.txt.
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Dir = Join-Path $Root 'secrets\aws'
$Out = Join-Path $Root 'docs\track4\p25-verify.txt'
$log = New-Object System.Collections.Generic.List[string]
function Mask([string]$s) { if ($s) { return ($s -replace '\b\d{8}(\d{4})\b', '********$1') } else { return $s } }
function Say([string]$s) { $m = Mask $s; Write-Host $m; $log.Add($m) }
$cfg = @{}
Get-Content (Join-Path $Dir 'aws.env') | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $cfg[$Matches[1]] = $Matches[2] } }
# NOTE: PowerShell variable names are case-insensitive, so the Region must not be called $R
# (it would be overwritten by the $r results below).
$Q = $cfg.S3_QUARANTINE_BUCKET; $C = $cfg.S3_CLEAN_BUCKET; $A = $cfg.S3_AUDIT_BUCKET; $Region = $cfg.AWS_REGION
$env:AWS_CONFIG_FILE = Join-Path $Dir 'config'

# Run the AWS CLI as one service (its own credentials file only).
function As([string]$svc, [string]$cmd) {
  $env:AWS_SHARED_CREDENTIALS_FILE = Join-Path $Dir "$svc.credentials"
  $o = cmd /c "aws $cmd --region $Region --profile sug-$svc --output json 2>&1"
  return @{ ok = ($LASTEXITCODE -eq 0); text = ($o | Out-String).Trim() }
}
$pass = 0; $fail = 0
function Expect([string]$name, [bool]$shouldWork, $r) {
  $denied = $r.text -match 'AccessDenied|not authorized|Forbidden'
  $good = if ($shouldWork) { $r.ok } else { (-not $r.ok) -and $denied }
  if ($good) { $script:pass++ } else { $script:fail++ }
  $verdict = if ($good) { 'PASS' } else { 'FAIL' }
  $what = if ($shouldWork) { 'allowed' } else { 'denied ' }
  $detail = if ($r.ok) { 'succeeded' } elseif ($denied) { 'AccessDenied' } else { ($r.text -split "`n")[0] }
  Say ("  [{0}] expect {1} : {2,-58} -> {3}" -f $verdict, $what, $name, $detail)
}

Say "Secure Upload Gateway - P25 verification on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')   Region: $Region"
Say "Buckets: $Q, $C, $A"
Say ''
Say '== 1. Each service gets temporary credentials for its own role =='
Start-Sleep -Seconds 10   # new IAM access keys can take a few seconds to become usable
foreach ($svc in 'api', 'scanner', 'promoter', 'auditor') {
  $res = As $svc 'sts get-caller-identity'
  if ($res.ok) { $arn = ($res.text | ConvertFrom-Json).Arn; $pass++; Say "  [PASS] $svc -> $arn" }
  else { $fail++; Say "  [FAIL] $svc -> $(($res.text -split "`n")[0])" }
}
Say ''
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$tmp = Join-Path $env:TEMP "sug-p25-$stamp.txt"
"P25 self-test object $stamp - harmless text" | Set-Content -Path $tmp -Encoding ascii
$k = "p25-selftest/$stamp.txt"

Say '== 2. Allowed operations (least privilege, positive) =='
Expect "api      PUT  quarantine/$k" $true (As 'api' "s3api put-object --bucket $Q --key $k --body $tmp --checksum-algorithm SHA256")
Expect "scanner  GET  quarantine/$k" $true (As 'scanner' "s3api get-object --bucket $Q --key $k $tmp.scanner")
Expect "promoter GET  quarantine/$k" $true (As 'promoter' "s3api get-object --bucket $Q --key $k $tmp.promoter")
Expect "promoter PUT  clean/$k" $true (As 'promoter' "s3api put-object --bucket $C --key $k --body $tmp --checksum-algorithm SHA256")
Expect "api      PUT  audit/$k (Object Lock bucket)" $true (As 'api' "s3api put-object --bucket $A --key $k --body $tmp --checksum-algorithm SHA256")
Expect "auditor  LIST versions of clean" $true (As 'auditor' "s3api list-object-versions --bucket $C --prefix p25-selftest/")
Say ''
Say '== 3. Refused operations (blast radius, negative) =='
Expect "scanner  PUT  quarantine (scanner never writes)" $false (As 'scanner' "s3api put-object --bucket $Q --key $k.x --body $tmp")
Expect "scanner  PUT  clean" $false (As 'scanner' "s3api put-object --bucket $C --key $k.x --body $tmp")
Expect "api      PUT  clean (only the promoter writes clean)" $false (As 'api' "s3api put-object --bucket $C --key $k.x --body $tmp")
Expect "promoter PUT  quarantine" $false (As 'promoter' "s3api put-object --bucket $Q --key $k.x --body $tmp")
Expect "auditor  PUT  audit (read-only role)" $false (As 'auditor' "s3api put-object --bucket $A --key $k.x --body $tmp")
Expect "api      DELETE quarantine object" $false (As 'api' "s3api delete-object --bucket $Q --key $k")
Expect "scanner  LIST clean" $false (As 'scanner' "s3api list-objects-v2 --bucket $C")
Expect "api      IAM list-users (no IAM rights)" $false (As 'api' 'iam list-users')
# Bootstrap user without the role: only sts:AssumeRole.
$env:AWS_SHARED_CREDENTIALS_FILE = Join-Path $Dir 'api.credentials'
$o = cmd /c "aws s3api list-objects-v2 --bucket $Q --region $Region --profile sug-api-bootstrap --output json 2>&1"
Expect 'api bootstrap user directly, LIST quarantine (no role)' $false @{ ok = ($LASTEXITCODE -eq 0); text = ($o | Out-String) }
Say ''
Say '== 4. Bucket settings (read with your admin sign-in) =='
Remove-Item Env:\AWS_SHARED_CREDENTIALS_FILE; Remove-Item Env:\AWS_CONFIG_FILE
foreach ($b in $Q, $C, $A) {
  $pab = (cmd /c "aws s3api get-public-access-block --bucket $b --region $Region --query PublicAccessBlockConfiguration --output json") | Out-String | ConvertFrom-Json
  $ver = ((cmd /c "aws s3api get-bucket-versioning --bucket $b --region $Region --query Status --output text") | Out-String).Trim()
  $enc = ((cmd /c "aws s3api get-bucket-encryption --bucket $b --region $Region --query ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm --output text") | Out-String).Trim()
  $allBlocked = $pab.BlockPublicAcls -and $pab.IgnorePublicAcls -and $pab.BlockPublicPolicy -and $pab.RestrictPublicBuckets
  Say ("  {0}: public access blocked={1}, versioning={2}, encryption={3}" -f $b, $allBlocked, $ver, $enc)
}
$lock = (cmd /c "aws s3api get-object-lock-configuration --bucket $A --region $Region --query ObjectLockConfiguration.Rule.DefaultRetention --output json") | Out-String | ConvertFrom-Json
Say ("  {0}: Object Lock default retention {1} {2} days" -f $A, $lock.Mode, $lock.Days)
Remove-Item "$tmp*" -ErrorAction SilentlyContinue
Say ''
Say "Result: $pass passed, $fail failed"
$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved to docs\track4\p25-verify.txt" -ForegroundColor Green
