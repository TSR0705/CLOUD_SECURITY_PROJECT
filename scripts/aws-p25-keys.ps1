# =============================================================================
# Secure Upload Gateway - P25: access keys for the bootstrap users + AWS profiles for the services
#
# Usage (project root, PowerShell, after P25 has been applied):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-p25-keys.ps1
#
# Creates ONE access key per bootstrap user with the AWS CLI (not Terraform, so the secret never
# enters terraform.tfstate) and writes it to secrets\aws\<service>.credentials - one file per
# service, so each process can read only its own key. secrets\ is gitignored. Nothing secret is
# printed. Also writes secrets\aws\config (role per service, no secrets) and secrets\aws\aws.env
# (bucket names and Region, no secrets).
# Re-running is safe: a service that already has its credentials file is skipped.
# =============================================================================
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Tf = Join-Path $Root 'infrastructure\aws'
$Dir = Join-Path $Root 'secrets\aws'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
  $env:Path = "$env:Path;" + (Join-Path $env:LOCALAPPDATA 'Programs\terraform')
}
# AWS SDK / CLI ini files must be UTF-8 WITHOUT a byte-order mark.
function Write-NoBom([string]$path, [string]$text) {
  [IO.File]::WriteAllText($path, $text.Replace("`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
}

$out = (& terraform "-chdir=$Tf" output -json) | Out-String | ConvertFrom-Json
if (-not $out.service_role_arns) { throw 'P25 outputs not found - apply P25 first.' }
$region = $out.region.value
$services = @('api', 'scanner', 'promoter', 'auditor') + $(if ($out.service_role_arns.value.replicator) { @('replicator') } else { @() })

foreach ($svc in $services) {
  $user = $out.bootstrap_users.value.$svc
  $file = Join-Path $Dir "$svc.credentials"
  if (Test-Path $file) { Write-Host "  $svc : credentials file already exists - skipped"; continue }
  $existing = (cmd /c "aws iam list-access-keys --user-name $user --query length(AccessKeyMetadata) --output text")
  if ([int]$existing -gt 0) { throw "$user already has an access key but $file is missing. Delete that key in IAM first, then re-run." }
  $k = (cmd /c "aws iam create-access-key --user-name $user --output json") | Out-String | ConvertFrom-Json
  $text = "[sug-$svc-bootstrap]`naws_access_key_id = $($k.AccessKey.AccessKeyId)`naws_secret_access_key = $($k.AccessKey.SecretAccessKey)`n"
  Write-NoBom $file $text
  $k = $null; $text = $null
  Write-Host "  $svc : access key created for $user (saved to secrets\aws\$svc.credentials, not shown)"
}

$cfg = ''
foreach ($svc in $services) {
  $cfg += "[profile sug-$svc]`nrole_arn = $($out.service_role_arns.value.$svc)`nsource_profile = sug-$svc-bootstrap`nrole_session_name = sug-$svc`nduration_seconds = 3600`nregion = $region`n`n"
}
Write-NoBom (Join-Path $Dir 'config') $cfg

$b = $out.buckets_s3.value
$envText = "AWS_REGION=$region`nS3_ENDPOINT=https://s3.$region.amazonaws.com`nS3_QUARANTINE_BUCKET=$($b.quarantine)`nS3_CLEAN_BUCKET=$($b.clean)`nS3_AUDIT_BUCKET=$($b.audit)`n"
Write-NoBom (Join-Path $Dir 'aws.env') $envText
Write-Host "`nWrote secrets\aws\config (roles) and secrets\aws\aws.env (buckets, Region). Next: scripts\aws-p25-verify.ps1" -ForegroundColor Green
