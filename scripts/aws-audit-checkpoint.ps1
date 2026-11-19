# =============================================================================
# Secure Upload Gateway - Track 4: signed audit checkpoint into the Object Lock bucket
#
# Usage (project root, PowerShell, with start-dashboard.ps1 -Aws running):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-audit-checkpoint.ps1
#
# 1. signs in as the dashboard admin (password not stored or printed);
# 2. verifies the audit hash chain (GET /api/v1/audit/verify);
# 3. creates a signed checkpoint (POST /api/v1/audit/checkpoints) - the API writes it to the S3
#    audit bucket through its own role;
# 4. reads the checkpoint object's Object Lock retention back from S3;
# 5. tries to delete that exact checkpoint version WITHOUT the governance bypass, using your admin
#    sign-in. S3 must refuse (write-once). If it is not locked, the delete is NOT attempted.
# Output: docs\track4\aws-audit-checkpoint.txt (account ID masked)
# =============================================================================
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Dir = Join-Path $Root 'secrets\aws'
$Out = Join-Path $Root 'docs\track4\aws-audit-checkpoint.txt'
$Api = 'http://127.0.0.1:3001'
$log = New-Object System.Collections.Generic.List[string]
function Mask([string]$s) { if ($s) { return ($s -replace '\b\d{8}(\d{4})\b', '********$1') } else { return $s } }
function Say([string]$s) { $m = Mask $s; Write-Host $m; $log.Add($m) }
$cfg = @{}
Get-Content (Join-Path $Dir 'aws.env') | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $cfg[$Matches[1]] = $Matches[2] } }
$Region = $cfg.AWS_REGION; $AuditBucket = $cfg.S3_AUDIT_BUCKET

Add-Type -AssemblyName System.Net.Http
$http = New-Object System.Net.Http.HttpClient
function Call([string]$method, [string]$path, $json, [string]$token) {
  $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::new($method)), ($Api + $path)
  if ($token) { $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue 'Bearer', $token }
  if ($null -ne $json) {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($json | ConvertTo-Json -Depth 10 -Compress))
    $req.Content = New-Object System.Net.Http.ByteArrayContent (, $bytes)
    $req.Content.Headers.ContentType = New-Object System.Net.Http.Headers.MediaTypeHeaderValue 'application/json'
  }
  $res = $http.SendAsync($req).GetAwaiter().GetResult()
  $text = $res.Content.ReadAsStringAsync().GetAwaiter().GetResult()
  $body = $null; try { if ($text) { $body = $text | ConvertFrom-Json } } catch {}
  return @{ status = [int]$res.StatusCode; body = $body; text = $text }
}

$email = Read-Host 'Dashboard admin e-mail (AWS mode)'
$sec = Read-Host 'Password' -AsSecureString
$pw = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
$login = Call 'POST' '/api/v1/auth/login' @{ email = $email; password = $pw } $null
$pw = $null
if ($login.status -ne 200) { throw "Sign-in failed (HTTP $($login.status))." }
$Tok = $login.body.accessToken

Say "Secure Upload Gateway - audit checkpoint on AWS on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')   Bucket: $AuditBucket ($Region)"
Say ''
Say '== 1. Audit hash chain =='
$v = Call 'GET' '/api/v1/audit/verify' $null $Tok
Say ("  HTTP {0}: {1}" -f $v.status, ($v.text -replace '\s+', ' ').Substring(0, [Math]::Min(400, $v.text.Length)))
Say ''
Say '== 2. Signed checkpoint written to S3 by the API role =='
$c = Call 'POST' '/api/v1/audit/checkpoints' @{} $Tok
Say ("  HTTP {0}: {1}" -f $c.status, ($c.text -replace '\s+', ' ').Substring(0, [Math]::Min(600, $c.text.Length)))
if ($c.status -ne 201) { $log | Set-Content -Path $Out -Encoding utf8; throw 'Checkpoint creation failed - send this output to Claude.' }
$ver = [string]$c.body.s3VersionId
$seq = [string]$c.body.checkpoint.lastSeq
$key = 'checkpoints/checkpoint_' + $seq.PadLeft(12, '0') + '.json'
Say ''
Say '== 3. Object Lock retention on that checkpoint version (admin sign-in, read-only) =='
$ret = cmd /c "aws s3api get-object-retention --bucket $AuditBucket --key $key --version-id $ver --region $Region --output json 2>&1"
Say ('  ' + (($ret | Out-String) -replace '\s+', ' ').Trim())
$locked = ($ret | Out-String) -match 'GOVERNANCE|COMPLIANCE'
Say ''
Say '== 4. Try to delete that exact version without the governance bypass (must be refused) =='
if ($locked) {
  $del = cmd /c "aws s3api delete-object --bucket $AuditBucket --key $key --version-id $ver --region $Region --output json 2>&1"
  $refused = ($LASTEXITCODE -ne 0)
  Say ('  ' + $(if ($refused) { 'REFUSED (PASS): ' } else { 'DELETED (FAIL): ' }) + (($del | Out-String) -replace '\s+', ' ').Trim())
} else { Say '  Not attempted: the object did not report a retention period.' }
$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved to docs\track4\aws-audit-checkpoint.txt" -ForegroundColor Green
