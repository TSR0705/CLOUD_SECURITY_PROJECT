# =============================================================================
# Secure Upload Gateway - Track 4 end-to-end test: every demo-attack-kit file through the gateway
# running on real AWS S3 (start-dashboard.ps1 -Aws must be running).
#
# Usage (project root, PowerShell):
#   powershell -ExecutionPolicy Bypass -File scripts\aws-e2e-test.ps1
#
# What it does, using only the gateway's own HTTP API (the same calls the Upload Center makes):
#   1. signs in with the dashboard admin you type in (the password is not stored or printed);
#   2. sets Settings -> Allowed File Types to PDF, DOCX, XLSX, TXT, CSV, PNG, JPG, GIF, ZIP, as the
#      kit README asks, so images and archives reach the deep checks (a new, audited policy
#      version; it changes only your local gateway, nothing in AWS);
#   3. uploads all 47 files: upload session -> PUT into the S3 quarantine bucket -> scanner ->
#      decision engine -> promotion into the S3 clean bucket, and waits for each final result;
#   4. compares each result with the result recorded for the same file in the development sandbox;
#   5. runs scripts\aws-p25-evidence.ps1 to list the database records next to the real S3 objects.
# Output: docs\track4\aws-e2e-results.txt and .csv
# =============================================================================
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Kit = Join-Path $Root 'demo-attack-kit'
$Api = 'http://127.0.0.1:3001'
$OutTxt = Join-Path $Root 'docs\track4\aws-e2e-results.txt'
$OutCsv = Join-Path $Root 'docs\track4\aws-e2e-results.csv'
if (-not (Test-Path $Kit)) { throw 'demo-attack-kit folder not found in the project root.' }

Add-Type -AssemblyName System.Net.Http
$http = New-Object System.Net.Http.HttpClient
$http.Timeout = [TimeSpan]::FromSeconds(120)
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
function PutFile([string]$sessionId, [string]$token, [byte[]]$data, [string]$mime) {
  $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::Put), ("$Api/api/v1/upload/$sessionId")
  $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue 'Bearer', $token
  $req.Content = New-Object System.Net.Http.ByteArrayContent (, $data)
  $req.Content.Headers.ContentType = New-Object System.Net.Http.Headers.MediaTypeHeaderValue $mime
  $res = $http.SendAsync($req).GetAwaiter().GetResult()
  $text = $res.Content.ReadAsStringAsync().GetAwaiter().GetResult()
  $body = $null; try { if ($text) { $body = $text | ConvertFrom-Json } } catch {}
  return @{ status = [int]$res.StatusCode; body = $body; text = $text }
}
$MimeTypes = @{
  pdf = 'application/pdf'; txt = 'text/plain'; csv = 'text/csv'; json = 'application/json'; png = 'image/png'
  jpg = 'image/jpeg'; jpeg = 'image/jpeg'; gif = 'image/gif'; zip = 'application/zip'
  docx = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  xlsx = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
  exe = 'application/x-msdownload'; php = 'application/octet-stream'; jsp = 'application/octet-stream'
}
# Result of the same file in the development sandbox (docs: demo-attack-kit\README.md).
$Expected = @{
  'clean-animation.gif' = 'PROMOTED'
  'clean-budget.csv' = 'PROMOTED'
  'clean-contract.docx' = 'PROMOTED'
  'clean-meeting-notes.txt' = 'PROMOTED'
  'clean-photo.jpg' = 'PROMOTED'
  'clean-photo.png' = 'PROMOTED'
  'clean-report.pdf' = 'PROMOTED'
  'eicar-hidden-in-archive.zip' = 'BLOCKED'
  'eicar-hidden-in-word.docx' = 'BLOCKED'
  'eicar-test-virus.txt' = 'BLOCKED'
  'cmd.jsp' = 'REJECTED'
  'shell.php' = 'REJECTED'
  'webshell-avatar.gif' = 'BLOCKED'
  'webshell-hidden-in-notes.txt' = 'BLOCKED'
  'webshell-in-photo-comment.jpg' = 'BLOCKED'
  'fake-report-really-exe.pdf' = 'BLOCKED'
  'invoice.pdf.exe' = 'REJECTED'
  'photo-really-png.jpg' = 'IN_REVIEW'
  'photo-with-exe-appended.png' = 'BLOCKED'
  'readme-really-linux-program.txt' = 'BLOCKED'
  'setup.exe' = 'REJECTED'
  'excel-with-macro.xlsx' = 'BLOCKED'
  'pdf-compressed-javascript.pdf' = 'BLOCKED'
  'pdf-launch-action.pdf' = 'BLOCKED'
  'pdf-obfuscated-javascript.pdf' = 'BLOCKED'
  'pdf-with-embedded-file.pdf' = 'BLOCKED'
  'pdf-with-javascript.pdf' = 'BLOCKED'
  'powershell-download-and-run.txt' = 'IN_REVIEW'
  'word-remote-template.docx' = 'IN_REVIEW'
  'word-with-macro.docx' = 'BLOCKED'
  'zip-bomb-compression-ratio.zip' = 'BLOCKED'
  'zip-bomb-overlapping-entries.zip' = 'BLOCKED'
  'zip-bomb-streaming.zip' = 'BLOCKED'
  'zip-nested-too-deep.zip' = 'BLOCKED'
  'zip-password-protected.zip' = 'BLOCKED'
  'zip-slip-path-traversal.zip' = 'BLOCKED'
  'zip-with-hidden-exe.zip' = 'BLOCKED'
  'zip-with-symlink.zip' = 'BLOCKED'
  'gif-zip-polyglot.gif' = 'BLOCKED'
  'jpeg-hidden-trailing-data.jpg' = 'BLOCKED'
  'jpeg-zip-polyglot.jpg' = 'BLOCKED'
  'pdf-zip-polyglot.pdf' = 'BLOCKED'
  'png-hidden-trailing-data.png' = 'BLOCKED'
  '''; DROP TABLE files;--.txt' = 'PROMOTED'
  "Payslip_$([char]0x202E)fdp.exe" = 'REJECTED'
  'empty-file.txt' = 'REJECTED'
  'oversize-51mb.csv' = 'REJECTED'
}

# ---- 1. sign in ---------------------------------------------------------------------------
$health = try { Call 'GET' '/readyz' $null $null } catch { @{ status = 0 } }
if ($health.status -ne 200) { throw 'The API on http://127.0.0.1:3001 is not ready - start it with scripts\start-dashboard.ps1 -Aws' }
$email = Read-Host 'Dashboard admin e-mail (AWS mode)'
$sec = Read-Host 'Password' -AsSecureString
$pw = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
$login = Call 'POST' '/api/v1/auth/login' @{ email = $email; password = $pw } $null
$pw = $null
if ($login.status -ne 200 -or -not $login.body.accessToken) { throw "Sign-in failed (HTTP $($login.status))." }
$Tok = $login.body.accessToken
Write-Host 'Signed in.' -ForegroundColor Green

# ---- 2. allowed file types -----------------------------------------------------------------
$types = @('PDF', 'DOCX', 'XLSX', 'TXT', 'CSV', 'PNG', 'JPG', 'GIF', 'ZIP')
$s = Call 'PUT' '/api/v1/settings' @{ uploadLimits = @{ allowedFileTypes = $types } } $Tok
if ($s.status -ge 200 -and $s.status -lt 300) { Write-Host "Allowed file types set to: $($types -join ', ')" }
else { Write-Host "Settings not changed (HTTP $($s.status)): $($s.body.detail)" -ForegroundColor Yellow }

# ---- 3. upload every file ------------------------------------------------------------------
# Only the numbered category folders directly under demo-attack-kit (00-safe-files ... 08-size-limits).
$files = Get-ChildItem -Path $Kit -Directory | Where-Object { $_.Name -match '^\d\d-' } | Sort-Object Name |
  ForEach-Object { Get-ChildItem -Path $_.FullName -File | Sort-Object Name }
$results = New-Object System.Collections.Generic.List[object]
$sha = [Security.Cryptography.SHA256]::Create()
$i = 0
foreach ($f in $files) {
  $i++
  $folder = Split-Path (Split-Path $f.FullName -Parent) -Leaf
  $ext = $f.Extension.TrimStart('.').ToLower()
  $mime = if ($MimeTypes.ContainsKey($ext)) { $MimeTypes[$ext] } else { 'application/octet-stream' }
  $r = [ordered]@{ n = $i; folder = $folder; file = $f.Name; result = ''; label = ''; decision = ''; s3_version = ''; expected = ''; match = '' }
  $r.expected = if ($Expected.ContainsKey($f.Name)) { $Expected[$f.Name] } else { '?' }
  $data = [IO.File]::ReadAllBytes($f.FullName)
  if ($data.Length -eq 0) {
    $r.result = 'REJECTED'; $r.label = 'Empty file (refused before upload, as the Upload Center does)'
  } else {
    $hex = -join ($sha.ComputeHash($data) | ForEach-Object { $_.ToString('x2') })
    $sess = Call 'POST' '/api/v1/dashboard/uploads' @{ filename = $f.Name; declaredSize = $data.Length; declaredMime = $mime; declaredSha256 = $hex } $Tok
    if ($sess.status -ne 200 -and $sess.status -ne 201) {
      $r.result = 'REJECTED'; $r.label = "Gate HTTP $($sess.status): " + $(if ($sess.body.detail) { $sess.body.detail } else { $sess.body.title })
    } else {
      $put = PutFile $sess.body.sessionId $sess.body.uploadToken $data $mime
      if ($put.status -ge 300) {
        $r.result = 'REJECTED'; $r.label = "Upload HTTP $($put.status): " + $(if ($put.body.detail) { $put.body.detail } else { $put.text })
      } else {
        $fid = $put.body.fileId
        $r.s3_version = [string]$put.body.versionId
        $fd = $null
        for ($t = 0; $t -lt 120; $t++) {
          Start-Sleep -Seconds 1
          $g = Call 'GET' "/api/v1/dashboard/files/$fid" $null $Tok
          if ($g.status -eq 200 -and @('PROMOTED', 'BLOCKED', 'IN_REVIEW', 'ERROR', 'FAILED') -contains $g.body.lifecycleStatus) { $fd = $g.body; break }
        }
        if ($fd) {
          $r.result = $fd.lifecycleStatus; $r.label = $fd.scanResult.label; $r.decision = $fd.decision
          if (-not $r.s3_version -and $fd.storageVersionId) { $r.s3_version = [string]$fd.storageVersionId }
        } else { $r.result = 'TIMEOUT'; $r.label = 'no final result within 120 s' }
      }
    }
  }
  $r.match = if ($r.result -eq $r.expected) { 'same' } elseif ($r.expected -eq 'IN_REVIEW' -and $r.result -eq 'BLOCKED') { 'stricter' } else { 'DIFFERENT' }
  $results.Add([pscustomobject]$r)
  Write-Host ("[{0,2}/{1}] {2,-10} {3,-38} {4}" -f $i, $files.Count, $r.result, $f.Name, $r.label)
}

# ---- 4. summary ----------------------------------------------------------------------------
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("Secure Upload Gateway - end-to-end test on real AWS S3 (ap-southeast-2) on $env:COMPUTERNAME")
$lines.Add("Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')   Files: $($results.Count)   Database: sug_aws")
$lines.Add('')
foreach ($grp in ($results | Group-Object folder)) {
  $lines.Add("== $($grp.Name) ==")
  foreach ($r in $grp.Group) { $lines.Add(("  {0,-10} {1,-42} {2}  [sandbox: {3}, {4}]" -f $r.result, $r.file, $r.label, $r.expected, $r.match)) }
}
$lines.Add('')
$summaryStart = $lines.Count
foreach ($k in 'PROMOTED', 'BLOCKED', 'IN_REVIEW', 'REJECTED', 'ERROR', 'TIMEOUT') {
  $c = @($results | Where-Object { $_.result -eq $k }).Count
  if ($c) { $lines.Add(("  {0,-10} {1}" -f $k, $c)) }
}
$same = @($results | Where-Object { $_.match -eq 'same' }).Count
$stricter = @($results | Where-Object { $_.match -eq 'stricter' }).Count
$diff = @($results | Where-Object { $_.match -eq 'DIFFERENT' })
$lines.Add("Same result as the sandbox: $same of $($results.Count); stricter (review -> block): $stricter; different: $($diff.Count)")
foreach ($d in $diff) { $lines.Add("  DIFFERENT: $($d.file) -> $($d.result) (sandbox: $($d.expected))") }
$lines | Set-Content -Path $OutTxt -Encoding utf8
$results | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding utf8
Write-Host ''
$lines | Select-Object -Skip $summaryStart | ForEach-Object { Write-Host $_ }
Write-Host "`nSaved docs\track4\aws-e2e-results.txt and .csv" -ForegroundColor Green

# ---- 5. database vs S3 ---------------------------------------------------------------------
& powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'aws-p25-evidence.ps1')
