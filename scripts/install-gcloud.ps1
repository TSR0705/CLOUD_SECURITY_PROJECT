# =============================================================================
# Secure Upload Gateway - Track 4 (P26): install the Google Cloud CLI (no admin rights needed)
#
# Usage (project root, PowerShell):
#   powershell -ExecutionPolicy Bypass -File scripts\install-gcloud.ps1
#
# The interactive Windows installer exited with code 2 on this laptop (it downloads the CLI itself
# and that download did not complete), so this script uses Google's documented archive install:
# 1. downloads google-cloud-cli-windows-x86_64.zip from dl.google.com with BITS (resumes after
#    connection drops), falling back to Invoke-WebRequest with retries;
# 2. verifies its SHA-256 against the value published on
#    https://docs.cloud.google.com/sdk/docs/downloads-versioned-archives (page dated 2026-11-17);
#    on a mismatch nothing is installed;
# 3. extracts it to %LOCALAPPDATA%\Google\Cloud SDK and runs install.bat non-interactively
#    (no usage reporting, adds gcloud to your user PATH);
# 4. prints `gcloud version`.
# =============================================================================
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Url = 'https://dl.google.com/dl/cloudsdk/channels/rapid/downloads/google-cloud-cli-windows-x86_64.zip'
$Expected = '17359246fa68be3a6681569988040044f60f07ed784b1e1d7b75893b941762b3'
$Base = Join-Path $env:LOCALAPPDATA 'Google\Cloud SDK'
$SdkDir = Join-Path $Base 'google-cloud-sdk'

function Find-Gcloud {
  $cmd = Get-Command gcloud -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  foreach ($d in @((Join-Path $SdkDir 'bin'),
                   "${env:ProgramFiles(x86)}\Google\Cloud SDK\google-cloud-sdk\bin",
                   "$env:ProgramFiles\Google\Cloud SDK\google-cloud-sdk\bin")) {
    if (Test-Path (Join-Path $d 'gcloud.cmd')) { return (Join-Path $d 'gcloud.cmd') }
  }
  return $null
}

$existing = Find-Gcloud
if ($existing) {
  $v = & $existing version 2>&1
  if ($LASTEXITCODE -eq 0) { Write-Host "gcloud is already installed: $existing" -ForegroundColor Green; $v; exit 0 }
}

$tmp = Join-Path $env:TEMP 'sug-gcloud'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$zip = Join-Path $tmp 'google-cloud-cli-windows-x86_64.zip'

function Hash($f) { (Get-FileHash -Algorithm SHA256 $f).Hash.ToLower() }
if ((Test-Path $zip) -and ((Hash $zip) -eq $Expected)) {
  Write-Host 'Archive already downloaded and verified.'
} else {
  Write-Host "Downloading $Url (about 106 MB) ..."
  $ok = $false
  try {
    Import-Module BitsTransfer -ErrorAction Stop
    Start-BitsTransfer -Source $Url -Destination $zip -RetryInterval 60 -RetryTimeout 1800 -ErrorAction Stop
    $ok = $true
  } catch { Write-Host "BITS download failed ($($_.Exception.Message)); trying Invoke-WebRequest" -ForegroundColor Yellow }
  for ($i = 1; $i -le 5 -and -not $ok; $i++) {
    try { Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $zip; $ok = $true }
    catch { Write-Host "Download interrupted - retry $i of 5 in 15 s" -ForegroundColor Yellow; Start-Sleep -Seconds 15 }
  }
  if (-not $ok) { throw 'Could not download the archive.' }
}

$actual = Hash $zip
Write-Host "SHA-256 of download : $actual"
Write-Host "Published by Google : $Expected"
if ($actual -ne $Expected) { throw 'Checksum does NOT match the published value - not installing. Send this output to Claude.' }
Write-Host 'Checksum verified.' -ForegroundColor Green

New-Item -ItemType Directory -Force -Path $Base | Out-Null
if (Test-Path $SdkDir) {
  # Left over from the failed installer run: keep it aside instead of deleting it.
  $aside = "$SdkDir.partial-$(Get-Date -Format 'yyyyMMddHHmmss')"
  Write-Host "Moving an incomplete earlier install aside to $aside"
  Rename-Item -Path $SdkDir -NewName (Split-Path $aside -Leaf)
}
Write-Host "Extracting to $Base (a few minutes) ..."
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::ExtractToDirectory($zip, $Base)
if (-not (Test-Path (Join-Path $SdkDir 'install.bat'))) { throw "install.bat not found under $SdkDir" }

Write-Host 'Running install.bat (non-interactive) ...'
& cmd /c "`"$(Join-Path $SdkDir 'install.bat')`" --quiet --usage-reporting false --path-update true --command-completion false"
Write-Host "install.bat exit code: $LASTEXITCODE"

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$bin = Join-Path $SdkDir 'bin'
if (-not (($userPath -split ';') -contains $bin)) {
  [Environment]::SetEnvironmentVariable('Path', $(if ($userPath) { "$userPath;$bin" } else { $bin }), 'User')
  Write-Host "Added $bin to your user PATH."
}
$g = Join-Path $bin 'gcloud.cmd'
if (-not (Test-Path $g)) { throw 'gcloud.cmd not found after installation. Send this output to Claude.' }
& $g version
Write-Host "`nInstalled. Open a NEW PowerShell window, then run: gcloud auth login" -ForegroundColor Green
