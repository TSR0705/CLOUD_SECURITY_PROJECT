# =============================================================================
# Secure Upload Gateway - install Terraform for Track 4 (no admin rights needed)
#
# Usage (project root, PowerShell):
#   powershell -ExecutionPolicy Bypass -File scripts\install-terraform.ps1
#
# 1. Downloads the official Windows build and its checksum file from releases.hashicorp.com.
# 2. Verifies the zip's SHA-256 against HashiCorp's SHA256SUMS file AND against the hash pinned
#    below. If either differs, nothing is installed.
# 3. Extracts terraform.exe to %LOCALAPPDATA%\Programs\terraform and adds that folder to your
#    user PATH (not the system PATH).
# =============================================================================
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Version = '1.17.2'
$Zip = "terraform_${Version}_windows_amd64.zip"
$Sums = "terraform_${Version}_SHA256SUMS"
$Base = "https://releases.hashicorp.com/terraform/$Version"
# Pinned from the official SHA256SUMS file, read separately on 2026-11-18.
$Pinned = '2244b7a379ea8c4b224a2eab411b7288f41ef36316fca27ae4b51b1cf2a53024'
$Dest = Join-Path $env:LOCALAPPDATA 'Programs\terraform'
$Tmp = Join-Path $env:TEMP "sug-terraform-$Version"

New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
Write-Host "Downloading $Base/$Zip ..."
Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Zip" -OutFile (Join-Path $Tmp $Zip)
Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Sums" -OutFile (Join-Path $Tmp $Sums)

$actual = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $Tmp $Zip)).Hash.ToLower()
$line = Get-Content (Join-Path $Tmp $Sums) | Where-Object { $_ -match "\s$([regex]::Escape($Zip))$" } | Select-Object -First 1
if (-not $line) { throw "$Zip is not listed in $Sums - not installing." }
$official = ($line -split '\s+')[0].ToLower()
Write-Host "SHA-256 of download : $actual"
Write-Host "HashiCorp SHA256SUMS: $official"
Write-Host "Pinned in script    : $Pinned"
if ($actual -ne $official) { throw 'Checksum does NOT match HashiCorp SHA256SUMS - not installing.' }
if ($actual -ne $Pinned) { throw 'Checksum does not match the pinned value - not installing. Send this output to Claude.' }
Write-Host 'Checksum verified.' -ForegroundColor Green

New-Item -ItemType Directory -Force -Path $Dest | Out-Null
Expand-Archive -Path (Join-Path $Tmp $Zip) -DestinationPath $Dest -Force
Remove-Item -Recurse -Force $Tmp

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not (($userPath -split ';') -contains $Dest)) {
  $newPath = if ($userPath) { "$userPath;$Dest" } else { $Dest }
  [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
  Write-Host "Added $Dest to your user PATH."
} else { Write-Host "$Dest is already on your user PATH." }
$env:Path = "$env:Path;$Dest"

& (Join-Path $Dest 'terraform.exe') version
Write-Host "`nTerraform installed. Open a NEW PowerShell window before running scripts\aws-p24-plan.ps1." -ForegroundColor Green
