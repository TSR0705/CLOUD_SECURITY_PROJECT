# =============================================================================
# Secure Upload Gateway - release verification (the same checks as CI, on this laptop)
#
# Usage (project root, PowerShell, Docker Desktop running):
#   powershell -ExecutionPolicy Bypass -File scripts\release-verify.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\release-verify.ps1 -SkipDocker   # static checks + unit tests only
#
# Runs, and records PASS / FAIL / SKIPPED with the exact command for each step:
#   git state; pnpm install --frozen-lockfile; dependency audit (production, high+);
#   format; lint; typecheck; YARA-X rules (needs `yr`); OpenAPI check;
#   terraform fmt + validate for infrastructure\aws and infrastructure\gcp (no credentials used);
#   then with Docker: PostgreSQL, LocalStack, fake-gcs-server, ClamAV, migrations, scanner container,
#   and the FULL Vitest suite (unit + integration + security), with GCS tests pointed at the
#   fake-gcs-server EMULATOR (GCS_ENDPOINT). Emulator results are labelled as such.
#
# Notes
#   * The tests run against a dedicated database `sug_verify`, recreated empty on every run, like CI.
#     The integration suites tamper with the audit chain and insert test rows, so they must not share
#     the development database `sug` that the dashboard uses. `sug` and `sug_aws` are not touched,
#     apart from the scanner container (below). Nothing in AWS or GCP is used.
#   * The scanner container is started with its normal development settings on `sug`, so a running
#     start-dashboard.ps1 stack keeps working during and after this script.
# Output: docs\release\verification-<date>.txt
# =============================================================================
param([switch]$SkipDocker)
$ErrorActionPreference = 'Continue'
# Decode native tool output (vitest, pnpm) as UTF-8 so symbols such as the failure mark survive.
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Stamp = Get-Date -Format 'yyyy-MM-dd_HHmm'
$OutDir = Join-Path $Root 'docs\release'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Out = Join-Path $OutDir "verification-$Stamp.txt"
$log = New-Object System.Collections.Generic.List[string]
$results = New-Object System.Collections.Generic.List[object]
function Say([string]$s) {
  $m = $s -replace '([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@(gmail\.com)', '$1***@$2'
  Write-Host $m; $log.Add($m)
}
function Step([string]$name, [string]$cmd, [scriptblock]$block, [int]$tail = 15) {
  Say ''; Say "==== $name ===="; Say "> $cmd"
  $t0 = Get-Date
  $o = & $block 2>&1
  $code = $LASTEXITCODE
  # Strip ANSI colour codes so the report and the failing-test filter see plain text.
  $o = @($o | ForEach-Object { "$_" -replace "\x1B\[[0-9;]*[A-Za-z]", '' })
  $o | Select-Object -Last $tail | ForEach-Object { Say "  $_" }
  $status = if ($code -eq 0) { 'PASS' } else { 'FAIL' }
  $results.Add([pscustomobject]@{ Step = $name; Status = $status; Seconds = [int]((Get-Date) - $t0).TotalSeconds })
  Say "  -> $status (exit $code)"
  return $o
}
function Skip([string]$name, [string]$why) {
  Say ''; Say "==== $name ===="; Say "  -> SKIPPED: $why"
  $results.Add([pscustomobject]@{ Step = $name; Status = 'SKIPPED'; Seconds = 0 })
}

Say "Secure Upload Gateway - release verification on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
Say "Branch: $(git rev-parse --abbrev-ref HEAD)   HEAD: $(git rev-parse --short HEAD)   uncommitted paths: $(@(git status --porcelain).Count)"
Say "Node: $(node --version)"

[void](Step 'Install (frozen lockfile)' 'corepack pnpm install --frozen-lockfile' { corepack pnpm install --frozen-lockfile } 5)
[void](Step 'Dependency audit (production, high+)' 'corepack pnpm audit --prod --audit-level=high' { corepack pnpm audit --prod --audit-level=high } 5)
[void](Step 'Format' 'corepack pnpm format:check' { corepack pnpm format:check } 5)
[void](Step 'Lint' 'corepack pnpm lint' { corepack pnpm lint } 10)
[void](Step 'Typecheck + build' 'corepack pnpm typecheck' { corepack pnpm typecheck } 10)
if (Get-Command yr -ErrorAction SilentlyContinue) {
  [void](Step 'YARA-X rules' 'corepack pnpm rules:validate' { corepack pnpm rules:validate } 5)
} else { Skip 'YARA-X rules' 'yr (YARA-X CLI) is not installed on this machine; CI and the scanner image validate the rules' }
[void](Step 'OpenAPI up to date' 'corepack pnpm openapi:check' { corepack pnpm openapi:check } 5)

if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
  $tfDir = Join-Path $env:LOCALAPPDATA 'Programs\terraform'
  if (Test-Path (Join-Path $tfDir 'terraform.exe')) { $env:Path = "$env:Path;$tfDir" }
}
if (Get-Command terraform -ErrorAction SilentlyContinue) {
  $env:TF_PLUGIN_CACHE_DIR = Join-Path $env:LOCALAPPDATA 'terraform-plugin-cache'
  New-Item -ItemType Directory -Force -Path $env:TF_PLUGIN_CACHE_DIR | Out-Null
  [void](Step 'Terraform fmt' 'terraform fmt -check -recursive infrastructure' { terraform fmt -check -recursive infrastructure } 10)
  foreach ($cloud in 'aws', 'gcp') {
    [void](Step "Terraform validate ($cloud)" "terraform -chdir=infrastructure/$cloud init -backend=false; validate" {
        terraform "-chdir=infrastructure/$cloud" init -backend=false -input=false | Out-Null
        terraform "-chdir=infrastructure/$cloud" validate -no-color
      } 6)
  }
} else { Skip 'Terraform' 'terraform not found - run scripts\install-terraform.ps1' }

if ($SkipDocker) {
  [void](Step 'Unit tests' 'corepack pnpm exec vitest run tests/unit apps packages services' { corepack pnpm exec vitest run tests/unit apps packages services } 8)
  Skip 'Integration + security tests (Docker)' '-SkipDocker was given'
} else {
  $portLine = (Select-String -Path .env -Pattern '^POSTGRES_PORT=(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1)
  $DbPort = if ($portLine) { $portLine.Matches[0].Groups[1].Value } else { '5433' }
  $Compose = @('compose', '--env-file', '.env', '-f', 'infrastructure/docker/docker-compose.yml')
  [void](Step 'Docker: PostgreSQL, LocalStack, fake-gcs-server, ClamAV' 'docker compose up -d --wait postgres localstack fake-gcs-server clamav' {
      docker @Compose up -d --wait postgres localstack fake-gcs-server clamav
      docker @Compose exec -T localstack sh /etc/localstack/init/ready.d/init-s3.sh
    } 6)
  # A fresh, empty test database for every run (CI also starts from an empty database). Only the
  # database named sug_verify is dropped; it is created by this script and holds nothing else.
  $TestDb = 'sug_verify'
  [void](Step "Fresh test database ($TestDb)" "docker exec sug-postgres psql -U sug_admin -d postgres: DROP/CREATE DATABASE $TestDb" {
      docker exec sug-postgres psql -U sug_admin -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS $TestDb WITH (FORCE)" -c "CREATE DATABASE $TestDb"
    } 5)
  $env:POSTGRES_HOST = '127.0.0.1'; $env:POSTGRES_PORT = $DbPort; $env:POSTGRES_DB = $TestDb
  $env:DATABASE_URL = "postgres://sug_admin:sug_dev_password@127.0.0.1:$DbPort/$TestDb"
  [void](Step "Migrations (test database $TestDb)" 'corepack pnpm db:migrate' { corepack pnpm db:migrate } 5)
  [void](Step 'Scanner container' 'docker compose up -d --wait scanner' { docker @Compose up -d --wait --wait-timeout 180 scanner } 5)
  Remove-Item Env:\DATABASE_URL -ErrorAction SilentlyContinue
  $env:S3_ENDPOINT = 'http://127.0.0.1:4566'
  $env:GCS_ENDPOINT = 'http://127.0.0.1:4443'   # GCS tests run against the fake-gcs-server EMULATOR
  $t = Step 'Full test suite (unit + integration + security; GCS = EMULATOR)' 'corepack pnpm test' { corepack pnpm test } 12
  $TestLog = Join-Path $OutDir "tests-$Stamp.txt"
  $t | Set-Content -Path $TestLog -Encoding utf8
  Say "  Full test output: docs\release\tests-$Stamp.txt"
  $failed = @($t | Where-Object { $_ -match ('^\s*(FAIL|' + [char]0x00D7 + '|' + [char]0x2717 + ')\s') } | Select-Object -Unique)
  if ($failed.Count -gt 0) { Say '  Failing tests:'; $failed | Select-Object -First 60 | ForEach-Object { Say "    $_" } }
  # Vitest prints one line per test file; report the GCS emulator and replication files explicitly.
  $gcs = @(Get-Content -Path $TestLog | Where-Object { $_ -match '(gcs-provider|p27-replication)\.test\.ts' })
  if ($gcs.Count -gt 0) { Say '  GCS (fake-gcs-server EMULATOR) and replication test files:'; $gcs | ForEach-Object { Say "    $($_.Trim())" } }
  else { Say '  GCS emulator / replication test files: not found in the output' }
  Remove-Item Env:\GCS_ENDPOINT, Env:\S3_ENDPOINT, Env:\POSTGRES_DB -ErrorAction SilentlyContinue
}

Say ''; Say '==== Summary ===='
$results | ForEach-Object { Say ("  {0,-8} {1,-62} {2,5}s" -f $_.Status, $_.Step, $_.Seconds) }
$nFail = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
Say ("Overall: " + $(if ($nFail -eq 0) { 'PASS' } else { "FAIL ($nFail step(s))" }))
$log | Set-Content -Path $Out -Encoding utf8
Write-Host "`nSaved to docs\release\verification-$Stamp.txt" -ForegroundColor Green
if ($nFail -gt 0) { exit 1 }
