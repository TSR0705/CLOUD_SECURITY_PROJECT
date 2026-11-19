# =============================================================================
# Secure Upload Gateway - run the complete Vitest suite against the local Docker stack
#
# Usage (project root, PowerShell, Docker Desktop running):
#   powershell -ExecutionPolicy Bypass -File scripts\run-full-tests.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\run-full-tests.ps1 -SkipBuild   # reuse the scanner image
#
# Non-destructive: no 'down', no volume removal, no commits, no cloud. The output is shown in the
# window and also saved to docs\track5\laptop-test-run.txt. Tests use their own database, sug_test.
# =============================================================================
param([switch]$SkipBuild)
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Compose = @('compose', '--env-file', '.env', '-f', 'infrastructure/docker/docker-compose.yml')
$Log = Join-Path $Root 'docs\track5\laptop-test-run.txt'

$pgPort = (Select-String -Path .env -Pattern '^POSTGRES_PORT=(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1)
$env:POSTGRES_HOST = '127.0.0.1'
$env:POSTGRES_PORT = if ($pgPort) { $pgPort.Matches[0].Groups[1].Value } else { '5433' }
$env:S3_ENDPOINT = 'http://127.0.0.1:4566'
$env:CLAMAV_HOST = '127.0.0.1'
$env:CLAMAV_PORT = '3310'
$env:NO_COLOR = '1'

Write-Host "`n==== 1/3  Docker stack (PostgreSQL, LocalStack, fake-gcs, ClamAV, scanner) ====" -ForegroundColor Cyan
$up = @('up', '-d', '--wait', '--wait-timeout', '300')
if (-not $SkipBuild) { $up += '--build' }
& docker @Compose @up postgres localstack fake-gcs-server clamav scanner
if ($LASTEXITCODE -ne 0) { Write-Host 'docker compose up failed - is Docker Desktop running?' -ForegroundColor Red; exit 1 }
& docker @Compose exec -T localstack sh /etc/localstack/init/ready.d/init-s3.sh | Out-Null

Write-Host "`n==== 2/3  Dedicated test database (sug_test) ====" -ForegroundColor Cyan
# The tests run in their own database so that the dashboard, the decision / promotion workers and
# the scanner container - which all use the 'sug' database - cannot pick up or change test data.
# Nothing in the 'sug' database is touched.
$exists = "$(& docker exec sug-postgres psql -U sug_admin -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = 'sug_test'")".Trim()
if ($exists -ne '1') {
  & docker exec sug-postgres psql -U sug_admin -d postgres -c 'CREATE DATABASE sug_test OWNER sug_admin'
  if ($LASTEXITCODE -ne 0) { Write-Host 'could not create the sug_test database' -ForegroundColor Red; exit 1 }
}
$env:DATABASE_URL = "postgres://sug_admin:sug_dev_password@127.0.0.1:$($env:POSTGRES_PORT)/sug_test"
& corepack pnpm db:migrate
$code = $LASTEXITCODE
Remove-Item Env:\DATABASE_URL
if ($code -ne 0) { Write-Host 'migrations failed' -ForegroundColor Red; exit 1 }
$env:POSTGRES_DB = 'sug_test'

Write-Host "`n==== 3/3  Full test suite (vitest run) ====" -ForegroundColor Cyan
$header = @(
  "Secure Upload Gateway - full test run on $env:COMPUTERNAME",
  "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')",
  "Git: $(git rev-parse --abbrev-ref HEAD 2>$null) @ $(git rev-parse --short HEAD 2>$null) (plus uncommitted Track 5 changes)",
  "Database: sug_test (dedicated test database)",
  "Containers:",
  ((& docker ps --format '  {{.Names}}  {{.Image}}  {{.Status}}') -join "`n"),
  ''
)
$header | Set-Content -Path $Log -Encoding utf8
cmd /c "corepack pnpm exec vitest run 2>&1" | ForEach-Object { $_; Add-Content -Path $Log -Value $_ -Encoding utf8 }
Write-Host "`nSaved the full output to docs\track5\laptop-test-run.txt" -ForegroundColor Green
