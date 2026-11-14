# =============================================================================
# SUG Review 2 — demo preparation (run 10–15 minutes BEFORE the review)
# Usage (project root, standalone PowerShell window, Docker Desktop running):
#   powershell -ExecutionPolicy Bypass -File docs\review2\demo\demo-prep.ps1
# Non-destructive: no 'down', no volume removal, no commits.
# =============================================================================
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
Set-Location $Root
$Compose = @('compose', '--env-file', '.env', '-f', 'infrastructure/docker/docker-compose.yml')

function Head($t) { Write-Host "`n==== $t ====" -ForegroundColor Cyan }

Head '1/6  Start PostgreSQL, LocalStack (S3), fake-gcs and ClamAV'
& docker @Compose up -d --wait postgres localstack fake-gcs-server clamav
if ($LASTEXITCODE -ne 0) { throw 'compose up failed' }

Head '2/6  Ensure the three versioned S3 buckets exist'
& docker @Compose exec -T localstack sh /etc/localstack/init/ready.d/init-s3.sh

Head '3/6  Apply database migrations'
& corepack pnpm db:migrate
if ($LASTEXITCODE -ne 0) { throw 'migrations failed' }

Head '4/6  Start the hardened scanner container in STANDBY (poll interval 0)'
# Standby keeps the container healthy (shown in Docker Desktop) but stops it from
# racing the demo for queued jobs — the same setting CI uses.
$env:SCANNER_POLL_INTERVAL_MS = '0'
& docker @Compose up -d --wait --wait-timeout 180 scanner
Remove-Item Env:\SCANNER_POLL_INTERVAL_MS

Head '5/6  Build the TypeScript packages the demo imports (dist/)'
& corepack pnpm exec tsc -b
if ($LASTEXITCODE -ne 0) { throw 'tsc -b failed' }

Head '6/6  Health summary'
& docker @Compose ps
& node -v
& docker exec sug-clamav clamscan --version
try { & yr --version } catch { Write-Host 'yr (YARA-X CLI) not on PATH — the demo will skip the in-process YARA check and say so.' -ForegroundColor Yellow }

Write-Host "`nReady. Next:  node docs\review2\demo\sug-demo.mjs all" -ForegroundColor Green
