# =============================================================================
# Secure Upload Gateway - Review 2 evidence runner (read-mostly, non-destructive)
# Runs the documented local stack + verification commands and saves every
# command's full output and exit code under docs/review2/evidence-logs/.
# It does NOT delete volumes, commit, push, or touch cloud accounts.
# Usage (from the project root, in PowerShell):
#   powershell -ExecutionPolicy Bypass -File docs\review2\run-review2-evidence.ps1
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..\..").Path
Set-Location $Root
$Out = Join-Path $Root 'docs\review2\evidence-logs'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Summary = Join-Path $Out '00-SUMMARY.txt'
"SUG Review 2 evidence run  started=$(Get-Date -Format o)  host=$env:COMPUTERNAME" | Out-File $Summary -Encoding utf8
$Compose = 'docker compose --env-file .env -f infrastructure/docker/docker-compose.yml'

# Postgres host port from .env (local default in this repo is 5433)
$pgPort = (Select-String -Path .env -Pattern '^POSTGRES_PORT=(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1)
if ($pgPort) { $env:POSTGRES_PORT = $pgPort.Matches[0].Groups[1].Value } else { $env:POSTGRES_PORT = '5433' }
$env:POSTGRES_HOST = '127.0.0.1'
$env:S3_ENDPOINT = 'http://127.0.0.1:4566'

function Run([string]$Name, [string]$Cmd, [string]$StdIn = '') {
  $log = Join-Path $Out "$Name.log"
  "`$ $Cmd" | Out-File $log -Encoding utf8
  Write-Host "`n>>> [$Name] $Cmd" -ForegroundColor Cyan
  $sw = [Diagnostics.Stopwatch]::StartNew()
  if ($StdIn) { cmd /c "$Cmd < `"$StdIn`" >> `"$log`" 2>&1" } else { cmd /c "($Cmd) >> `"$log`" 2>&1" }
  $code = $LASTEXITCODE; $sw.Stop()
  "[exit=$code  duration=$([math]::Round($sw.Elapsed.TotalSeconds,1))s]" | Out-File $log -Append -Encoding utf8
  $line = '{0,-28} exit={1,-3} {2,7}s  {3}' -f $Name, $code, [math]::Round($sw.Elapsed.TotalSeconds,1), $Cmd
  $line | Out-File $Summary -Append -Encoding utf8
  Get-Content $log -Tail 6 | Write-Host
  if ($code -eq 0) { Write-Host "    OK" -ForegroundColor Green } else { Write-Host "    EXIT $code" -ForegroundColor Yellow }
}

# --- 0. Provenance --------------------------------------------------------
Run '01-git-head'      'git rev-parse HEAD && git branch --show-current && git log -3 --oneline && git status --short'
Run '02-toolchain'     'node -v && corepack pnpm -v && docker version --format "client={{.Client.Version}} server={{.Server.Version}}"'

# --- 1. Infrastructure (documented compose stack) ---------------------------
Run '03-compose-up'    "$Compose up -d --wait postgres localstack fake-gcs-server clamav"
Run '04-s3-init'       "$Compose exec -T localstack sh /etc/localstack/init/ready.d/init-s3.sh"
Run '05-db-migrate'    'corepack pnpm db:migrate'
$env:SCANNER_POLL_INTERVAL_MS = '0'
Run '06-scanner-up'    "$Compose up -d --wait --wait-timeout 180 scanner"
Remove-Item Env:\SCANNER_POLL_INTERVAL_MS
Run '07-compose-ps'    "$Compose ps"
Run '08-engine-versions' 'docker exec sug-clamav clamscan --version && docker exec sug-scanner yr --version && docker exec sug-postgres postgres --version'
Run '09-health'        'curl.exe -s http://127.0.0.1:4566/_localstack/health'

# --- 2. Static verification ------------------------------------------------
Run '10-format-check'  'corepack pnpm format:check'
Run '11-lint'          'corepack pnpm lint'
Run '12-typecheck'     'corepack pnpm typecheck'
Run '13-tsc-build'     'corepack pnpm exec tsc -b'

# --- 3. Full Vitest suite (unit + integration + security + chaos/lifecycle) --
Run '20-vitest-full'   'corepack pnpm exec vitest run --reporter=verbose --reporter=json --outputFile.json=docs/review2/evidence-logs/vitest-results.json'

# --- 4. SQL invariants, chaos harness, invariants again ---------------------
Run '30-invariants-pre'  'corepack pnpm db:invariants'
Run '31-chaos-harness'   'corepack pnpm chaos'
Run '32-invariants-post' 'corepack pnpm db:invariants'

# --- 5. Read-only evidence queries (DB + S3 emulator) ----------------------
Run '40-db-evidence'   'docker exec -i sug-postgres psql -U sug_admin -d sug -P pager=off' (Join-Path $Root 'docs\review2\evidence-queries.sql')
Run '41-s3-evidence'   'docker exec -i sug-localstack sh' (Join-Path $Root 'docs\review2\evidence-s3.sh')
Run '42-scanner-hardening' 'docker inspect sug-scanner --format "User={{.Config.User}} ReadOnlyRootfs={{.HostConfig.ReadonlyRootfs}} CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}} Networks={{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}" && docker network inspect sug-scan --format "sug-scan internal={{.Internal}}"'

"finished=$(Get-Date -Format o)" | Out-File $Summary -Append -Encoding utf8
Write-Host "`n==== DONE. Logs in docs\review2\evidence-logs  (summary: 00-SUMMARY.txt) ====" -ForegroundColor Green
Get-Content $Summary | Write-Host
Write-Host "Services were left running (no 'down', no volume removal)." -ForegroundColor Gray
