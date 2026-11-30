# =============================================================================
# Secure Upload Gateway - start the full local stack with the Track 5 dashboard
#
# Usage (project root, PowerShell, Docker Desktop running):
#   powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1 -SkipBuild   # reuse dist/ and the scanner image
#   powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1 -Aws         # Track 4: real S3 in AWS
#   powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1 -Aws -Gcp    # + GCS replica (P27, WIF)
#
# -Aws (P25): files go to the real S3 buckets in ap-southeast-2 instead of LocalStack. Each service
#   uses its own AWS profile (bootstrap key -> its IAM role -> temporary credentials), created by
#   scripts\aws-p25-keys.ps1. The database is a separate one, sug_aws, so local and cloud records
#   never mix (you create a dashboard admin for it on the first -Aws run).
#
# What it does (non-destructive: no 'down', no volume removal, no commits, no cloud):
#   1. docker compose up: PostgreSQL, LocalStack (S3), fake-gcs, ClamAV
#   2. makes sure the versioned S3 buckets exist
#   3. applies database migrations (includes 015_p31_dashboard)
#   4. builds the TypeScript packages (tsc -b)
#   5. first run only: creates your dashboard admin + console application (asks for them)
#   6. rebuilds/starts the hardened scanner container in active mode
#   7. stops an old node dashboard/API still listening on ports 3000 / 3001
#   8. opens three windows: API (:3001), decision + promotion workers, dashboard (:3000)
#   9. opens http://localhost:3000 in your browser
# =============================================================================
param([switch]$SkipBuild, [switch]$Aws, [switch]$Gcp)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Compose = @('compose', '--env-file', '.env', '-f', 'infrastructure/docker/docker-compose.yml')

function Head($t) { Write-Host "`n==== $t ====" -ForegroundColor Cyan }

$pgPort = (Select-String -Path .env -Pattern '^POSTGRES_PORT=(\d+)' -ErrorAction SilentlyContinue | Select-Object -First 1)
$PgPort = if ($pgPort) { $pgPort.Matches[0].Groups[1].Value } else { '5433' }
$env:POSTGRES_HOST = '127.0.0.1'
$env:POSTGRES_PORT = $PgPort
$Db = if ($Aws) { 'sug_aws' } else { 'sug' }
$env:POSTGRES_DB = $Db
$env:SECRETS_DIR = (Join-Path $Root 'secrets')
$env:S3_ENDPOINT = 'http://127.0.0.1:4566'

$awsEnv = ''
if ($Aws) {
  $AwsDir = Join-Path $Root 'secrets\aws'
  foreach ($f in 'aws.env', 'config', 'api.credentials', 'scanner.credentials', 'promoter.credentials') {
    if (-not (Test-Path (Join-Path $AwsDir $f))) { throw "secrets\aws\$f is missing - run scripts\aws-p25-keys.ps1 first." }
  }
  $a = @{}
  Get-Content (Join-Path $AwsDir 'aws.env') | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $a[$Matches[1]] = $Matches[2] } }
  # Values for docker-compose.aws.yml (scanner container)
  $env:SUG_DB = $Db
  $env:SUG_AWS_REGION = $a.AWS_REGION
  $env:SUG_S3_ENDPOINT = $a.S3_ENDPOINT
  $env:SUG_S3_QUARANTINE = $a.S3_QUARANTINE_BUCKET
  $env:SUG_S3_CLEAN = $a.S3_CLEAN_BUCKET
  $env:SUG_S3_AUDIT = $a.S3_AUDIT_BUCKET
  $Compose += @('-f', 'infrastructure/docker/docker-compose.aws.yml')
  # Settings for the API and the pipeline workers (node processes)
  $awsEnv = "`$env:AWS_REGION='$($a.AWS_REGION)'; `$env:S3_QUARANTINE_BUCKET='$($a.S3_QUARANTINE_BUCKET)'; " +
            "`$env:S3_CLEAN_BUCKET='$($a.S3_CLEAN_BUCKET)'; `$env:S3_AUDIT_BUCKET='$($a.S3_AUDIT_BUCKET)'; " +
            "`$env:SUG_AWS_CREDENTIAL_SOURCE='profile'; `$env:AWS_CONFIG_FILE='$(Join-Path $AwsDir 'config')'; " +
            "Remove-Item Env:\AWS_ACCESS_KEY_ID, Env:\AWS_SECRET_ACCESS_KEY -ErrorAction SilentlyContinue; "
  Write-Host "AWS mode: Region $($a.AWS_REGION), buckets $($a.S3_QUARANTINE_BUCKET) / $($a.S3_CLEAN_BUCKET) / $($a.S3_AUDIT_BUCKET), database $Db" -ForegroundColor Yellow
}

# -Gcp (P27): also run the replication worker, which copies every promoted ciphertext to Google
# Cloud Storage. With -Aws it uses the real replica bucket through Workload Identity Federation
# (secrets\gcp\gcp.env from scripts\gcp-tf-apply.ps1); without -Aws it uses local fake-gcs-server.
$repEnv = ''; $pipeRep = ''
if ($Gcp) {
  if ($Aws) {
    $gEnvFile = Join-Path $Root 'secrets\gcp\gcp.env'
    if (-not (Test-Path $gEnvFile)) { throw 'secrets\gcp\gcp.env is missing - run scripts\gcp-tf-apply.ps1 first.' }
    if (-not (Test-Path (Join-Path $AwsDir 'replicator.credentials'))) { throw 'secrets\aws\replicator.credentials is missing - apply the AWS P26 plan and run scripts\aws-p25-keys.ps1.' }
    $g = @{}
    Get-Content $gEnvFile | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $g[$Matches[1]] = $Matches[2] } }
    $repEnv = "`$env:AWS_PROFILE='sug-replicator'; `$env:AWS_SHARED_CREDENTIALS_FILE='$(Join-Path $AwsDir 'replicator.credentials')'; " +
              "`$env:GCP_PROJECT_NUMBER='$($g.GCP_PROJECT_NUMBER)'; `$env:GCP_SERVICE_ACCOUNT='$($g.GCP_SERVICE_ACCOUNT)'; " +
              "`$env:GCP_WIF_POOL_ID='$($g.GCP_WIF_POOL_ID)'; `$env:GCP_WIF_PROVIDER_ID='$($g.GCP_WIF_PROVIDER_ID)'; " +
              "`$env:GCS_REPLICA_BUCKET='$($g.GCS_REPLICA_BUCKET)'; Remove-Item Env:\GCS_ENDPOINT -ErrorAction SilentlyContinue; "
    $pipeRep = "`$env:SUG_REPLICATION_GCS_BUCKET='$($g.GCS_REPLICA_BUCKET)'; "
    Write-Host "GCP replication: gs://$($g.GCS_REPLICA_BUCKET) via Workload Identity Federation (no key file)" -ForegroundColor Yellow
  } else {
    $repEnv = "`$env:GCS_ENDPOINT='http://127.0.0.1:4443'; `$env:GCS_REPLICA_BUCKET='sug-replica-local'; "
    $pipeRep = "`$env:SUG_REPLICATION_GCS_BUCKET='sug-replica-local'; "
    Write-Host 'GCP replication: local fake-gcs-server (EMULATOR - not Google Cloud)' -ForegroundColor Yellow
  }
}

Head '1/8  PostgreSQL, LocalStack (S3), fake-gcs and ClamAV'
& docker @Compose up -d --wait postgres localstack fake-gcs-server clamav
if ($LASTEXITCODE -ne 0) { throw 'docker compose up failed - is Docker Desktop running?' }

if ($Aws) {
  Head '2/8  S3 buckets: real AWS buckets created by Terraform (P25) - nothing to do'
  $exists = "$(& docker exec sug-postgres psql -U sug_admin -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '$Db'")".Trim()
  if ($exists -ne '1') {
    & docker exec sug-postgres psql -U sug_admin -d postgres -c "CREATE DATABASE $Db OWNER sug_admin"
    if ($LASTEXITCODE -ne 0) { throw "could not create the $Db database" }
  }
} else {
  Head '2/8  Versioned S3 buckets'
  & docker @Compose exec -T localstack sh /etc/localstack/init/ready.d/init-s3.sh
}

Head "3/8  Database migrations ($Db)"
$env:DATABASE_URL = "postgres://sug_admin:sug_dev_password@127.0.0.1:$PgPort/$Db"
& corepack pnpm db:migrate
$code = $LASTEXITCODE
if ($code -ne 0) { Remove-Item Env:\DATABASE_URL; throw 'migrations failed' }

if (-not $SkipBuild) {
  Head '4/8  TypeScript build (tsc -b)'
  & corepack pnpm exec tsc -b
  if ($LASTEXITCODE -ne 0) { throw 'tsc -b failed' }
} else { Head '4/8  TypeScript build skipped (-SkipBuild)' }

Head '5/8  Dashboard admin + console application'
$configured = "$(& docker exec sug-postgres psql -U sug_admin -d $Db -tAc "SELECT count(*) FROM system_settings WHERE key = 'settings.application_id'")".Trim()
if ($configured -eq '1') {
  Write-Host 'Already set up - sign in with the admin account you created earlier.' -ForegroundColor Green
} else {
  Write-Host 'First run: create the dashboard administrator (stored only in your local database).' -ForegroundColor Yellow
  $env:SUG_ADMIN_NAME = Read-Host '  Your name'
  $env:SUG_ADMIN_EMAIL = Read-Host '  Admin e-mail'
  $sec = Read-Host '  Admin password (12+ chars, upper, lower, digit)' -AsSecureString
  $env:SUG_ADMIN_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
  & node scripts/bootstrap-dashboard.mjs
  $code = $LASTEXITCODE
  Remove-Item Env:\SUG_ADMIN_PASSWORD
  if ($code -ne 0) { Remove-Item Env:\DATABASE_URL; throw 'bootstrap-dashboard failed' }
}
Remove-Item Env:\DATABASE_URL

Head '6/8  Scanner container (active, polls every second)'
$env:SCANNER_POLL_INTERVAL_MS = '1000'
$scannerArgs = @('up', '-d', '--wait', '--wait-timeout', '300')
if (-not $SkipBuild) { $scannerArgs += '--build' }
& docker @Compose @scannerArgs scanner
if ($LASTEXITCODE -ne 0) { throw 'scanner container did not become healthy' }
Remove-Item Env:\SCANNER_POLL_INTERVAL_MS

Head '7/8  Free ports 3000 / 3001'
foreach ($port in 3000, 3001) {
  $conns = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
  foreach ($c in $conns) {
    $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
    if ($p -and $p.ProcessName -eq 'node') {
      Write-Host "  stopping old node process (pid $($p.Id)) on port $port" -ForegroundColor Yellow
      Stop-Process -Id $p.Id -Force
    } elseif ($p) {
      throw "Port $port is used by '$($p.ProcessName)' (pid $($p.Id)). Close it and run this script again."
    }
  }
}

Head '8/8  API, pipeline workers and dashboard'
$s3 = if ($Aws) { $a.S3_ENDPOINT } else { 'http://127.0.0.1:4566' }
$common = "`$env:NODE_ENV='development'; `$env:POSTGRES_HOST='127.0.0.1'; `$env:POSTGRES_PORT='$PgPort'; `$env:POSTGRES_DB='$Db'; " +
          "`$env:SECRETS_DIR='$($env:SECRETS_DIR)'; `$env:S3_ENDPOINT='$s3'; `$env:CLAMAV_HOST='127.0.0.1'; `$env:CLAMAV_PORT='3310'; " + $awsEnv
$apiAws = if ($Aws) { "`$env:AWS_PROFILE='sug-api'; `$env:AWS_SHARED_CREDENTIALS_FILE='$(Join-Path $AwsDir 'api.credentials')'; " } else { '' }
$pipeAws = if ($Aws) { "`$env:AWS_PROFILE='sug-promoter'; `$env:AWS_SHARED_CREDENTIALS_FILE='$(Join-Path $AwsDir 'promoter.credentials')'; " } else { '' }
$api = $common + $apiAws + "`$env:PORT='3001'; `$env:HOST='127.0.0.1'; " +
       "`$env:DATABASE_URL='postgres://sug_api:sug_api_dev_password@127.0.0.1:$PgPort/$Db'; " +
       "`$host.UI.RawUI.WindowTitle='SUG API :3001'; node services/api/dist/server.js"
$pipe = $common + $pipeAws + $pipeRep + "`$host.UI.RawUI.WindowTitle='SUG decision + promotion workers'; node services/promotion/dist/main.js"
$rep = $common + $repEnv + "`$host.UI.RawUI.WindowTitle='SUG replication worker (GCS)'; node services/replication/dist/main.js"
$dash = "`$host.UI.RawUI.WindowTitle='SUG dashboard :3000'; Set-Location apps/dashboard; " +
        "if (Test-Path .next) { Remove-Item -Recurse -Force .next }; `$env:SUG_API_URL='http://127.0.0.1:3001'; corepack pnpm dev"

Start-Process powershell -WorkingDirectory $Root -ArgumentList '-NoExit', '-Command', $api
Start-Sleep -Seconds 4
Start-Process powershell -WorkingDirectory $Root -ArgumentList '-NoExit', '-Command', $pipe
if ($Gcp) { Start-Process powershell -WorkingDirectory $Root -ArgumentList '-NoExit', '-Command', $rep }
Start-Process powershell -WorkingDirectory $Root -ArgumentList '-NoExit', '-Command', $dash

Write-Host "`nWaiting for the API and the dashboard..." -ForegroundColor Gray
$deadline = (Get-Date).AddMinutes(3)
$apiUp = $false; $dashUp = $false
while ((Get-Date) -lt $deadline -and -not ($apiUp -and $dashUp)) {
  Start-Sleep -Seconds 3
  if (-not $apiUp) { try { $apiUp = (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:3001/readyz -TimeoutSec 3).StatusCode -eq 200 } catch {} }
  if (-not $dashUp) { try { $dashUp = (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:3000/login -TimeoutSec 10).StatusCode -eq 200 } catch {} }
}
Write-Host ("  API      : " + ($(if ($apiUp) { 'ready' } else { 'NOT ready - check the "SUG API" window' })))
Write-Host ("  Dashboard: " + ($(if ($dashUp) { 'ready' } else { 'NOT ready - check the "SUG dashboard" window' })))
if ($dashUp) { Start-Process 'http://localhost:3000/login' }
Write-Host "`nDone. Close the three windows to stop the app; containers keep running (no 'down')." -ForegroundColor Green
