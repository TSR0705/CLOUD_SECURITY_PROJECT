# =============================================================================
# Secure Upload Gateway - Track 4 P27: replicate encrypted clean objects from AWS S3 to Google Cloud
#
# Usage (project root, PowerShell, after gcp-p26-setup.ps1; start-dashboard.ps1 -Aws stack running):
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-p27-replicate.ps1
#
# For every promoted file whose clean object has no Google replica yet (database sug_aws):
#   1. downloads the exact clean version from S3 as the AWS role sug-replicator (read-only on clean);
#   2. checks its SHA-256 against cloud_objects.sha256_cipher recorded at promotion - mismatch = skip;
#   3. uploads the ciphertext to gs://sug-replica-<suffix> as the Google service account
#      sug-replicator, reached ONLY through Workload Identity Federation from the AWS role
#      (no Google key), with --if-generation-match=0 (write-once: never overwrites);
#   4. reads the replica back with YOUR admin login (the replicator cannot read), re-hashes it and
#      records it as a 'replica' cloud_objects row, inserted as the sug_replicator database role;
# then shows that the replicator can neither read a replica back nor overwrite it.
# Only ciphertext (SUG1 envelopes) is ever sent to Google; no plaintext and no key leaves AWS/laptop.
# Output: docs\track4\gcp-p27-replication.txt
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Out = Join-Path $Root 'docs\track4\gcp-p27-replication.txt'
$AwsDir = Join-Path $Root 'secrets\aws'
$GDir = Join-Path $Root 'secrets\gcp'
$log = New-Object System.Collections.Generic.List[string]
function Mask([string]$s) {
  if (-not $s) { return $s }
  $s = $s -replace '\b\d{8}(\d{4})\b', '********$1'
  return ($s -replace '([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@(gmail\.com)', '$1***@$2')
}
function Say([string]$s) { $m = Mask $s; Write-Host $m; $log.Add($m) }
function Finish { $log | Set-Content -Path $Out -Encoding utf8; Write-Host "`nSaved to docs\track4\gcp-p27-replication.txt" -ForegroundColor Green }
$a = @{}; Get-Content (Join-Path $AwsDir 'aws.env') | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $a[$Matches[1]] = $Matches[2] } }
$g = @{}; Get-Content (Join-Path $GDir 'gcp.env') | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $g[$Matches[1]] = $Matches[2] } }
$Region = $a.AWS_REGION; $Clean = $a.S3_CLEAN_BUCKET; $Bucket = $g.GCS_REPLICA_BUCKET; $Project = $g.GCP_PROJECT
$Sdk = Join-Path $env:LOCALAPPDATA 'Google\Cloud SDK\google-cloud-sdk'
$Gcloud = if (Get-Command gcloud -ErrorAction SilentlyContinue) { 'gcloud' } else { '"' + (Join-Path $Sdk 'bin\gcloud.cmd') + '"' }
if (-not $env:CLOUDSDK_PYTHON) { $env:CLOUDSDK_PYTHON = Join-Path $Sdk 'platform\bundledpython\python.exe' }
$RepConfig = Join-Path $GDir 'gcloud-replicator'   # separate gcloud config: WIF identity only
New-Item -ItemType Directory -Force -Path $RepConfig | Out-Null

function Run([string]$line) { $o = cmd /c "$line 2>&1"; return @{ ok = ($LASTEXITCODE -eq 0); text = ($o | Out-String).Trim() } }
# gcloud as YOU (admin) - default config
function GAdmin([string]$args2) { Remove-Item Env:\CLOUDSDK_CONFIG -ErrorAction SilentlyContinue; return Run "call $Gcloud $args2 --project=$Project --quiet" }
# gcloud as the replicator - WIF config + the AWS role's temporary credentials in the environment
function GRep([string]$args2) { $env:CLOUDSDK_CONFIG = $RepConfig; $r = Run "call $Gcloud $args2 --project=$Project --quiet"; Remove-Item Env:\CLOUDSDK_CONFIG; return $r }
function Psql([string]$user, [string]$pw, [string]$sql) {
  $o = & docker exec -e "PGPASSWORD=$pw" sug-postgres psql -h 127.0.0.1 -U $user -d sug_aws -v ON_ERROR_STOP=1 -tAF '|' -c $sql 2>&1
  return @{ ok = ($LASTEXITCODE -eq 0); text = ($o | Out-String).Trim() }
}
function Sha([string]$f) { (Get-FileHash -Algorithm SHA256 $f).Hash.ToLower() }

Say "Secure Upload Gateway - P27 replication AWS S3 -> Google Cloud Storage on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')   s3://$Clean ($Region) -> gs://$Bucket"
Say ''

# ---- 1. AWS role sug-replicator: temporary credentials ---------------------------------------
$env:AWS_CONFIG_FILE = Join-Path $AwsDir 'config'
$env:AWS_SHARED_CREDENTIALS_FILE = Join-Path $AwsDir 'replicator.credentials'
$who = Run "aws sts get-caller-identity --profile sug-replicator --region $Region --query Arn --output text"
Say "== 1. AWS identity: $($who.text)"
if (-not $who.ok) { Finish; exit 1 }
$exp = Run "aws configure export-credentials --profile sug-replicator --format env-no-export"
if (-not $exp.ok) { Say "cannot export the role's temporary credentials: $($exp.text)"; Finish; exit 1 }
$exp.text -split "`n" | ForEach-Object { if ($_ -match '^(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)=(.*)$') { Set-Item -Path "Env:\$($Matches[1])" -Value $Matches[2].Trim() } }
$env:AWS_REGION = $Region; $env:AWS_DEFAULT_REGION = $Region

# ---- 2. Google identity through Workload Identity Federation ------------------------------
$cred = Join-Path $GDir 'replicator-wif.json'
$l = GRep "auth login --cred-file=`"$cred`""
$acc = GRep 'auth list --filter=status:ACTIVE --format=value(account)'
Say "== 2. Google identity via WIF (no key): $($acc.text)"
if (-not $l.ok) { Say "  WIF login failed: $(($l.text -split "`n") | Select-Object -Last 2)"; Finish; exit 1 }
Say ''

# ---- 3. objects to replicate --------------------------------------------------------------
$rows = Psql 'sug_admin' 'sug_dev_password' "SELECT co.id, co.file_version_id, co.object_key, co.storage_version_id, encode(co.sha256_cipher,'hex'), co.size_bytes, co.kek_id, f.display_filename FROM cloud_objects co JOIN file_versions fv ON fv.id = co.file_version_id JOIN files f ON f.id = fv.file_id WHERE co.zone = 'clean' AND co.provider = 'aws' AND NOT EXISTS (SELECT 1 FROM cloud_objects r WHERE r.file_version_id = co.file_version_id AND r.zone = 'replica') ORDER BY co.created_at"
if (-not $rows.ok) { Say "database query failed: $($rows.text)"; Finish; exit 1 }
$list = @($rows.text -split "`n" | Where-Object { $_ -match '\|' })
Say "== 3. Replicating $($list.Count) clean object(s) =="
$tmp = Join-Path $env:TEMP 'sug-p27'; New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$done = 0; $lastKey = $null
foreach ($row in $list) {
  $c = $row -split '\|'
  $fvId = $c[1]; $key = $c[2]; $ver = $c[3]; $want = $c[4]; $size = $c[5]; $kek = $c[6]; $name = $c[7]
  $f = Join-Path $tmp ([guid]::NewGuid().ToString())
  $d = Run "aws s3api get-object --bucket $Clean --key $key --version-id $ver --profile sug-replicator --region $Region $f"
  if (-not $d.ok) { Say "  [FAIL] $name : S3 download refused/failed: $(($d.text -split "`n")[-1])"; continue }
  $have = Sha $f
  if ($have -ne $want) { Say "  [SKIP] $name : SHA-256 of the S3 object does not match the promotion record"; continue }
  $gkey = "replica/$key"
  $u = GRep "storage cp `"$f`" gs://$Bucket/$gkey --if-generation-match=0"
  if (-not $u.ok) { Say "  [FAIL] $name : upload: $(($u.text -split "`n") | Select-Object -Last 1)"; continue }
  # verification read with the admin login (the replicator has no read permission)
  $meta = GAdmin "storage objects describe gs://$Bucket/$gkey --format=value(generation,size,crc32c_hash)"
  $gen, $gsize, $crc = ($meta.text -split "`t")
  $back = "$f.back"
  $dl = GAdmin "storage cp gs://$Bucket/$gkey `"$back`""
  $same = $dl.ok -and ((Sha $back) -eq $want)
  if (-not $same) { Say "  [FAIL] $name : replica read-back hash differs"; continue }
  $ins = Psql 'sug_replicator' 'sug_replicator_dev_password' "INSERT INTO cloud_objects (file_version_id, zone, provider, bucket, object_key, storage_version_id, crc32c, size_bytes, sha256_cipher, kek_id, enc_alg) VALUES ('$fvId', 'replica', 'gcp', '$Bucket', '$gkey', '$($gen.Trim())', '$($crc.Trim())', $size, decode('$want','hex'), '$kek', 'AES-256-GCM') RETURNING id"
  $null = Psql 'sug_replicator' 'sug_replicator_dev_password' "SELECT audit_append('service', 'sug-replicator', 'replica.written', jsonb_build_object('file_version_id', '$fvId'), jsonb_build_object('bucket', '$Bucket', 'key', '$gkey', 'generation', '$($gen.Trim())', 'sha256_cipher', '$want'))"
  if ($ins.ok) { $done++; $lastKey = $gkey; Say ("  [OK]   {0,-30} gen={1} size={2} sha256={3}..  (recorded as sug_replicator)" -f $name, $gen.Trim(), $size, $want.Substring(0, 16)) }
  else { Say "  [FAIL] $name : database insert as sug_replicator: $(($ins.text -split "`n")[-1])" }
  Remove-Item $f, $back -ErrorAction SilentlyContinue
}
Say "  Replicated and verified: $done of $($list.Count)"
Say ''

# ---- 4. least privilege of the replicator ------------------------------------------------
Say '== 4. What the replicator must NOT be able to do =='
if ($lastKey) {
  $rd = GRep "storage cat gs://$Bucket/$lastKey"
  Say ("  [{0}] read a replica back            -> {1}" -f $(if (-not $rd.ok) { 'PASS' } else { 'FAIL' }), $(if ($rd.ok) { 'succeeded' } else { 'refused (403)' }))
  $x = Join-Path $tmp 'overwrite.txt'; 'overwrite attempt' | Set-Content -Path $x -Encoding ascii
  $ow = GRep "storage cp `"$x`" gs://$Bucket/$lastKey --if-generation-match=0"
  Say ("  [{0}] overwrite an existing replica  -> {1}" -f $(if (-not $ow.ok) { 'PASS' } else { 'FAIL' }), $(if ($ow.ok) { 'succeeded' } else { 'refused (precondition / permission)' }))
  $ls = GRep "storage ls gs://$Bucket"
  Say ("  [{0}] list the replica bucket        -> {1}" -f $(if (-not $ls.ok) { 'PASS' } else { 'FAIL' }), $(if ($ls.ok) { 'succeeded' } else { 'refused (403)' }))
  Remove-Item $x -ErrorAction SilentlyContinue
}
$s3w = Run "aws s3api put-object --bucket $Clean --key p27-should-fail.txt --body `"$($MyInvocation.MyCommand.Path)`" --profile sug-replicator --region $Region"
Say ("  [{0}] write to the S3 clean bucket   -> {1}" -f $(if (-not $s3w.ok) { 'PASS' } else { 'FAIL' }), $(if ($s3w.ok) { 'succeeded' } else { 'AccessDenied' }))
Remove-Item Env:\AWS_ACCESS_KEY_ID, Env:\AWS_SECRET_ACCESS_KEY, Env:\AWS_SESSION_TOKEN -ErrorAction SilentlyContinue
Say ''
Say '== 5. Replicas recorded in the database =='
(Psql 'sug_admin' 'sug_dev_password' "SELECT f.display_filename, r.provider, r.bucket, r.storage_version_id, r.size_bytes, left(encode(r.sha256_cipher,'hex'),16) FROM cloud_objects r JOIN file_versions fv ON fv.id = r.file_version_id JOIN files f ON f.id = fv.file_id WHERE r.zone = 'replica' ORDER BY r.created_at").text -split "`n" | ForEach-Object { Say "  $_" }
Finish
