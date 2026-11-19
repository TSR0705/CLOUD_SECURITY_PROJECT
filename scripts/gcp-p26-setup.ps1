# =============================================================================
# Secure Upload Gateway - Track 4 P26: Google Cloud replica bucket + Workload Identity Federation
#
# Usage (project root, PowerShell, after `gcloud auth login`, `aws login`, billing enabled on the
# project, and P26-AWS applied so that the sug-replicator role exists):
#   powershell -ExecutionPolicy Bypass -File scripts\gcp-p26-setup.ps1
#
# Creates (idempotent - existing items are kept), in project secure-upload-gateway:
#   - APIs: storage, iam, iamcredentials, sts
#   - bucket gs://sug-replica-<suffix> in australia-southeast1: uniform bucket-level access, public
#     access prevention enforced, retention policy 7 days (NOT locked, so it can be removed later)
#   - service account sug-replicator with ONLY roles/storage.objectCreator on that bucket
#     (it can create objects, but cannot read, list, overwrite or delete them)
#   - workload identity pool sug-aws-pool with an AWS provider for the AWS account, restricted by
#     attribute condition to the AWS role sug-replicator
#   - the binding that lets only that AWS role impersonate the service account
#   - secrets\gcp\replicator-wif.json: credential configuration (contains NO secret; it tells
#     Google libraries to exchange the AWS role's temporary credentials for a Google token)
# Output: docs\track4\gcp-p26-setup.txt
# =============================================================================
param([string]$Project = 'secure-upload-gateway', [string]$Location = 'australia-southeast1')
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Out = Join-Path $Root 'docs\track4\gcp-p26-setup.txt'
$GDir = Join-Path $Root 'secrets\gcp'
New-Item -ItemType Directory -Force -Path $GDir | Out-Null
$log = New-Object System.Collections.Generic.List[string]
function Mask([string]$s) {
  if (-not $s) { return $s }
  $s = $s -replace '\b\d{8}(\d{4})\b', '********$1'
  return ($s -replace '([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@(gmail\.com)', '$1***@$2')
}
function Say([string]$s) { $m = Mask $s; Write-Host $m; $log.Add($m) }
$Sdk = Join-Path $env:LOCALAPPDATA 'Google\Cloud SDK\google-cloud-sdk'
$Gcloud = if (Get-Command gcloud -ErrorAction SilentlyContinue) { 'gcloud' } else { '"' + (Join-Path $Sdk 'bin\gcloud.cmd') + '"' }
if (-not $env:CLOUDSDK_PYTHON) { $env:CLOUDSDK_PYTHON = Join-Path $Sdk 'platform\bundledpython\python.exe' }
function G([string]$a) { $o = cmd /c "call $Gcloud $a --project=$Project --quiet 2>&1"; return @{ ok = ($LASTEXITCODE -eq 0); text = ($o | Out-String).Trim() } }
function Step([string]$name, $r) { Say ("  [{0}] {1}" -f $(if ($r.ok) { 'OK' } else { 'FAIL' }), $name); if (-not $r.ok) { Say ('        ' + (($r.text -split "`n") | Select-Object -Last 3) -join ' | ') } }
function Finish { $log | Set-Content -Path $Out -Encoding utf8; Write-Host "`nSaved to docs\track4\gcp-p26-setup.txt" -ForegroundColor Green }

Say "Secure Upload Gateway - P26 Google Cloud setup on $env:COMPUTERNAME"
Say "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')   Project: $Project   Location: $Location"
Say ''

# ---- prerequisites --------------------------------------------------------------------------
$bill = G "billing projects describe $Project --format=value(billingEnabled)"
if ($bill.text -notmatch 'True') { Say "Billing is not enabled on $Project (got: $($bill.text)). Enable it first."; Finish; exit 1 }
$num = (G "projects describe $Project --format=value(projectNumber)").text
$acct = ((cmd /c 'aws sts get-caller-identity --query Account --output text 2>&1') | Out-String).Trim()
if ($acct -notmatch '^\d{12}$') { Say 'AWS sign-in expired - run: aws login'; Finish; exit 1 }
$awsEnv = @{}; Get-Content (Join-Path $Root 'secrets\aws\aws.env') | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $awsEnv[$Matches[1]] = $Matches[2] } }
$suffix = ($awsEnv.S3_CLEAN_BUCKET -split '-')[-1]
$Bucket = "sug-replica-$suffix"
$Sa = "sug-replicator@$Project.iam.gserviceaccount.com"
$Pool = 'sug-aws-pool'; $Prov = 'sug-aws'
$RoleArn = "arn:aws:sts::${acct}:assumed-role/sug-replicator"
$ok = (cmd /c 'aws iam get-role --role-name sug-replicator --query Role.Arn --output text 2>&1') | Out-String
if ($ok -notmatch 'role/sug/sug-replicator') { Say 'AWS role sug-replicator not found - apply the P26 AWS plan first (aws-tf-plan.ps1 -Name p26).'; Finish; exit 1 }
Say "Project number: $num   AWS account: $acct   Bucket: gs://$Bucket"
Say ''

Say '== 1. APIs =='
Step 'enable storage, iam, iamcredentials, sts' (G 'services enable storage.googleapis.com iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com')

Say '== 2. Replica bucket =='
if ((G "storage buckets describe gs://$Bucket --format=value(name)").ok) { Say "  [OK] gs://$Bucket already exists" }
else { Step "create gs://$Bucket" (G "storage buckets create gs://$Bucket --location=$Location --uniform-bucket-level-access --public-access-prevention --default-storage-class=STANDARD") }
Step 'retention policy 7 days (unlocked)' (G "storage buckets update gs://$Bucket --retention-period=7d")

Say '== 3. Service account (create-only on the bucket) =='
if ((G "iam service-accounts describe $Sa --format=value(email)").ok) { Say "  [OK] $Sa already exists" }
else { Step "create $Sa" (G 'iam service-accounts create sug-replicator --display-name=SUG-replicator-write-only') }
Step 'roles/storage.objectCreator on the bucket only' (G "storage buckets add-iam-policy-binding gs://$Bucket --member=serviceAccount:$Sa --role=roles/storage.objectCreator")

Say '== 4. Workload Identity Federation (AWS -> Google, no Google key) =='
if ((G "iam workload-identity-pools describe $Pool --location=global --format=value(name)").ok) { Say "  [OK] pool $Pool already exists" }
else { Step "create pool $Pool" (G "iam workload-identity-pools create $Pool --location=global --display-name=SUG-AWS-pool") }
if ((G "iam workload-identity-pools providers describe $Prov --workload-identity-pool=$Pool --location=global --format=value(name)").ok) { Say "  [OK] provider $Prov already exists" }
else { Step "create AWS provider $Prov (account $acct, only role sug-replicator)" (G "iam workload-identity-pools providers create-aws $Prov --workload-identity-pool=$Pool --location=global --account-id=$acct --attribute-condition=`"attribute.aws_role=='$RoleArn'`"") }
$member = "principalSet://iam.googleapis.com/projects/$num/locations/global/workloadIdentityPools/$Pool/attribute.aws_role/$RoleArn"
Step 'allow only that AWS role to impersonate the service account' (G "iam service-accounts add-iam-policy-binding $Sa --role=roles/iam.workloadIdentityUser --member=$member")

Say '== 5. Credential configuration (no secret inside) =='
$cred = Join-Path $GDir 'replicator-wif.json'
Step 'write secrets\gcp\replicator-wif.json' (G "iam workload-identity-pools create-cred-config projects/$num/locations/global/workloadIdentityPools/$Pool/providers/$Prov --service-account=$Sa --aws --output-file=`"$cred`"")
"GCP_PROJECT=$Project`nGCS_REPLICA_BUCKET=$Bucket`nGCP_SERVICE_ACCOUNT=$Sa`n" | Set-Content -Path (Join-Path $GDir 'gcp.env') -Encoding ascii
Say ''
Say '== 6. Read back =='
(G "storage buckets describe gs://$Bucket --format=value(name,location,iamConfiguration.uniformBucketLevelAccess.enabled,iamConfiguration.publicAccessPrevention,retentionPolicy.retentionPeriod)").text -split "`n" | ForEach-Object { Say "  bucket: $_" }
(G "storage buckets get-iam-policy gs://$Bucket --format=value(bindings)").text -split "`n" | Select-Object -First 4 | ForEach-Object { Say "  bucket IAM: $_" }
(G "iam workload-identity-pools providers describe $Prov --workload-identity-pool=$Pool --location=global --format=value(state,attributeCondition)").text | ForEach-Object { Say "  provider: $_" }
Say ''
Say 'P26 setup finished.'
Finish
