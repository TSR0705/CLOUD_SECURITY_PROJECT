# =============================================================================
# Secure Upload Gateway - commit the Track 5 + Track 4 work on branch frontend, push it, and
# fast-forward main to it (no merge commit, no rewritten history, no force push).
#
# Usage (project root, PowerShell, Windows git with your GitHub sign-in):
#   powershell -ExecutionPolicy Bypass -File scripts\git-publish.ps1
#
# Safety checks before anything is committed:
#   - must be on branch frontend, and origin/main and origin/frontend must already be contained in it
#   - staged files must not include secrets/, .env, Terraform state, tfvars, plans or the attack kit
#   - staged files must not contain AWS access keys, private keys, or any pattern listed in the
#     git-ignored scripts/.publish-denylist.local (account IDs, personal e-mail addresses)
# If a check fails, the files are unstaged again (your working files are not touched) and it stops.
# =============================================================================
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
function Git([string]$a) { $o = cmd /c "git $a 2>&1"; $o | ForEach-Object { Write-Host "  $_" }; return ($LASTEXITCODE -eq 0) }
function GitOut([string]$a) { return ((cmd /c "git $a 2>&1") | Out-String).Trim() }
function Stop-With([string]$m) { Write-Host $m -ForegroundColor Red; exit 1 }

Write-Host "`n==== 1/5  Checks ====" -ForegroundColor Cyan
$branch = GitOut 'rev-parse --abbrev-ref HEAD'
if ($branch -ne 'frontend') { Stop-With "Current branch is '$branch', expected 'frontend'." }
if (-not (Git 'fetch origin')) { Stop-With 'git fetch failed - check your internet / GitHub sign-in.' }
cmd /c 'git merge-base --is-ancestor origin/main HEAD'
if ($LASTEXITCODE -ne 0) { Stop-With 'origin/main has commits that are not in frontend - stopping so nothing is overwritten.' }
cmd /c 'git rev-parse --verify --quiet origin/frontend >nul 2>&1'
if ($LASTEXITCODE -eq 0) {
  cmd /c 'git merge-base --is-ancestor origin/frontend HEAD'
  if ($LASTEXITCODE -ne 0) { Stop-With 'origin/frontend has commits that are not local - stopping so nothing is overwritten.' }
}

Write-Host "`n==== 2/5  Stage and scan ====" -ForegroundColor Cyan
if (-not (Git 'add -A')) { Stop-With 'git add failed.' }
$staged = (GitOut 'diff --cached --name-only') -split "`r?`n" | Where-Object { $_ }
$badPath = $staged | Where-Object { $_ -match '(^|/)secrets/|(^|/)\.env$|\.tfstate|terraform\.tfvars$|\.tfplan$|demo-attack-kit' }
if ($badPath) { cmd /c 'git reset -q'; Stop-With ("Refusing to commit: " + ($badPath -join ', ')) }
# Generic secret patterns. Account IDs and personal e-mail fragments are kept out of the repository:
# put one regex per line in scripts/.publish-denylist.local (git-ignored) to add them.
$rx = 'AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY'
$deny = Join-Path $PSScriptRoot '.publish-denylist.local'
if (Test-Path -LiteralPath $deny) {
  $extra = Get-Content -LiteralPath $deny | Where-Object { $_ -and -not $_.StartsWith('#') }
  if ($extra) { $rx = $rx + '|' + ($extra -join '|') }
}
$hits = @()
foreach ($f in $staged) {
  if ($f -eq 'scripts/git-publish.ps1') { continue }   # contains the search patterns themselves
  if ((Test-Path -LiteralPath $f -PathType Leaf) -and ((Get-Item -LiteralPath $f).Length -lt 5MB) -and ($f -notmatch '\.(docx|pptx|pdf|png|jpg|zip)$')) {
    if (Select-String -LiteralPath $f -Pattern $rx -Quiet) { $hits += $f }
  }
}
if ($hits) { cmd /c 'git reset -q'; Stop-With ("Possible secret or personal data in: " + ($hits -join ', ') + ' - nothing committed.') }
Write-Host "  $($staged.Count) files staged; no secrets found." -ForegroundColor Green
Write-Host ('  ' + ((GitOut 'diff --cached --shortstat'))) 

Write-Host "`n==== 3/5  Commit ====" -ForegroundColor Cyan
$msg = @'
feat: Track 5 operator dashboard and Track 4 AWS deployment (P24-P25)

Track 5 (P31, P33, P34): Next.js operator dashboard with 12 role-restricted screens on live
data, dashboard API (services/api/src/dashboard), standing decision + promotion workers,
migration 015 (audited user administration, review function, telemetry), magic-byte,
archive-entry and web-shell YARA detection, 47-file demo attack kit generator, laptop test
script with a dedicated sug_test database.

Track 4 (P24-P25, AWS ap-southeast-2): Terraform for budgets + cost-anomaly alerts, three
private versioned S3 buckets (audit with Object Lock) and least-privilege IAM roles reached
only via sts:AssumeRole; services use temporary credentials (resolveS3ConnectionOptions);
start-dashboard.ps1 -Aws; verification, end-to-end and evidence scripts with their outputs
in docs/track4 (19/19 IAM checks; attack kit: same 47 outcomes on real S3).
Google Cloud P26-P27 scripts added; not run yet (billing not active).

Report and final review deck in docs/track5.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01NM6HMsNrdE5tt6Qa9dELAp
'@
$mf = Join-Path $env:TEMP 'sug-commit-msg.txt'
[IO.File]::WriteAllText($mf, $msg.Replace("`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
if (-not (Git "commit -q -F `"$mf`"")) { Stop-With 'git commit failed (nothing was pushed).' }
Git 'log --oneline -1' | Out-Null

Write-Host "`n==== 4/5  Push frontend ====" -ForegroundColor Cyan
if (-not (Git 'push origin frontend')) { Stop-With 'Push of frontend failed - the commit is safe locally; send this output to Claude.' }

Write-Host "`n==== 5/5  Fast-forward main and push ====" -ForegroundColor Cyan
if (-not (Git 'checkout -q main')) { Stop-With 'Could not switch to main.' }
$okMerge = Git 'merge --ff-only frontend'
if ($okMerge) { $okPush = Git 'push origin main' } else { $okPush = $false }
Git 'checkout -q frontend' | Out-Null
if (-not $okMerge) { Stop-With 'main could not be fast-forwarded; nothing was changed on main.' }
if (-not $okPush) { Stop-With 'Push of main failed - send this output to Claude.' }
Write-Host ''
Git 'log --oneline -3 main' | Out-Null
Git 'status -sb' | Out-Null
Write-Host "`nDone: frontend and main are on GitHub at the same commit." -ForegroundColor Green
