# =============================================================================
# SUG Review 2 — Demo 3 (exact-artifact / TOCTOU) and Demo 4 (failure safety)
# Runs ONLY existing repository tests and scripts, one block at a time.
# Usage (project root, after demo-prep.ps1):
#   powershell -ExecutionPolicy Bypass -File docs\review2\demo\demo-3-4-tests.ps1
#   powershell -ExecutionPolicy Bypass -File docs\review2\demo\demo-3-4-tests.ps1 -Full   # also runs the full suite at the end
# =============================================================================
param([switch]$Full)
$Root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
Set-Location $Root

function Block($title, $say) {
  Write-Host "`n================================================================================" -ForegroundColor DarkGray
  Write-Host "  $title" -ForegroundColor Cyan
  Write-Host "  SAY: $say" -ForegroundColor Magenta
  Write-Host "================================================================================" -ForegroundColor DarkGray
}
function Wait-Enter { Read-Host '  (Enter to run)' | Out-Null }

Block 'DEMO 3a — Exact-artifact promotion against real LocalStack S3 (P20 integration suite)' `
  'Version replaced -> promoter still publishes only the approved version; version deleted -> no promotion; hash or size differs -> HASH_MISMATCH / SIZE_MISMATCH, zero clean writes.'
Wait-Enter
& corepack pnpm exec vitest run tests/integration/promotion/p20-promotion.test.ts --reporter=tree

Block 'DEMO 3b — The decision itself is bound to the identity (rule R1, randomised)' `
  'If any finding was produced for a different version, hash or size, the engine can never answer ALLOW — checked on 1,000 random tamper cases.'
Wait-Enter
& corepack pnpm exec vitest run tests/unit/decision-engine/property.test.ts --reporter=tree

Block 'DEMO 4a — Chaos suite: worker crash, DB rollback, client abort, duplicate claims, concurrent tenants' `
  'Expected property first: a failure must never create a trusted write, an orphan row, a duplicate job or a cross-tenant leak.'
Wait-Enter
& corepack pnpm exec vitest run tests/integration/chaos.test.ts --reporter=tree

Block 'DEMO 4b — Scanner failure is never treated as clean (simulated clamd connection drop + unreachable daemon)' `
  'If ClamAV drops the connection mid-scan or is unreachable, the result is ERROR, and ERROR can never become ALLOW (rule R2).'
Wait-Enter
& corepack pnpm exec vitest run tests/integration/scanner/p14-clamav.test.ts -t "fails closed with ERROR when clamd" --reporter=tree

Block 'DEMO 4c — SQL invariants over the whole database (16 checks)' `
  'These queries look at everything ever written: no clean object without an ALLOW decision, unbroken audit hash chain, tenant consistency, identical hashes from upload to clean storage.'
Wait-Enter
& corepack pnpm db:invariants

if ($Full) {
  Block 'DEMO 4d — Full regression suite (unit + integration + security), ~90 s' `
    'Overall test summary on the code we are presenting.'
  Wait-Enter
  & corepack pnpm exec vitest run
}
Write-Host "`nDone." -ForegroundColor Green
