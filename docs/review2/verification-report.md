# Secure Upload Gateway — Review 2 Verification Report

Date of verification: **5 November 2026** (IST). Prepared alongside `Secure_Upload_Gateway_Review_2.pptx`.

## 1. Code under test

| Item                | Value                                                                                                                                            | Source                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------ |
| Branch              | `main`                                                                                                                                           | `git branch --show-current` (laptop) |
| HEAD                | `aafc5875014e3c6e256fd1bc352bbd4e3f992f33` — "Merge branch 'phase/23-multi-tenant-isolation' into main"                                          | `git log` (laptop + sandbox clone)   |
| P23 merge           | merged (`aafc587` merges `bfa95b0`, which follows `7f9f2ae`)                                                                                     | `git log --oneline`                  |
| Uncommitted changes | `M packages/scanner/rules/rules_manifest.json` (regenerated `signatureVersion`/`rulesGitRevision`/`generatedAt`; `rulesContentSha256` unchanged) | `git status --short`, `git diff`     |
| Effect on evidence  | None on behaviour: the YARA rule files themselves are unchanged. The sandbox run used a clean clone of the committed HEAD (no local change).     | —                                    |

## 2. Environments

| Environment                                             | Details                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Laptop** (TSR-LAPTOP, Windows, Docker Desktop 29.8.2) | Documented Compose stack: `postgres:18-alpine` (PostgreSQL 18.6), `localstack/localstack:3.8.1` (Community edition, S3 only), `fsouza/fake-gcs-server:1.56.1`, `clamav/clamav:1.4.6`, `docker-scanner` (scanner image built ~2 weeks earlier, not rebuilt). Commands run via `docs/review2/run-review2-evidence.ps1`; logs in `docs/review2/evidence-logs/`.                       |
| **Sandbox** (Linux cloud container)                     | `git clone` of the repository bundle, `main` @ `aafc587`; Node **22.23.4** (project pins Node 24 — Node 24 could not be installed because nodejs.org is not reachable from the sandbox), pnpm 12.5.1, `pnpm install --frozen-lockfile`, secrets generated with `scripts/gen-secrets.sh`. Docker Hub was blocked from the sandbox, so no service containers could be started there. |

## 3. Commands executed and results

| #   | Command                                                                                                                              | Where   | Exit              | Result                                                                                                                                         |
| --- | ------------------------------------------------------------------------------------------------------------------------------------ | ------- | ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `docker compose --env-file .env -f infrastructure/docker/docker-compose.yml up -d --wait postgres localstack fake-gcs-server clamav` | Laptop  | 0                 | 4 containers Healthy                                                                                                                           |
| 2   | `… exec -T localstack sh /etc/localstack/init/ready.d/init-s3.sh`                                                                    | Laptop  | 0                 | 3 versioned buckets ensured                                                                                                                    |
| 3   | `corepack pnpm db:migrate`                                                                                                           | Laptop  | 0                 | "No migrations to run!" (schema already at 014)                                                                                                |
| 4   | `SCANNER_POLL_INTERVAL_MS=0 … up -d --wait --wait-timeout 180 scanner`                                                               | Laptop  | 0                 | sug-scanner Healthy                                                                                                                            |
| 5   | `… compose ps`                                                                                                                       | Laptop  | 0                 | 5 services healthy; ports bound to 127.0.0.1                                                                                                   |
| 6   | `curl.exe -s http://127.0.0.1:4566/_localstack/health`                                                                               | Laptop  | 0                 | `"s3": "running"`, `"edition": "community"`, `"version": "3.8.1"`                                                                              |
| 7   | `corepack pnpm format:check`                                                                                                         | Laptop  | 0                 | "All matched files use Prettier code style!"                                                                                                   |
| 8   | `corepack pnpm lint`                                                                                                                 | Laptop  | 0                 | no findings                                                                                                                                    |
| 9   | `corepack pnpm typecheck` / `pnpm exec tsc -b`                                                                                       | Laptop  | 0 / 0             | clean                                                                                                                                          |
| 10  | `pnpm format:check`, `pnpm lint`, `pnpm typecheck`                                                                                   | Sandbox | 0, 0, 0           | clean                                                                                                                                          |
| 11  | `pnpm exec vitest run tests/unit`                                                                                                    | Sandbox | **1**             | **49 files: 48 passed, 1 failed. 797 tests: 796 passed, 1 failed, 0 skipped.** Duration 23.99 s                                                |
| 12  | same test file with `qpdf` removed from PATH                                                                                         | Sandbox | 0                 | 33/33 pass — the single failure is environment-specific (see §4.1)                                                                             |
| 13  | `vitest run tests/unit/promotion --reporter=tree`                                                                                    | Sandbox | 0                 | 22/22 passed                                                                                                                                   |
| 14  | `vitest run tests/unit/decision-engine/property.test.ts --reporter=tree`                                                             | Sandbox | 0                 | 2/2 passed (10,000- and 1,000-iteration properties)                                                                                            |
| 15  | `vitest run tests/unit/crypto/security-invariants.test.ts tests/unit/crypto/crypto-03-aad-binding.test.ts`                           | Sandbox | 0                 | 21/21 passed                                                                                                                                   |
| 16  | `vitest run tests/unit/crypto`                                                                                                       | Sandbox | 0                 | 8 files, 83/83 passed                                                                                                                          |
| 17  | `vitest run tests/unit/audit/verify.test.ts`                                                                                         | Sandbox | 0                 | 13/13 passed                                                                                                                                   |
| 18  | `vitest run tests/unit/security-engine/archive.test.ts` (+ audit)                                                                    | Sandbox | 0                 | 3 files, 57/57 passed; archive alone 28/28                                                                                                     |
| 19  | `corepack pnpm exec vitest run --reporter=verbose --reporter=json …` (full suite: unit + integration + security)                     | Laptop  | **none recorded** | **Interrupted** (log ends with `^C`, no exit line). Before interruption: **21 passed, 1 failed** (see §4.2). No JSON results file was written. |
| 20  | `corepack pnpm db:invariants` (before / after chaos)                                                                                 | Laptop  | —                 | **Not executed** in this session                                                                                                               |
| 21  | `corepack pnpm chaos`                                                                                                                | Laptop  | —                 | **Not executed** in this session                                                                                                               |
| 22  | DB / S3 read-only evidence queries (`evidence-queries.sql`, `evidence-s3.sh`)                                                        | Laptop  | —                 | **Not executed** in this session                                                                                                               |

Note on capture: in the first laptop run, multi-command steps (`git … && …`, `node -v && …`, `clamscan --version && …`) logged only the last command's output because of `cmd` redirection precedence. The runner was fixed and `docs/review2/provenance.ps1` re-captures those steps; it has not been run yet. The git facts above were confirmed independently from the repository.

## 4. Findings

### 4.1 Environment-sensitive unit test

`tests/unit/security-engine/format-checks.test.ts › returns ERROR and PDF_MALFORMED for truncated PDF missing %%EOF` asserts the error text contains `Missing %%EOF`. With qpdf 11.9.0 on PATH the error text is qpdf's own diagnostic, so the assertion fails; without qpdf the test passes. The production outcome (`ERROR` / `PDF_MALFORMED`) is correct in both cases — only the message assertion differs. Evidence: `evidence-logs/sandbox-qpdf-sensitivity.log`.

### 4.2 audit-01 returned INVALID on the laptop

`tests/integration/audit/p21-audit.test.ts › audit-01 › verifies unbroken audit chain directly via database stream and API` failed with `expected 'INVALID' to be 'VALID'`. In the same run, the nine tamper-detection / checkpoint tests (audit-02 … audit-04) passed. The P23 closure report (§3.1, item 1) documents a cause producing this symptom: LocalStack Community keeps S3 state in memory, so a container restart drops signed checkpoints while PostgreSQL still references them and the verifier fails closed. The containers had been (re)started ~9 minutes before the run. **Root cause not confirmed in this session.** Resolving it may require resetting local state (`docker compose down -v`), which is destructive and was not done.

### 4.3 Documentation discrepancy

`docs/evidence/p23/chaos-run-summary.md` says "PostgreSQL 16"; the compose file and the running container are PostgreSQL 18 (18.6).

### 4.4 Previously reported figures not reproduced

`P23_FINAL_CLOSURE_REPORT.md` (20-Oct-2026) reports 76 files / 1,076 tests passing, 16/16 invariants, 5/5 chaos scenarios and a 1,000-upload run (167.2 uploads/s, p50 283 ms). None of these were re-executed today, so the deck does **not** present them as current results. The throughput figure is a single local run of upload ingestion only (not scanning) and should not be treated as a benchmark.

## 5. What is needed to complete verification

Run, from the project root in a standalone PowerShell window:

```powershell
powershell -ExecutionPolicy Bypass -File docs\review2\run-review2-evidence.ps1
powershell -ExecutionPolicy Bypass -File docs\review2\provenance.ps1
```

Then rows 19–22 can be filled in and the results slides updated.

## 6. Update — live demo on the laptop (06-Nov-2026)

`node docs\review2\demo\sug-demo.mjs all` was run on TSR-LAPTOP against the Compose stack (PostgreSQL 18.6, ClamAV 1.4.6, YARA-X 1.20.0, Node 24.14.0). Console output was pasted by the user; excerpt in `evidence-logs/laptop-demo-2026-11-06.txt`.

| Step                                                                                 | Result                                                                                                                                                                                                                                                                   |
| ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Health, API `/healthz` `/readyz`                                                     | 200 / 200                                                                                                                                                                                                                                                                |
| Clean PDF: session → upload (202, QUARANTINED) → scan (all findings PASS) → decision | **ALLOW, R7, risk 0**                                                                                                                                                                                                                                                    |
| Clean PDF: promotion                                                                 | **Not reached** — bug in the first version of the demo script (it called `enqueueEligiblePromotionJobs`, whose 100-job batch was filled by older un-promoted test decisions). Script fixed to enqueue only the demo decision; re-run pending. Gateway code not involved. |
| EICAR: scan                                                                          | `scanner.clamav` FAIL / MALWARE_DETECTED / CRITICAL, signature `Eicar-Test-Signature`                                                                                                                                                                                    |
| EICAR: decision and enforcement                                                      | **BLOCK, R3, risk 100**; 0 promotion jobs; 0 clean objects; `files.status` BLOCKED; download HTTP 400                                                                                                                                                                    |
| Identity tuple                                                                       | upload, findings and decision share the same version_id / SHA-256 / size; read-only re-fetch hash matches                                                                                                                                                                |

Side effect of the first script version: about 200 older ALLOW test decisions now have QUEUED promotion jobs. Nothing runs these jobs in P23, so they are inert.
