# Repository Audit — Secure Upload Gateway

Audit date: 2026-11-30. Auditor: Claude (Cowork), at the request of the project owner.
Scope: the laptop working copy `CLOUD_SECURITY_PROJECT`, branch `frontend`, reproduced byte-for-byte in a
Linux sandbox from a `git bundle` plus the uncommitted diff and untracked files.

Companion documents: [FEATURE_COMPLETION_MATRIX.md](FEATURE_COMPLETION_MATRIX.md),
[ARCHITECTURE_GAP_ANALYSIS.md](ARCHITECTURE_GAP_ANALYSIS.md),
[SECURITY_GAP_ANALYSIS.md](SECURITY_GAP_ANALYSIS.md),
[IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md), [PROJECT_PROGRESS.md](PROJECT_PROGRESS.md).

## 1. Git state

| Item                                       | Value                                                                             |
| ------------------------------------------ | --------------------------------------------------------------------------------- |
| Branch                                     | `frontend`                                                                        |
| HEAD                                       | `1121626` "feat: Track 5 operator dashboard and Track 4 AWS deployment (P24-P25)" |
| `main` / `origin/main` / `origin/frontend` | all at `1121626` (fast-forwarded by `scripts/git-publish.ps1`)                    |
| Uncommitted changes found at audit start   | 8 modified, 10 untracked paths (see below)                                        |

The uncommitted changes present **before** this session's work were not made in this session and were left
untouched: `.dockerignore`, `apps/dashboard/next.config.ts`, `docs/openapi.json`,
`docs/track5/TRACK5_DELIVERY_REPORT.md`, `packages/scanner/rules/rules_manifest.json`,
`services/api/src/app.ts`, `services/api/src/routes/user-auth.ts`, `tests/integration/db/invariants.test.ts`,
and new `apps/dashboard/Dockerfile`, `apps/dashboard/src/app/api/{health,v1}/`,
`apps/dashboard/tests/unit/proxy-route.test.ts`, `docs/deployment.md`,
`infrastructure/docker/docker-compose.prod.yml`, `infrastructure/docker/migrate.Dockerfile`,
`services/api/Dockerfile`, `services/promotion/Dockerfile`, `scripts/show-file-journey.ps1`.
They must be reviewed by the owner before the next commit; the checks below ran **with** them applied.

## 2. Structure (pnpm workspace, TypeScript 6, Node 24 target)

| Area                         | Path                                                                                               | Notes                                                                                            |
| ---------------------------- | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| API (Fastify)                | `services/api`                                                                                     | upload sessions, streaming upload, files, scans, decisions, policy, audit, user auth, rate limit |
| Scanner worker               | `services/scanner`                                                                                 | ClamAV + YARA-X + archive + format checks, PostgreSQL queue                                      |
| Decision + promotion workers | `services/promotion`                                                                               | deterministic R1–R7, exact-artifact promotion, AES-256-GCM                                       |
| Replication worker           | `services/replication`                                                                             | was a 17-line stub; implemented in this session (P27)                                            |
| Libraries                    | `packages/{audit,crypto,decision-engine,policy-engine,scanner,security-engine,shared,storage,sdk}` |                                                                                                  |
| Dashboard                    | `apps/dashboard` (Next.js)                                                                         | Track 5 operator console                                                                         |
| Database                     | `migrations/001–015` (+ `016` added this session)                                                  | 6 DB roles, RLS on `cloud_objects`                                                               |
| AWS IaC                      | `infrastructure/aws`                                                                               | P24 budgets/anomaly, P25 S3 + IAM — applied and verified (Track 4)                               |
| GCP IaC                      | `infrastructure/gcp`                                                                               | was empty (`.gitkeep`); written in this session, not yet applied                                 |
| CI                           | `.github/workflows/ci.yml`                                                                         | format, lint, typecheck, YARA, build, OpenAPI, compose stack, migrations, tests                  |
| Observability                | `infrastructure/observability`                                                                     | empty (`.gitkeep`)                                                                               |

## 3. Checks run in this audit (sandbox, 2026-11-30)

| Command                                                               | Result                                               | Notes                                                                                        |
| --------------------------------------------------------------------- | ---------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `pnpm install --frozen-lockfile`                                      | PASS                                                 |                                                                                              |
| `pnpm run typecheck` (`tsc -b`)                                       | PASS                                                 | before and after this session's changes                                                      |
| `pnpm run lint`                                                       | PASS                                                 | before and after                                                                             |
| `pnpm run format:check`                                               | PASS                                                 | before and after                                                                             |
| `pnpm run openapi:check`                                              | PASS                                                 | `docs/openapi.json` up to date                                                               |
| `pnpm run rules:validate`                                             | PASS                                                 | all YARA-X rules compile                                                                     |
| Unit suites (`tests/unit`, `apps`, `packages`, `services`) — baseline | 807/825, then 824/825 after `scripts/gen-secrets.sh` | 17 failures were missing gitignored dev secrets; 1 was environment-dependent (below)         |
| Unit suites — after this session                                      | **852/852 PASS**                                     | +27 new tests; 1 brittle assertion fixed                                                     |
| `pnpm audit --prod`                                                   | 14 advisories (2 high, 6 moderate, 6 low)            | see SECURITY_GAP_ANALYSIS §5                                                                 |
| Integration suites (`tests/integration`, `tests/security`)            | NOT fully re-run                                     | need Docker (PostgreSQL 18, LocalStack, fake-gcs-server, ClamAV), unavailable in the sandbox |
| New P27 integration suite on PostgreSQL 16 schema                     | **9/9 PASS**, 3 consecutive runs                     | then `invariants.sql`: 0 violations                                                          |

The environment-dependent unit test (`format-checks.test.ts`, truncated PDF) asserted qpdf's exact wording.
With qpdf installed the verdict was still `ERROR`/`PDF_MALFORMED` (fail-closed) but the message differed. The
assertion now checks the verdict and that an error message exists; it no longer depends on which code path
produced the text.

Integration evidence that exists from earlier sessions (`docs/track4/*`, `P23_FINAL_CLOSURE_REPORT.md`) was
not re-verified today and is cited only as prior evidence.

## 4. Cloud status at audit start

AWS (P24/P25): applied and verified on 2026-11-18/19 — `docs/track4/p25-verify.txt` (19/19 checks),
`docs/track4/aws-e2e-results.txt` (47/47 files same outcome as the local sandbox). Not re-run today.

GCP: **not implemented**. `infrastructure/gcp` held only `.gitkeep`; `services/replication` exported a name and
version only; no GCS storage provider existed (only the P2 assumption tests that call fake-gcs-server's JSON
API directly). The earlier GCP project `secure-upload-gateway` was blocked by billing. The owner has now
authorised the existing project `rolebasedauth0705` (no organisation) for SUG-prefixed resources.
