# Track 5 — Dashboard delivery report (P31–P34)

Status: built and verified in an isolated sandbox (PostgreSQL 16 + moto S3 + clamd), then copied into
`CLOUD_SECURITY_PROJECT`. Nothing was committed or pushed, and no cloud resources were created.
Track 4 (AWS/GCP) is untouched.

## 1. Screens (all live data from the gateway API)

| Route       | Screen                                         | Data source                                                       |
| ----------- | ---------------------------------------------- | ----------------------------------------------------------------- |
| /overview   | Overview                                       | `GET /api/v1/dashboard/overview`, `/dashboard/files`              |
| /upload     | Upload Center                                  | real session → PUT to quarantine → scan → decision → promotion    |
| /files      | File Explorer                                  | `/dashboard/files`, `/dashboard/files/metrics`                    |
| /threats    | Threat Detection (ref 3)                       | `/threats/metrics`, `/scans`, `/scans/rescan`                     |
| /quarantine | Quarantine Operational / Management (ref 6, 7) | `/quarantine/*`, `/security-decisions/:id/review`                 |
| /storage    | Trusted Storage (ref 4)                        | `/storage/*` (integrity re-verified by decrypting)                |
| /policies   | Security Policies (new)                        | `/dashboard/policies/*`                                           |
| /audit      | System Audit Log (ref 5)                       | `/audit/metrics`, `/audit/logs`, `/audit/verify`, `/audit/export` |
| /analytics  | Analytics & Reports (ref 1)                    | `/analytics/summary`, `/reports/*`                                |
| /users      | User Management (ref 2)                        | `/users` (admin only)                                             |
| /health     | System Health (ref 9)                          | `/health/telemetry`, `/health/events`                             |
| /settings   | Settings (ref 8)                               | `/settings` (policy fields create a new policy version)           |

## 2. Security model kept intact

- **JWT on every route.** Every dashboard API route needs a dashboard JWT and checks the role (admin, analyst or auditor). The UI shows "Access restricted" for routes outside a user's role, and the API enforces the same rule.
- **User administration.** The `sug_api` role has **no** INSERT or UPDATE on `users.role`, `password_hash` or `is_active` (the P22 invariant). User create, update and delete go through the SECURITY DEFINER functions `dashboard_user_create`, `dashboard_user_update` and `dashboard_user_delete`. These functions:
  - re-check that the caller is an active admin;
  - refuse self-demotion, self-lock and self-delete;
  - keep at least one active admin;
  - revoke the user's sessions;
  - write the audit event in the same transaction.
- **Human review.** Reviews go through `sd_record_human_review`. `sug_api` still cannot INSERT into `security_decisions`. The function blocks ERROR→ALLOW and critical BLOCK→ALLOW, and a decision can only be superseded once.
- **Policies.** Every policy change, whether from Settings or Policies, goes through PolicyService:
  - zod validation;
  - a canonical SHA-256 hash;
  - a new immutable version.

  No-op versions are refused.

- **Rate limit.** Requests are rate-limited per verified dashboard user (600/min) instead of per proxy IP. Anonymous and API-key traffic stays at 100/min per IP.

## 3. Missing backend / known limitations (not faked in the UI)

- Webhooks, LDAP/AD and e-mail notifications are not implemented. The UI shows them as "Not Configured" or locked.
- There is no automatic retention purge job. The retention values are only stored.
- The storage quota is a reporting threshold only. It is not enforced.
- Roles are Admin, Analyst and Auditor. There are no Operator or Viewer roles.
- The per-file ceiling is 50 MB, set by the gateway policy schema.
- Dashboard uploads use the console application's API key. The acting user is recorded in the audit log.
- Promotion jobs that failed before migration 015 need a manual reset. There is no UI for that.
- Google Fonts load from fonts.googleapis.com. When offline, the system font is used.

## 4. Tests and checks run in the sandbox

- `tsc -b` (whole repo): passes.
- `eslint .`: no errors.
- `next build`: passes for all 18 routes.
- `prettier`: clean on the changed files.
- `vitest run`: 1103 passed, 10 failed, 9 skipped.
  - All 10 failures depend on the sandbox environment, not on this change:
    - PG16 has no built-in `uuidv7` (DB-04, DB-30).
    - The tests expect the docker `sug-clamav` and `sug-scanner` containers (p14 ×5, P22 docker).
    - There is no GCS emulator (storage assumptions).
    - The sandbox EICAR signature name differs (lifecycle Path 2).
    - The system qpdf message differs (format-checks).
- New tests:
  - `tests/integration/api/p31-dashboard.test.ts` (9 tests). These run against real PostgreSQL **as sug_api**.
  - `apps/dashboard/tests/unit/*` (21 tests): API client refresh/retry, service endpoints, components without mock data, and file utilities.
- Playwright on the production build:
  - All 12 screens were screenshotted.
  - Interactions checked:
    - real upload (promoted, and EICAR blocked);
    - decision filter;
    - inspection modal;
    - events timeframe;
    - notifications;
    - policy diff and rejected invalid edit;
    - quarantine status filter;
    - CSV export;
    - health refresh;
    - the analyst role gate;
    - iPhone 13 layout with no horizontal overflow.

## 5. Visual differences from the references

- Each KPI change pill shows "—" when the previous period has no data, instead of a made-up percentage.
- Peak pills show real values: % change against the previous bucket, or the raw count when there is nothing to compare with.
- File IDs are `#FL-<last 8 hex of UUID>`.
- The gauge pill shows `87.5%`, not `+87.5%`.
- There is a new Security Policies screen. It has no reference image and follows the same design language.

## 6. Files

- 134 files added or changed.
- 47 files removed: mock data, fixtures and the tests built on them, plus replaced components.
- Main new modules:
  - `migrations/015_p31_dashboard.sql`
  - `services/api/src/dashboard/*`
  - `services/promotion/src/{decision-worker,main}.ts`
  - `packages/shared/src/heartbeat.ts`
  - `scripts/bootstrap-dashboard.mjs`
  - `apps/dashboard/src/**`

## 7. How to run (PowerShell, from the project root)

```powershell
pnpm install
pnpm db:migrate                      # applies 015_p31_dashboard
pnpm build
$env:SUG_ADMIN_EMAIL="you@example.com"; $env:SUG_ADMIN_PASSWORD="<12+ chars, Aa1>"; $env:SUG_ADMIN_NAME="Your Name"
node scripts/bootstrap-dashboard.mjs # admin user + console app + policy + upload key
node services/api/dist/server.js     # API on :3001
node services/scanner/dist/index.js  # scanner worker
node services/promotion/dist/main.js # decision + promotion workers
cd apps/dashboard; $env:SUG_API_URL="http://127.0.0.1:3001"; pnpm dev   # http://localhost:3000
```
