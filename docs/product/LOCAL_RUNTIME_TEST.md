# Runtime test environment and results

## Where things ran

| Run                                                                                                                   | Environment                                                                            | Status                                                                             |
| --------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Unit tests (852)                                                                                                      | sandbox                                                                                | PASS 852/852                                                                       |
| API + replication integration (12 files, 123 tests, including P40 15/15)                                              | sandbox, PostgreSQL 16 loaded with the project schema plus migrations 016–017, moto S3 | PASS                                                                               |
| Browser journey (20 steps)                                                                                            | sandbox: API, scanner, decision and promotion workers, Next.js dev server              | PASS 20/20                                                                         |
| `next build` (production compile of all pages, including the new routes)                                              | sandbox                                                                                | PASS                                                                               |
| `scripts/release-verify.ps1` (CI-equivalent run with Docker, PostgreSQL 18, LocalStack, fake-gcs-server, full ClamAV) | **laptop**, 2026-11-30 14:39 IST                                                       | **PASS**: all 15 steps; 88/88 test files, 1,181 passed, 8 skipped (real-GCS tests) |
| Customer journey in the browser (sign-up → project → key → uploads → files → team → sign-out, cross-tenant)           | **laptop**, built-in browser of the Claude app, full ClamAV database                   | PASS, see the laptop section below                                                 |
| Owner console (`/admin`) in the browser                                                                               | laptop, built-in browser, staff admin                                                  | PASS, see [OWNER_CONSOLE_TEST.md](OWNER_CONSOLE_TEST.md) (laptop section)          |

## Sandbox stack used for the browser run

These are sandbox-only stand-ins, all on localhost:

- PostgreSQL 16 holding the project schema dump, with migrations 016 and 017 applied. The laptop uses
  PostgreSQL 18.
- moto S3 on :4566 instead of LocalStack, with the versioned buckets `sug-quarantine-local`,
  `sug-clean-local` and `sug-audit-local`.
- clamd on :3310 with a **one-signature EICAR database**.
- The services started from `dist/`, exactly as `scripts/start-dashboard.ps1` starts them: API on :3001,
  scanner, decision and promotion workers, and the Next.js dev server on :3000.
- The staff admin was created with `scripts/bootstrap-dashboard.mjs`. The password was generated at random,
  kept in a scratch file and never printed.

## Defects found by running the product, and fixed

| Defect                                                                   | Root cause                                                                                                                                                                            | Fix                                                                                                          | Regression evidence                                           |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------- |
| Reloading any operator page signed the operator out (development builds) | React StrictMode runs the session-restore effect twice. Both calls sent the same refresh token. The API rotates tokens and treats the second use as reuse, so it revoked the session. | `refreshOnce()` shares one in-flight refresh between all callers (`apps/dashboard/src/lib/auth/context.tsx`) | Browser: reload of `/overview` stays signed in; journey O1–O3 |
| Owner operations query failed (HTTP 500)                                 | `FILTER` applied to a non-aggregate expression                                                                                                                                        | `CASE WHEN status = 'QUEUED' …`                                                                              | `p40-console.test.ts` O2                                      |
| Owner console could not read job queues                                  | `sug_api` had no `SELECT` on `promotion_jobs` / `replication_jobs`                                                                                                                    | Read-only grant in migration 017                                                                             | O2                                                            |
| PDF unit test depended on qpdf's wording                                 | Assertion on message text                                                                                                                                                             | Asserts the fail-closed verdict                                                                              | unit suite                                                    |

## Laptop run, 2026-11-30

`release-verify.ps1` went from 4 failing steps (13:44) to PASS (14:39). What was wrong:

| Failure                                        | Root cause                                                                                                                                                                                              | Fix                                                                                                                           |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| OpenAPI and format checks                      | `docs/openapi.json` was not regenerated for the console and owner routes                                                                                                                                | Regenerated and formatted                                                                                                     |
| Docker step, port 3000                         | A second stack (`sug-prod-*`, `infrastructure/docker/docker-compose.prod.yml`) shares the Compose project name `docker` and held port 3000                                                              | `sug-prod-dashboard` stopped with the owner's approval (not removed). A separate project name for that file is recommended    |
| 22 audit, invariant, chaos and lifecycle tests | The development database `sug` has a broken audit-chain link at event 169610 (a `REORDER_A` test event, 2026-11-14, before this work). Tests that verify the whole chain fail on that database for good | `release-verify.ps1` now creates a fresh `sug_verify` database on every run, as CI does. `sug` is no longer used by the tests |
| 47 scanner tests                               | Development data in `sug`: scan jobs with a decision but no scan results; the cleanup in four suites tried to delete them and hit the foreign key                                                       | Fresh database, plus the cleanup query p13-concurrency and p14 already used                                                   |
| DB-01, DB-30                                   | Expected 15 migrations / 23 tables; migrations 016–017 add 2 migrations and 2 tables                                                                                                                    | Counts updated                                                                                                                |
| p15 "invalid rule fails the build"             | Two full `pnpm build` runs took 26 s on the laptop; default test timeout is 5 s                                                                                                                         | 120 s timeout; assertions unchanged                                                                                           |

The audit chain in the development database `sug` is still broken at 169610. It was not repaired: repairing it means rewriting audit history. The dashboard's audit verification will report it until the
owner decides to reset that local database.

### Defect found in the browser on the laptop

A wrong password on `/console/login` showed "fetch failed". Every 401 from the API to a request with a body
came back from the dashboard proxy as 503 (on every attempt before the fix). The proxy now buffers bodies up to 1 MiB and
streams larger ones (`apps/dashboard/src/app/api/v1/[...path]/route.ts`). After the fix: 8/8 correct 401 answers,
including 2 MB streamed upload bodies with a bad token. Two regression tests were added to
`apps/dashboard/tests/unit/proxy-route.test.ts`.

### Customer journey on the laptop

Run by Claude in the Claude app's built-in browser against the laptop stack (`start-dashboard.ps1`). Account,
project, key, team and file pages were used through the UI. Uploads were sent as HTTP calls from the page through
the dashboard's `/api/v1` proxy with the key created in the UI.

| Step                                                  | Result                                                                   |
| ----------------------------------------------------- | ------------------------------------------------------------------------ |
| Sign-up of customer A, onboarding checklist           | PASS                                                                     |
| Project with the Documents preset                     | PASS                                                                     |
| API key shown once; list shows the prefix only        | PASS                                                                     |
| Clean PDF (605 bytes)                                 | PROMOTED, `ALLOW · ALL_CHECKS_PASSED`; download byte-identical (SHA-256) |
| EICAR test file                                       | BLOCKED, `MALWARE_DETECTED` (ClamAV, full database); download refused    |
| Text renamed `statement.pdf`                          | IN_REVIEW, `MAGIC_EXTENSION_MISMATCH`; download refused                  |
| `setup.exe`                                           | Refused at session creation: `Extension '.exe' is explicitly blocked`    |
| File detail of the blocked file                       | Decision, artifact identity and 6 checks shown                           |
| Customer B opens A's project and file URLs            | "Project not found" / "File not found"                                   |
| `/api/v1/admin/*` with no token or a customer API key | 401                                                                      |
| A adds B as developer; B's view                       | B sees org A as developer, no project-creation form                      |
| Wrong password                                        | "Invalid e-mail or password" (after the proxy fix)                       |
| Sign-out, then `/console`                             | Back to sign-in                                                          |
| `/admin` without a staff session                      | Redirected to `/login`                                                   |

Findings not fixed: every console page has the operator title "Security Operations Console"; on a ~420 px wide
window the files table is cut off at the right.

## How to reproduce on the laptop

1. Run `powershell -ExecutionPolicy Bypass -File scripts\release-verify.ps1`. Docker Desktop must be running.
   This also applies migration 017 to the local `sug` database.
2. Run `powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1`. Then open
   `http://localhost:3000/` and sign up for a test account.
3. Optional: run the browser journey from this folder's [END_TO_END_CUSTOMER_TEST.md](END_TO_END_CUSTOMER_TEST.md).
   It needs Playwright: `npx playwright install chromium`.
