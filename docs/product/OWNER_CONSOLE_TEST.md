# Platform-owner console — test record (same evidence as OWNER_CONSOLE_AUDIT.md)

The owner console lives at `/admin` in the operator dashboard; the API is under `/api/v1/admin/*`. It
requires a staff **admin** token. Navigation is hidden for analysts and auditors, but the **API** enforces
the restriction (test O1: an auditor gets 403, a customer token gets 401).

| Requirement (§6 of the brief)                                                                                   | Status                | Where                                                                                                                                                                                          |
| --------------------------------------------------------------------------------------------------------------- | --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Platform overview: users, organizations, projects, active keys, uploads, failures, data volume                  | COMPLETE_AND_VERIFIED | `GET /admin/overview`, `/admin`                                                                                                                                                                |
| New registrations over time; date ranges                                                                        | COMPLETE_AND_VERIFIED | daily series, 7/30/90 days                                                                                                                                                                     |
| Active users                                                                                                    | PARTIAL               | Last sign-in in the range only; per-day sign-in history is not recorded (stated on screen)                                                                                                     |
| API request volume                                                                                              | MISSING               | Not persisted; stated on screen rather than estimated                                                                                                                                          |
| Storage use by provider, replication success/failure                                                            | PARTIAL               | Replication job counts; data volume received. Per-provider byte totals are not shown.                                                                                                          |
| Worker, scanner and database status                                                                             | COMPLETE_AND_VERIFIED | Heartbeats on `/admin`; `/health` page (existing)                                                                                                                                              |
| Uptime                                                                                                          | MISSING               | Not measured reliably; not shown                                                                                                                                                               |
| Customer directory with owner, members, projects, uploads, last activity, status, recent failures               | COMPLETE_AND_VERIFIED | `/admin/organizations`, `/admin/organizations/:id`                                                                                                                                             |
| User directory (registration, last sign-in, memberships, status)                                                | COMPLETE_AND_VERIFIED | `/admin/customers`                                                                                                                                                                             |
| Account management                                                                                              | PARTIAL               | Suspend and reactivate an organization (reason required, confirmation, audited). Customer accounts can be deactivated through the existing staff user functions; there is no dedicated UI yet. |
| Security monitoring: blocked files, detections, auth failures, scanner/promotion failures, integrity mismatches | PARTIAL               | `/admin/security`: counts and top reasons. Rate-limit rejections are not persisted. There is no per-IP attack view.                                                                            |
| Operations: queues, stuck jobs, failed replication, last success, GCP status                                    | COMPLETE_AND_VERIFIED | `/admin/operations`; GCP shown as emulator-only                                                                                                                                                |
| Product analytics: adoption, uploads per customer, block reasons                                                | PARTIAL               | Uploads and blocked files per organization, onboarding steps per org. Funnel or drop-off analytics are not built.                                                                              |
| Administrative audit                                                                                            | COMPLETE_AND_VERIFIED | `admin.organization_viewed` and `admin.organization_status_changed` events                                                                                                                     |
| Never exposes file contents or secrets                                                                          | VERIFIED by test      | O2 checks that the responses contain no password or hash fields. File content is never read by these routes.                                                                                   |

Browser evidence: journey steps O1–O3 and screenshots 11–13 (see `END_TO_END_CUSTOMER_TEST.md`).

## Laptop run, 2026-11-30

Run by Claude in the Claude app's built-in browser against the laptop stack, signed in as the local staff admin.
That browser blocks the page's direct calls to `http://127.0.0.1:3001` (`ERR_BLOCKED_BY_CLIENT`). The dashboard's
`apps/dashboard/.env.local` sets `NEXT_PUBLIC_API_URL` to that address, so for this run the page's `fetch` was
redirected to the same-origin `/api/v1` proxy. The proxy forwards to the same API. In a normal browser the
direct calls work (the API's development CORS setting allows the origin).

| Check                                                                       | Result                                                                                  |
| --------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `/admin` overview: customers, organizations, uploads, workers, queues, GCP  | Shown with live data; GCP labelled emulator-only                                        |
| `/admin/organizations`, organization detail (view is audited)               | Shown; members, projects, limits and the blocked/review files (metadata only)           |
| `/admin/customers`                                                          | Shown with registration, last sign-in and memberships                                   |
| Suspend a test organization (reason, confirmation)                          | Suspended; its API key then got 401 for a new upload session and for a download         |
| Reactivate it                                                               | Reactivated; the same download returned 200                                             |
| Analyst and auditor accounts on `/api/v1/admin/*` (3 reads, 1 status write) | 403 for all; `/admin` page shows "Access restricted"; no owner link in their navigation |
| `/admin` without a staff session                                            | Redirected to `/login`                                                                  |

The confirmation dialogs were answered by replacing `window.confirm` in the page, so no browser dialog was
opened. The test organization was left active.

Defects found and fixed:

- **Active-key count.** "Projects / active keys" showed 5 / 3,192: the key count included every
  application, including operator and test applications. It now counts only keys of customer projects.
- **Worker list.** One row was shown for every worker instance ever started (dozens of stale rows). It
  now shows one row per service, with the number of running instances.

Both changes need the API to be rebuilt and restarted (`start-dashboard.ps1`); they were not re-checked in the
browser on the laptop. The heartbeat query was checked in PostgreSQL in the sandbox, and `p40-console.test.ts`
passed (15/15).

Not changed: the overview's upload-session and file counts are platform-wide, so they include operator and
test traffic as well as customers.
