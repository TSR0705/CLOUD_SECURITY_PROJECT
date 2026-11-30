# Product readiness audit — 2026-11-30

Statuses: COMPLETE_AND_VERIFIED · IMPLEMENTED_BUT_UNVERIFIED · PARTIAL · MISSING · BROKEN · BLOCKED.

"Verified" means a command or browser run recorded in this folder. Runtime evidence comes from the
**sandbox** (Linux, PostgreSQL 16 with the project schema, moto S3, clamd with an EICAR-only signature
database), not from the laptop; see [LOCAL_RUNTIME_TEST.md](LOCAL_RUNTIME_TEST.md). Integration evidence
comes from `tests/integration/api/p40-console.test.ts` (15/15), run against the least-privileged `sug_api`
role.

## State before this work (inspected in the code)

| Area                    | Finding                                                                                                                                                                                     |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Users                   | Only staff roles `admin`/`analyst`/`auditor` (`migrations/001_types.sql`). No registration route.                                                                                           |
| Tenants                 | `applications`, created only by `scripts/bootstrap-dashboard.mjs` or operators.                                                                                                             |
| API keys                | Created by script; no create/revoke/rotate API for customers (`services/api/src/routes/*` had none).                                                                                        |
| Customer UI             | None. `apps/dashboard` is an operator console. `/` redirected to `/login`.                                                                                                                  |
| Owner view of customers | None. No concept of a customer separate from staff.                                                                                                                                         |
| Webhooks                | Columns exist (`applications.webhook_url`, `webhook_secret`); `dashboard/settings.ts` says delivery does not exist.                                                                         |
| Defect found at runtime | Reloading any operator page signed the operator out in development builds (two concurrent refresh calls tripped token-reuse detection). Fixed in `apps/dashboard/src/lib/auth/context.tsx`. |

## The 22 questions

| #   | Question                                   | Status now                                                                                                                | Evidence                                                                                                                                                        |
| --- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | Can a new user register?                   | COMPLETE_AND_VERIFIED                                                                                                     | `POST /api/v1/console/register`, `/console/signup`; tests C1, journey J2                                                                                        |
| 2   | Can the user verify their identity?        | MISSING                                                                                                                   | No e-mail verification; the sign-up page says so. Needs an e-mail provider (approval).                                                                          |
| 3   | Log in and log out?                        | COMPLETE_AND_VERIFIED                                                                                                     | `/console/login`, refresh-cookie rotation, `POST /console/logout`; C2, J15                                                                                      |
| 4   | Create an organization?                    | COMPLETE_AND_VERIFIED                                                                                                     | Created at sign-up; more via Team page (`console_org_create`); C4                                                                                               |
| 5   | Create or manage projects?                 | COMPLETE_AND_VERIFIED (create, view) / PARTIAL (rename, delete not built)                                                 | `console_project_create`; C5, L1, J3                                                                                                                            |
| 6   | Create an API key?                         | COMPLETE_AND_VERIFIED                                                                                                     | one-time display, HMAC at rest, `Cache-Control: no-store`; C5, J4–J5                                                                                            |
| 7   | Revoke and rotate a key?                   | COMPLETE_AND_VERIFIED                                                                                                     | `console_api_key_revoke`, atomic rotate; C6                                                                                                                     |
| 8   | Configure upload policies?                 | COMPLETE_AND_VERIFIED (presets + size) / PARTIAL (no free-form editor in UI; API accepts a full `sug.policy/v1` document) | `PUT /projects/:id/policy`; T3, J3                                                                                                                              |
| 9   | Configure AWS storage?                     | NOT APPLICABLE in the beta model                                                                                          | Customers do not bring their own buckets; files go to the platform's S3. Bring-your-own-cloud is not built (stated on the landing page and in the quick start). |
| 10  | Understand GCP status?                     | COMPLETE_AND_VERIFIED                                                                                                     | Landing page and owner operations view: emulator-only; `gcp.realCloudVerified=false` (O2)                                                                       |
| 11  | Integrate SUG?                             | COMPLETE_AND_VERIFIED                                                                                                     | Quick start with curl and the SDK; journey uploads use exactly those calls (J6–J13)                                                                             |
| 12  | Upload a file?                             | COMPLETE_AND_VERIFIED                                                                                                     | J6; quota and limits L2                                                                                                                                         |
| 13  | Track scan progress?                       | PARTIAL                                                                                                                   | Poll `GET /upload/:id/status`; console file list shows status. No push (webhooks missing).                                                                      |
| 14  | See why a file was blocked?                | COMPLETE_AND_VERIFIED                                                                                                     | File detail: decision, reason, every check (J11, screenshot 07)                                                                                                 |
| 15  | Retrieve an approved file?                 | COMPLETE_AND_VERIFIED (API) / MISSING (console download button)                                                           | J12 byte-identical download; J13 blocked download refused                                                                                                       |
| 16  | See usage and limits?                      | COMPLETE_AND_VERIFIED                                                                                                     | Usage panel, `GET /organizations/:id/usage`; L1, L2                                                                                                             |
| 17  | Manage team access?                        | COMPLETE_AND_VERIFIED (existing accounts) / MISSING (e-mail invitations)                                                  | T3, J14                                                                                                                                                         |
| 18  | Get support or troubleshoot?               | PARTIAL                                                                                                                   | Clear error messages; per-file explanations; README/SECURITY.md. No support channel or status page.                                                             |
| 19  | Owner sees all customers?                  | COMPLETE_AND_VERIFIED                                                                                                     | `/admin/organizations`, `/admin/customers`; O2, journey O1–O3                                                                                                   |
| 20  | Owner monitors health and security?        | PARTIAL                                                                                                                   | `/admin` (workers, queues, block reasons, auth failures) and `/health`. No alerting or notifications.                                                           |
| 21  | Owner investigates failures?               | PARTIAL                                                                                                                   | Stuck and failed jobs, problem files per organisation, audit log. No per-request tracing UI.                                                                    |
| 22  | Owner understands growth, usage and costs? | PARTIAL                                                                                                                   | Registrations and uploads per day, uploads and data per organisation. Costs: AWS budgets only, not in the console. API request volume is not persisted.         |

## Security checks added with this work

Every check below runs as a direct API call in `p40-console.test.ts`:

- **Customer B cannot read** any of A's organisation, members, projects, policy, keys, files, usage, onboarding or activity (all return 404) — T1.
- **B cannot write** to A's projects, members, policy or keys (403/404) — T2.
- **A role grants exactly what it says**, and the last owner cannot leave — T3.
- **The database refuses** customer↔staff role changes, direct customer inserts, and `sug_api` writing organisations — T4.
- **Staff tokens and customer tokens are not interchangeable** — C3, C4.
- **Suspending an organisation** stops its API keys and console writes, and reactivation restores them — O3.
