# API reference

Base URL: your deployment, for example `http://127.0.0.1:3001` locally. All routes below are under
`/api/v1`. Some also exist without the prefix (`/upload/{id}`, `/files/{id}`) for backward
compatibility; new integrations should use `/api/v1`.

The machine-readable document is [`docs/openapi.json`](../openapi.json) (generated from the route
schemas; see [OPENAPI.md](OPENAPI.md) for its known gaps). This page documents the integration routes
from the route code in `services/api/src`.

## Conventions

- **Authentication:** `Authorization: Bearer <credential>`. Which credential depends on the route (table
  below).
- **Errors:** RFC 9457 problem details, `Content-Type: application/problem+json`, with fields `type`,
  `title`, `status`, `detail`, `instance` and `requestId`. Quote `requestId` when asking for help.
- **IDs** are UUIDs. A resource that belongs to someone else returns `404`, the same as one that does
  not exist.
- **Rate limits:** 100 requests per minute per IP by default; console sign-in and sign-up 10 per minute.
  Exceeding them returns `429`.

## Integration routes (API key)

| Method and path                           | Credential                                   | Purpose                                                          |
| ----------------------------------------- | -------------------------------------------- | ---------------------------------------------------------------- |
| `GET /api/v1/auth/probe`                  | API key                                      | Check a key; returns `applicationId`, `keyPrefix`, `scopes`      |
| `POST /api/v1/upload/session`             | API key, scope `upload`                      | Pre-check metadata against the project policy and open a session |
| `PUT /api/v1/upload/{sessionId}`          | upload token from the session                | Stream the file body into quarantine                             |
| `GET /api/v1/upload/{sessionId}/status`   | upload token, or API key with scope `upload` | Session and file status                                          |
| `GET /api/v1/files/{fileId}`              | API key, scope `read`                        | Download a promoted file (decrypted and verified)                |
| `DELETE /api/v1/files/{fileId}`           | API key, scope `files:delete`                | Delete a file                                                    |
| `POST /api/v1/upload/sessions/{id}/abort` | API key                                      | Abort an unused session                                          |

### `POST /api/v1/upload/session`

Request body (JSON):

| Field            | Type                  | Required | Notes                                                             |
| ---------------- | --------------------- | -------- | ----------------------------------------------------------------- |
| `filename`       | string, 1–255         | yes      | Checked for unsafe characters and against the policy's extensions |
| `declaredSize`   | integer, 1–52,428,800 | yes      | Bytes. Must be within the policy limit                            |
| `declaredMime`   | string                | yes      | Compared later with the detected type                             |
| `declaredSha256` | 64 hex characters     | no       | If given, the stored file must match                              |
| `clientRef`      | string, ≤ 128         | no       | Your own reference, echoed in records                             |

`201` response: `sessionId`, `uploadToken`, `tokenJti`, `expiresAt`, `expiresInSeconds` (600),
`quarantineKey`, `policy { id, version, documentSha256 }`, `precheck { allowed, normalizedFilename }`.
Errors: `400` pre-check failed (for example blocked extension), `401` bad key, `403` missing scope or
suspended organisation, `409` no active policy.

### `PUT /api/v1/upload/{sessionId}`

Send the raw bytes as the body with `Authorization: Bearer <uploadToken>` and the file's
`Content-Type`. The token is single-use and expires after 10 minutes. Maximum body 50 MB.

`202` response: `fileId`, `fileVersionId`, `scanJobId`, `status`, `versionId`, `size`, `sha256`,
`identity`. `202` means "stored in quarantine and queued", **not** "safe". Errors: `401`, `403`, `404`,
`409` (session already claimed), `410` (session expired), `413` (too large), `415` (multipart bodies are refused: send raw bytes).

### `GET /api/v1/upload/{sessionId}/status`

Returns `sessionId`, `status`, `fileId`, `fileStatus`, `identity { bucket, objectKey, versionId, sha256,
sizeBytes }`, `createdAt`, `completedAt`, `expiresAt`. Poll until `fileStatus` is one of:

| `fileStatus`                                      | Meaning                                                                   | Can be downloaded |
| ------------------------------------------------- | ------------------------------------------------------------------------- | ----------------- |
| `QUARANTINED`, `SCANNING`, `SCANNED`, `PROMOTING` | In progress                                                               | no                |
| `PROMOTED`                                        | Allowed, encrypted into clean storage                                     | yes               |
| `BLOCKED`                                         | Threat found, policy violation or identity mismatch                       | no                |
| `IN_REVIEW`                                       | Quarantined for a human decision; an operator may later allow or block it | no                |
| `ERROR`                                           | A required check failed or errored; never allowed automatically           | no                |
| `DELETED`                                         | Deleted                                                                   | no                |

(Values from the `file_status` type in `migrations/001_types.sql`.)

There are no webhooks. Poll with back-off (for example every 2–5 seconds, then slower). In the live
beta a clean PDF was promoted in about 10 seconds.

### `GET /api/v1/files/{fileId}`

Returns the original bytes of a `PROMOTED` file. The server decrypts, checks the GCM tag and the
SHA-256 before sending. Response headers include `Content-Disposition: attachment`,
`X-Content-Type-Options: nosniff` and `Cache-Control: no-store, private`. Any other status returns an error
(the live smoke test got `400` for a blocked file).

## Other route groups

These serve the dashboards and are authenticated with user tokens, not API keys. They are listed so
the surface is known; see `docs/openapi.json` for parameters.

| Prefix                                                                                                                                                                                        | Who                        | Purpose                                                                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------- |
| `/api/v1/console/*`                                                                                                                                                                           | customers (console JWT)    | sign-up, sign-in, refresh, organisations, members, projects, policies, API keys, files, usage, activity |
| `/api/v1/auth/*`                                                                                                                                                                              | operators                  | sign-in, refresh, sign-out, profile                                                                     |
| `/api/v1/dashboard/*`, `/api/v1/scans*`, `/api/v1/quarantine/*`, `/api/v1/storage/*`, `/api/v1/threats/*`, `/api/v1/analytics/*`, `/api/v1/reports*`, `/api/v1/settings*`, `/api/v1/health/*` | operators (role-dependent) | operator dashboard data and actions                                                                     |
| `/api/v1/security-decisions/*`                                                                                                                                                                | operators                  | decision details and human review                                                                       |
| `/api/v1/audit/*`, `/api/v1/security-events`                                                                                                                                                  | operators / auditors       | audit log, chain verification, checkpoints, export                                                      |
| `/api/v1/users*`                                                                                                                                                                              | operator admins            | staff user administration                                                                               |
| `/api/v1/admin/*`                                                                                                                                                                             | staff admins               | platform-owner console                                                                                  |
| `/api/v1/policies*`                                                                                                                                                                           | operators                  | versioned policy documents                                                                              |
| `/healthz`, `/readyz`                                                                                                                                                                         | anyone                     | liveness; readiness of database and storage                                                             |
