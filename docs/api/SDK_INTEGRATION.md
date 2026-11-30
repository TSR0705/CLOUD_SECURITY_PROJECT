# TypeScript SDK (`@sug/sdk`)

`packages/sdk` contains `SugClient`, a small typed client over `fetch` (Node 18+). It is **not
published to npm**. Use it from this workspace, or build it (`corepack pnpm --filter @sug/sdk build`)
and vendor `packages/sdk/dist` into your project.

## Upload and wait

```ts
import { readFile } from 'node:fs/promises';
import { SugClient, SugApiError } from '@sug/sdk';

const sug = new SugClient({
  baseUrl: process.env.SUG_URL!, // e.g. http://127.0.0.1:3001
  apiKey: process.env.SUG_API_KEY!, // never hard-code keys
  timeoutMs: 30_000,
});

const payload = await readFile('report.pdf');
const upload = await sug.uploadFile({
  filename: 'report.pdf',
  declaredMime: 'application/pdf',
  payload,
}); // creates the session, then streams the bytes with the upload token

const terminal = new Set(['PROMOTED', 'BLOCKED', 'IN_REVIEW', 'ERROR', 'DELETED']);
let status = '';
while (!terminal.has(status)) {
  await new Promise((r) => setTimeout(r, 3000));
  const s = await sug.getUploadSession(upload.sessionId); // GET /api/v1/upload/{id}/status
  status = String(s.fileStatus ?? '');
}

if (status === 'PROMOTED') {
  const file = await sug.downloadFile(upload.fileId); // { data, contentType, sha256, ... }
}
```

Errors are thrown as `SugApiError` with `status`, `title`, `detail` and `requestId` from the problem
details body.

## Methods

| Method                                 | HTTP call                                     | Credential                | Route exists in the API |
| -------------------------------------- | --------------------------------------------- | ------------------------- | ----------------------- |
| `createUploadSession(params)`          | `POST /api/v1/upload/session`                 | API key                   | yes                     |
| `upload(sessionId, token, data, opts)` | `PUT /api/v1/upload/{id}`                     | upload token              | yes                     |
| `uploadFile(params)`                   | both of the above                             | API key                   | yes                     |
| `getUploadSession(sessionId)`          | `GET /api/v1/upload/{id}/status`              | API key                   | yes                     |
| `abortUploadSession(sessionId)`        | `POST /api/v1/upload/sessions/{id}/abort`     | API key                   | yes                     |
| `downloadFile(fileId)`                 | `GET /api/v1/files/{id}`                      | API key (`read`)          | yes                     |
| `deleteFile(fileId)`                   | `DELETE /api/v1/files/{id}`                   | API key (`files:delete`)  | yes                     |
| `getScan(scanJobId)`                   | `GET /api/v1/scans/{id}`                      | API key                   | yes                     |
| `getDecision(id)`                      | `GET /api/v1/security-decisions/{id}`         | API key                   | yes                     |
| `reviewDecision(id, …)`                | `POST /api/v1/security-decisions/{id}/review` | operator token            | yes                     |
| `getSecurityEvents(q)`                 | `GET /api/v1/security-events`                 | API key or operator token | yes                     |
| `verifyAuditChain()`                   | `GET /api/v1/audit/verify`                    | operator token            | yes                     |
| `getFileMetadata(fileId)`              | `GET /api/v1/files/{id}/metadata`             | API key                   | **no: it returns 404**  |

Use `getUploadSession()` for status instead of `getFileMetadata()`. The defect is recorded as H-03 in
[REPOSITORY_AUDIT.md](../repository-audit/REPOSITORY_AUDIT.md).

## Not available

No webhooks or event streams; no browser build; no automatic retries (wrap calls yourself and retry
only on `429` and `5xx`).

The "route exists" column was checked against the route registrations in `services/api/src`. The SDK's
own unit tests (`tests/unit/sdk`, 16 tests) mock `fetch`, which is why the missing route was not caught;
the client is exercised against a running API by `tests/integration/lifecycle.test.ts` and
`tests/integration/chaos.test.ts`.
