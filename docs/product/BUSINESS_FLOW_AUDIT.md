# Business and commercial readiness — 2026-11-30

SUG can now be used **as a free developer beta, self-service**. It is **not** ready for a paid commercial
launch.

| Item                                                              | Status                 | Note                                                                                                              |
| ----------------------------------------------------------------- | ---------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Free developer tier                                               | IMPLEMENTED            | Plan `developer-beta`, stored per organization                                                                    |
| Upload, file-size, project and key limits                         | IMPLEMENTED, enforced  | 1,000 uploads a month (429 when exceeded), 25 MB per file, 3 projects, 10 active keys                             |
| API rate limits                                                   | EXISTING               | `@fastify/rate-limit` globally; stricter limit on register, login and refresh (10/min)                            |
| Storage limits (total bytes)                                      | MISSING                | Bytes are shown but not capped                                                                                    |
| Usage visibility                                                  | IMPLEMENTED            | Console usage panel; owner per-organization view                                                                  |
| Plan configuration and upgrade path                               | MISSING                | One plan only; limits changeable by SQL, with no UI                                                               |
| Billing                                                           | MISSING (deliberately) | No payment provider was integrated, as instructed. No prices were invented.                                       |
| Account suspension                                                | IMPLEMENTED            | Owner suspends an organization with a reason; keys stop at the next request                                       |
| Terms of service, privacy policy, data retention, abuse reporting | MISSING                | Legal texts must be written by the owner. The landing page states it is a beta without an SLA.                    |
| Customer data deletion                                            | PARTIAL                | `DELETE /api/v1/files/:id` exists (API key with `files:delete`). Account and organization deletion are not built. |
| Support process, incident response                                | MISSING (process)      | `SECURITY.md` covers vulnerability reports only                                                                   |
| E-mail (verification, invitations, alerts)                        | MISSING                | Needs an e-mail provider, which requires approval                                                                 |
