# Product gap analysis — remaining work after 2026-11-30

Ordered by the brief's priorities: security first, then operability, then the product.

| #   | Gap                                                                           | Why it matters                                                                                | Size                                         |
| --- | ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | -------------------------------------------- |
| 1   | Laptop release verification (`release-verify.ps1`) not yet run with this code | Integration tests on PostgreSQL 18, LocalStack, fake-gcs and full ClamAV are the release gate | owner action, ~15 min                        |
| 2   | E-mail verification and password reset                                        | Anyone can register any address; a lost password has no recovery path                         | 1–2 days, plus an e-mail provider (approval) |
| 3   | Webhooks (signed, retried, delivery log)                                      | Integrations must poll today                                                                  | 2–3 days                                     |
| 4   | Metrics endpoint and alert definitions                                        | The owner sees state but receives no alerts                                                   | 2 days                                       |
| 5   | Rate-limit and API-request persistence                                        | Owner analytics cannot show request volume or abuse                                           | 1 day                                        |
| 6   | Organization and account deletion, data export                                | Data-protection expectations                                                                  | 2 days                                       |
| 7   | Performance baseline                                                          | No measured throughput or latency                                                             | 1–2 days                                     |
| 8   | Console download button, project rename and delete, policy editor UI          | Convenience; the API exists for download                                                      | 1–2 days                                     |
| 9   | Invitations by e-mail                                                         | Teammates must register before being added                                                    | 1 day (after 2)                              |
| 10  | Real KMS key provider, real GCP verification, P28 checkpoints and restore     | From the earlier audit                                                                        | see `docs/audit/IMPLEMENTATION_ROADMAP.md`   |
| 11  | Terms, privacy policy, retention policy, support process                      | Required before any public launch                                                             | owner                                        |
