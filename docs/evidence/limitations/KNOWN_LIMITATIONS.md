# Known limitations

As of 30 Nov 2026. Each item is either not implemented or not verified. None of them is described as
done anywhere else in the repository.

## Not implemented

| Area           | Limitation                                                                                                                                                                                           |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Key management | KEK is a local secret; no KMS, HSM or SSM provider; no key rotation or re-wrapping                                                                                                                   |
| Detection      | No content disarm and reconstruction; archive contents inspected for ZIP/OOXML only (not TAR/GZIP); polyglot check covers ZIP-trailer polyglots only; `image.maxPixels` not enforced; 6 YARA-X rules |
| Accounts       | No e-mail verification, password reset, e-mail invitations or MFA                                                                                                                                    |
| Integration    | No webhooks; SDK not published; `SugClient.getFileMetadata()` calls a missing route                                                                                                                  |
| Audit          | Checkpoints are created on request, not on a schedule                                                                                                                                                |
| Operations     | No metrics endpoint, alerting or high availability; single VM in the beta                                                                                                                            |
| Multi-cloud    | Cross-cloud signed checkpoints and the restore path from the replica (phase P28) not built                                                                                                           |
| API document   | OpenAPI lacks summaries and security declarations for most routes                                                                                                                                    |

## Not verified

| Area                             | State                                                                                    |
| -------------------------------- | ---------------------------------------------------------------------------------------- |
| Google Cloud replica             | Tested only against the `fake-gcs-server` emulator; real GCS never run (billing closed)  |
| Performance                      | No reproducible benchmark; ingestion-only figures from single local runs disagree        |
| Coverage                         | Measured only for `packages/decision-engine` (100 % branches); no repository-wide figure |
| AWS today                        | AWS was verified on 18 Nov 2026; whether those resources still exist was not checked     |
| TAR/GZIP under `archives-strict` | Whether the missing archive checks make the decision fail closed was not tested          |
| Integration tests on Node 22     | Only unit tests were run on Node 22; the full suite runs on Node 24                      |
