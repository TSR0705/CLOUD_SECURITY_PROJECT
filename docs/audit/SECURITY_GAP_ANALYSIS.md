# Security Gap Analysis — 2026-11-30

Severity is the auditor's judgement for a public v1.0 release, not for the course demo.

## 1. Invariants re-checked

| Invariant                                                  | Status                                                                                                                                       | Evidence                                                                                               |
| ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Fail-closed: scanner error / timeout / unknown never ALLOW | holds (unit, today)                                                                                                                          | decision-engine unit suites; the truncated-PDF case stays `ERROR`/`PDF_MALFORMED` with or without qpdf |
| Decision bound to (bucket, key, version, SHA-256, size)    | holds (code + prior integration)                                                                                                             | `security_decisions.bound_*`; promoter re-hash                                                         |
| Promotion is the only clean-zone writer                    | holds for AWS (prior P25 verify); the new replica zone is written only by `sug_replicator`, and RLS limits its inserts to `zone = 'replica'` | R8 test today                                                                                          |
| Replicas carry ciphertext only                             | enforced: a job whose source is not a clean `AES-256-GCM` object with a recorded ciphertext SHA-256 fails with `NOT_CIPHERTEXT`              | R7 test today                                                                                          |
| Replicated bytes equal the recorded ciphertext             | enforced before the upload completes; tampering raises `REPLICATION_INTEGRITY_FAILED` and leaves no replica object                           | R2 test today                                                                                          |
| No fallback to the latest object version or generation     | enforced in `GcsProvider.getByVersion` (also checks the returned generation) and in the replication source read                              | GCS-P7, R3                                                                                             |

## 2. New attack surface added this session, and its controls

| Surface                      | Control                                                                                                                                                                                   |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| AWS → Google token exchange  | WIF provider limited to one AWS account. The attribute condition allows two role ARNs. Each role may impersonate exactly one service account. Tokens last at most one hour. No key files. |
| Replicator GCP identity      | `objectCreator` on one bucket: cannot read, list, overwrite or delete. W2/W3 test this against real GCS.                                                                                  |
| Auditor GCP identity         | `objectViewer` on one bucket. W5 proves it cannot write.                                                                                                                                  |
| Terraform state              | contains resource IDs only, no secrets. State is local and gitignored. Plan/apply output is masked.                                                                                       |
| gcloud token used by scripts | `gcloud auth print-access-token` kept only in the script's process environment and masked if ever printed. Never written to disk.                                                         |
| Replica deletion             | 7-day retention (unlocked, so the owner can remove it later). `force_destroy = false`.                                                                                                    |

## 3. Findings (pre-existing)

| #   | Finding                                                                                                     | Severity              | Recommendation                                                                                                    |
| --- | ----------------------------------------------------------------------------------------------------------- | --------------------- | ----------------------------------------------------------------------------------------------------------------- |
| S1  | P25 bootstrap IAM users have long-lived access keys (they can only call `sts:AssumeRole` on their own role) | Medium                | After the evaluation, delete or rotate them. For a product, run services on AWS compute with instance/task roles. |
| S2  | `KmsKeyProvider` is mock-only. The production KEK comes from a Docker secret/local file.                    | High for a product    | Implement AWS KMS (or SSM SecureString) KEK unwrap. Document rotation and re-wrap.                                |
| S3  | No webhook delivery, so no signing implementation exists either                                             | — (missing feature)   | Build HMAC-SHA256-signed, timestamped webhooks with replay protection and a delivery log                          |
| S4  | Organisations/teams absent. Tenancy is per application only.                                                | Medium                | Add an organisation layer before any public multi-customer use                                                    |
| S5  | Uncommitted, unreviewed Dockerfiles and `docker-compose.prod.yml`                                           | Medium until reviewed | Review users, read-only root FS, capabilities and network segmentation before committing                          |
| S6  | CI lacks dependency, container and secret scanning                                                          | Medium                | Add `pnpm audit`, an image scanner and a secret scanner to CI                                                     |
| S7  | Claim queries compare a JS clock with database time                                                         | Low (delay only)      | Use database time (done for replication)                                                                          |

## 4. Not claimed

Hash chaining and signed checkpoints detect tampering after the fact. They do not stop a privileged
database administrator from rewriting history and re-signing it if that person also holds the signing key.
Cross-cloud checkpoint copies (P28, not built) raise the bar but do not remove that trust assumption.

## 5. Dependency audit

Before (2026-11-30, start of session): 14 production advisories (2 high, 6 moderate, 6 low).
After the same day's fixes (version bumps plus workspace overrides, listed in CHANGELOG):
`pnpm audit --prod` reports **no known vulnerabilities**. Two moderate advisories remain in
development-only tooling (`glob` via `node-pg-migrate`, `minimatch` via `eslint`); their fixes need
major-version jumps and are tracked. CI now fails on any high or critical production advisory.
