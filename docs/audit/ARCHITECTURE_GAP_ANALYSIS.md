# Architecture Gap Analysis — 2026-11-30

## 1. What the documented architecture says about Google Cloud

The ADRs already fix GCP's role, and this session follows them rather than redesigning:

- ADR 0001 (Z7) and ADR 0010: Google Cloud Storage is the **secondary-cloud replica** of trusted ciphertext
  (`sug-replica-*`), written once with `ifGenerationMatch: 0`, holding only `SUG1` AES-256-GCM envelopes.
  Google never holds the KEK.
- DEC-014: the GCP project is created manually and referenced by Terraform.
- DEC-015 / ADR 0004: the replicator authenticates from its AWS role through Workload Identity Federation,
  with no service-account key, and gets only `roles/storage.objectCreator` on the replica bucket.
- DEC-019 / ADR 0003: local GCS emulation uses `fake-gcs-server` 1.56.1 through the JSON API only.
- ADR 0002: replication uses the PostgreSQL `replication_jobs` queue (`FOR UPDATE SKIP LOCKED`). No broker.

## 2. Gaps found at audit start, and what this session did

| Gap                                                               | Resolution this session                                                                                                                                                                                                                                                          |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No GCS implementation of `StorageProvider`                        | `GcsProvider`: generation = version id; write-once via `ifGenerationMatch=0`; SHA-256 and length checked while streaming, with the upload aborted **before completion** on mismatch; CRC32C end-to-end; exact-generation reads only; typed error mapping                         |
| Replication service was a stub; nothing queued `replication_jobs` | `ReplicationService` (claim / process / retry / fail-closed) + `main.ts`; the promoter queues one job per configured target **inside the promotion transaction**                                                                                                                 |
| No WIF client code                                                | `createAwsFederatedAuthClient`: google-auth-library `AwsClient` with a programmatic AWS credential supplier, because the services use AWS profiles with `role_arn`, which google-auth-library's environment-variable flow cannot read                                            |
| `infrastructure/gcp` empty                                        | Terraform: APIs (never disabled on destroy), replica bucket (UBLA, public access prevention, unlocked 7-day retention), scratch contract-test bucket, two keyless service accounts, WIF pool/provider limited to two AWS roles, per-role impersonation bindings, optional budget |
| Heartbeat table rejected a fourth worker                          | migration `016_p27_replication.sql` (constraint widened, heartbeat grant, claim index); reversible, verified down→up                                                                                                                                                             |

## 3. Design decisions made (and why)

1. **Replica identity without read permission.** The replicator may create but not read replica objects
   (ADR 0004). Success is therefore proven from the create response — the generation GCS assigns, the
   server-computed CRC32C (validated by the client library) and size — plus the SHA-256 and length enforced
   on the bytes before the upload completes. It never rests on an HTTP status alone. When a retry finds the
   name taken (a lost response), the job is marked `REPLICA_EXISTS_UNVERIFIED` for the read-only verifier and
   never assumed good.
2. **A separate read-only identity for verification.** `sug-replica-audit` (objectViewer on the replica bucket
   only), reachable only from the existing read-only AWS role `sug-auditor`. This gives a real negative test
   matrix (W1–W8) and the three-way consistency check (database vs S3 vs GCS).
3. **No Object Versioning on the replica bucket.** GCS does not allow Object Versioning together with a
   retention policy. Write-once comes from the precondition, the create-only role and retention. Every write
   still gets a unique generation, which is what SUG records.
4. **The pool's attribute condition names exactly two roles.** Any other identity in the AWS account (for
   example `sug-api`) gets no token at all (check W7).
5. **The project is shared.** Every resource is `sug-` prefixed. No project-level IAM role is granted. APIs
   are not disabled on destroy. Buckets have `force_destroy = false`, except the scratch bucket.

## 4. Remaining architecture gaps

| Gap                                                          | Impact                                                                                                                                                                                               | Proposal                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GCS as a **primary** zone (GCS quarantine/clean)             | The owner listed "quarantine and clean buckets" in GCP. The ADRs make GCS a replica only. The promotion, scanner and API code are S3-bound through config.                                           | Keep the replica design for P26–P28. A GCS-primary mode needs provider selection per application, a generation-aware upload path, separate GCP identities per service, and tests. This is an architecture change for the owner to approve **before** any GCS primary buckets are created. Creating unused buckets now would only add cost and attack surface. |
| P28 cross-cloud audit checkpoints                            | `audit_checkpoints.gcs_generation` is never written                                                                                                                                                  | Export each signed checkpoint to a retention-locked GCS bucket through a dedicated identity; verify the signature and generation on both clouds                                                                                                                                                                                                               |
| Restore path (GCS → S3)                                      | No restore tooling                                                                                                                                                                                   | Restore by exact generation into a new S3 key, re-hash, decrypt-verify with the KEK, then audit                                                                                                                                                                                                                                                               |
| Lease expiry beyond `max_attempts`                           | A job that crashes while RUNNING on its final attempt is never re-claimed                                                                                                                            | A reaper that marks such jobs `DEAD` (mirror `reapExpiredJobs`)                                                                                                                                                                                                                                                                                               |
| Clock precision in existing claim queries                    | `claimScanJob` / `claimPromotionJob` compare with a JS timestamp (ms) against `run_after` (µs). A job inserted in the same millisecond is skipped until the next poll (a delay, not a safety issue). | Use database `now()`, as the new replication claim does                                                                                                                                                                                                                                                                                                       |
| Observability                                                | No metrics endpoint or alerting                                                                                                                                                                      | Prometheus text endpoint from heartbeats and queue depths, before adding any new infrastructure                                                                                                                                                                                                                                                               |
| Product layer (organisations, webhooks, KMS, SDK publishing) | Not a developer product yet                                                                                                                                                                          | See IMPLEMENTATION_ROADMAP                                                                                                                                                                                                                                                                                                                                    |
