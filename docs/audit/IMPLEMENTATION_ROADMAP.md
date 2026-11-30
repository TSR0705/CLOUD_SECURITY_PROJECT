# Implementation Roadmap — from 2026-11-30

Effort is rough engineering time for one developer working with Claude. "Approval" means the owner must say
yes before that step runs, because it touches a real cloud account, costs money, or publishes something.

## Stage A — GCP integration (P26–P27), in progress

| Step                                                                             | Depends on     | Acceptance criteria                                                                                                   | Approval                                            | Effort |
| -------------------------------------------------------------------------------- | -------------- | --------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | ------ |
| A1 Read-only inspection of `rolebasedauth0705` (`scripts/gcp-inspect.ps1`)       | gcloud sign-in | billing enabled; no existing `sug-*` resources; owner role confirmed                                                  | no (read-only)                                      | 5 min  |
| A2 `aws-tf-plan.ps1 -Name p26` → apply → `aws-p25-keys.ps1`                      | AWS sign-in    | plan shows only the `sug-replicator` role, policy, user and user policy added; 0 change / 0 destroy                   | **yes** (AWS IAM)                                   | 15 min |
| A3 `gcp-tf-plan.ps1`                                                             | A1             | `validate` passes; plan adds only `sug-*` resources, destroys nothing                                                 | no (plan only)                                      | 10 min |
| A4 `gcp-tf-apply.ps1`                                                            | A3 reviewed    | apply succeeds; `secrets/gcp/gcp.env` written                                                                         | **yes** (billable buckets, IAM in a shared project) | 5 min  |
| A5 `gcp-p26-verify.ps1`                                                          | A2, A4         | W1–W8 all PASS; contract GCS-P1…P8 PASS on real GCS                                                                   | no (writes small test objects only)                 | 10 min |
| A6 fake-gcs contract + replication tests on the laptop Docker stack              | Docker         | `tests/integration/storage/gcs-provider.test.ts` (EMULATOR) and `tests/integration/replication` PASS on PostgreSQL 18 | no                                                  | 10 min |
| A7 `start-dashboard.ps1 -Aws -Gcp`, upload files, `gcp-p27-verify.ps1 -Backfill` | A5             | every promoted object `CONSISTENT` across DB, S3 and GCS                                                              | no (uses resources from A4)                         | 20 min |

## Stage B — Cross-cloud audit and restore (P28)

| Step                                                                                                       | Acceptance criteria                                                              | Approval           | Effort   |
| ---------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- | ------------------ | -------- |
| B1 Signed checkpoint export to a retention-locked GCS bucket (new `sug-audit-*` bucket, separate identity) | `audit_checkpoints.gcs_generation` recorded; signature verifies from both clouds | yes (new bucket)   | 1–2 days |
| B2 Checkpoint verifier: missing / corrupted / duplicated / reordered cases                                 | tests for each case                                                              | no                 | 1 day    |
| B3 Restore GCS → S3 by exact generation, with re-hash and decrypt-verify                                   | restore drill documented with RPO/RTO assumptions                                | yes (writes to S3) | 1–2 days |
| B4 Reaper for RUNNING replication jobs past `max_attempts`; DB-time claims in scanner/promotion            | tests                                                                            | no                 | 0.5 day  |

## Stage C — Security and product completion

| Step                                                                                                                          | Acceptance criteria                           | Approval                         | Effort   |
| ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- | -------------------------------- | -------- |
| C1 Review and commit (or discard) the pre-existing uncommitted Docker/prod work                                               | owner decision; container hardening checklist | owner review                     | 0.5 day  |
| C2 Dependency fixes (zod, source-map-js) + CI scanning (audit, image scan, secret scan, `terraform validate` for both clouds) | CI green                                      | no                               | 1 day    |
| C3 Real KMS/SSM KEK provider + rotation runbook                                                                               | integration test against AWS KMS              | yes (KMS key costs ~USD 1/month) | 2 days   |
| C4 Signed webhooks with retries and a delivery log                                                                            | tests for signature, replay, retry, disable   | no                               | 2 days   |
| C5 Organisations/teams + API-key rotation                                                                                     | tenant-isolation tests across organisations   | no                               | 3–5 days |
| C6 Dashboard: replication and cloud-health views                                                                              | renders real data, plus empty/error states    | no                               | 1–2 days |
| C7 Observability: metrics endpoint, queue depth, replication lag, alerts                                                      | documented alerts                             | no                               | 2 days   |

## Stage D — Release (P36–P39)

Performance baseline (P36), hardening review (P37), reproducible evidence bundle (P38), documentation set
(README, SECURITY.md, CONTRIBUTING, CHANGELOG, deployment guides for AWS and GCP), licence chosen by the owner,
release candidate. Creating a public repository or pushing needs approval.

## Out of scope unless the owner approves an architecture change

GCS as a primary quarantine/clean zone (see ARCHITECTURE_GAP_ANALYSIS §4). Kubernetes, Redis, Kafka and new
frameworks — none of them is needed by any current requirement.
