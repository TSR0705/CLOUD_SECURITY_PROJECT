# Google Cloud deployment (replica, P26–P27)

Google Cloud holds a **write-once replica of trusted ciphertext**, as described in ADR 0001 (zone Z7)
and ADR 0010. Quarantine and clean storage stay on AWS S3. Google never receives plaintext or the KEK.

## Current status

| Item                                                | Status                                                                                                                                                            |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Code (GCS provider, replication worker, WIF client) | done; unit tests and PostgreSQL integration tests pass                                                                                                            |
| Emulator (`fake-gcs-server`)                        | run with `scripts\release-verify.ps1` (CI also runs it)                                                                                                           |
| Real Google Cloud                                   | **not verified.** Project `rolebasedauth0705` is linked to a closed billing account (`billingEnabled: False`, inspected 2026-11-30), so buckets cannot be created |

## What gets created (only `sug-*` names; nothing else in the project is changed)

| Resource                                                      | Purpose and limits                                                                                                     |
| ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| APIs: storage, iam, iamcredentials, sts, cloudresourcemanager | enabled if needed; **never disabled** by `terraform destroy`                                                           |
| `sug-replica-<suffix>`                                        | uniform bucket-level access, public access prevention, 7-day retention (unlocked), objects older than 90 days aged out |
| `sug-ci-<suffix>`                                             | scratch bucket for contract tests; objects deleted after 1 day                                                         |
| SA `sug-replicator`                                           | `roles/storage.objectCreator` on the replica bucket only; no key                                                       |
| SA `sug-replica-audit`                                        | `roles/storage.objectViewer` on the replica bucket only; no key                                                        |
| WIF pool `sug-aws-pool`, provider `sug-aws`                   | trusts one AWS account; the attribute condition admits only the roles `sug-replicator` and `sug-auditor`               |
| Budget (optional)                                             | alerts at 50/90/100 %; a budget **does not stop** spending                                                             |

## Steps once billing is active

1. `scripts\gcp-inspect.ps1` — read-only; must show `billingEnabled True` and no existing `sug-*` resources.
2. AWS replicator role: `scripts\aws-tf-plan.ps1 -Name p26`, review, then `aws-tf-apply.ps1 -Name p26` and
   `aws-p25-keys.ps1`.
3. `scripts\gcp-tf-plan.ps1` — review `docs\track4\gcp-p26-plan.txt` (it must destroy nothing).
4. `scripts\gcp-tf-apply.ps1` — writes `secrets\gcp\gcp.env` (identifiers only).
5. `scripts\gcp-p26-verify.ps1` — identity checks W1–W8 plus the storage contract on real GCS.
6. `scripts\start-dashboard.ps1 -Aws -Gcp`, upload files, then `scripts\gcp-p27-verify.ps1 -Backfill`.
   Every promoted object should be `CONSISTENT` across the database, S3 and GCS.

## Removing it

`terraform -chdir=infrastructure/gcp destroy` removes only the resources above, and leaves the APIs
enabled. Two things can block it: the replica bucket keeps objects for the retention period, and a
deleted workload identity pool ID stays reserved for 30 days.
