# Deployment documentation

| Situation | Read |
| --------- | ---- |
| What is live now (Vercel dashboard + Azure VM backend) | [AZURE_DEPLOYMENT.md](AZURE_DEPLOYMENT.md), [LIVE_SMOKE_TEST.md](LIVE_SMOKE_TEST.md) |
| How the single-VM kit is laid out and what it changes from the cloud design | [DEPLOYMENT_ARCHITECTURE.md](DEPLOYMENT_ARCHITECTURE.md) |
| Installing the kit on a fresh Ubuntu VM (written for Oracle Always Free) | [DEPLOYMENT_RUNBOOK.md](DEPLOYMENT_RUNBOOK.md) |
| Configuration reference for the kit | [ENVIRONMENT_VARIABLES.md](ENVIRONMENT_VARIABLES.md) |
| After deploying | [POST_DEPLOYMENT_TESTS.md](POST_DEPLOYMENT_TESTS.md), [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md) |
| Operating it | [BACKUP_AND_RESTORE.md](BACKUP_AND_RESTORE.md), [ROLLBACK_PLAN.md](ROLLBACK_PLAN.md) |
| Why a VM and not a free serverless platform | [FREE_TIER_COMPARISON.md](FREE_TIER_COMPARISON.md) |
| The original multi-cloud design: AWS S3 primary storage | [../deployment.md](../deployment.md) and `infrastructure/aws` |
| The original multi-cloud design: Google Cloud replica (emulator-verified only) | [../DEPLOYMENT_GCP.md](../DEPLOYMENT_GCP.md) and `infrastructure/gcp` |

Two deployment shapes exist and they are not the same system:

- **Multi-cloud design** (AWS S3 + optional GCS replica, Terraform). AWS was verified on 18 Nov 2026
  ([`docs/track4/p25-verify.txt`](../track4/p25-verify.txt)). GCS is tested against the
  `fake-gcs-server` emulator only.
- **Single-VM developer beta** (Docker Compose, MinIO instead of S3, no replica). This is what runs at
  the public URL.
