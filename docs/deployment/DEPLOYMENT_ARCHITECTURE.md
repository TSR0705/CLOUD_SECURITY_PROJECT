# Deployment architecture — developer beta on one free VM

Status: **deployed on 30 Nov 2026 on Azure for Students** (one `Standard_B2als_v2` VM) with the
dashboard on Vercel. What was actually built, and how, is in [AZURE_DEPLOYMENT.md](AZURE_DEPLOYMENT.md);
the live test results are in [LIVE_SMOKE_TEST.md](LIVE_SMOKE_TEST.md). This page describes the kit in
`infrastructure/deploy`, which was first written for Oracle Cloud Always Free and runs on any Ubuntu VM.
On Azure the hostname is an Azure DNS label instead of `<ip>.sslip.io`.

## Why one VM

SUG needs ClamAV (1–2 GB of memory for its signature database), PostgreSQL, MinIO and three
always-on workers. Free serverless platforms either sleep, cap memory at 512 MB, or limit request
bodies to 4.5 MB (see [FREE_TIER_COMPARISON.md](FREE_TIER_COMPARISON.md)). The only option with
enough memory and no end date is an Oracle Cloud **Always Free Ampere A1** VM: 2 ARM CPUs, 12 GB
of memory, 200 GB of block storage and 10 TB of outbound traffic a month. Oracle reduced this
from 4 CPUs / 24 GB on 15 June 2026.

## Layout

```
Internet ──443/80──► Caddy (TLS, Let's Encrypt, <ip>.sslip.io)
                       ├── /api/v1/*, /healthz, /readyz ──► api (Fastify)
                       └── everything else ─────────────► dashboard (Next.js: /welcome, /console, /login, /admin)

networks:  edge  = caddy, dashboard, api
           data  = api, promotion, postgres, clamav, migrate
           store = api, promotion, minio, minio-init
           scan  = scanner, postgres, minio, clamav   (internal: no internet route)
```

Only Caddy publishes ports. PostgreSQL, MinIO and ClamAV are reachable only on internal Docker
networks.

## What is kept from the security design

| Control                                                    | How it is kept on the VM                                                                                                                         |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Artifact identity (bucket, key, version id, SHA-256, size) | MinIO with **object versioning** on all three buckets; the same code paths as on S3                                                              |
| Scanner cannot write clean storage                         | MinIO user `sug-scanner` has only `GetObject`/`GetObjectVersion` on quarantine (same as the AWS role)                                            |
| Only the promoter writes clean storage                     | `sug-promoter` is the only user with `PutObject` on the clean bucket                                                                             |
| Least-privilege database roles                             | Each service connects as its own role with a generated password; the replicator and auditor roles are set to `NOLOGIN`                           |
| Scanner isolation                                          | `scan` network is internal; scanner container is read-only, non-root, no capabilities                                                            |
| Secrets                                                    | Generated on the VM with OpenSSL into `infrastructure/deploy/secrets` (0700), mounted as files, never in Git or in compose environment variables |
| TLS                                                        | Caddy, automatic certificates, HSTS                                                                                                              |

## What is different from the AWS + GCP design

- **Storage is MinIO on the VM, not AWS S3.** No multi-cloud durability: losing the VM's disk
  loses the files unless a backup was copied elsewhere ([BACKUP_AND_RESTORE.md](BACKUP_AND_RESTORE.md)).
- **MinIO is no longer maintained.** MinIO stopped publishing community images in October 2025
  and archived its repository in April 2026; on 30 Nov 2026 the official `minio/minio` image could
  no longer be pulled from Docker Hub or quay.io. The deployment uses the community rebuild from the
  pgsty (Pigsty) fork (`pgsty/minio` RELEASE.2026-08-04, `pgsty/mc` RELEASE.2026-11-12), pinned by
  sha256 digest, and keeps MinIO off the internet. This is a third-party build: review it before
  relying on it beyond a beta. Replacing it (SeaweedFS, Garage, AWS S3) only needs a new endpoint and keys.
- **Google Cloud replication is off.** The authorised GCP project has no active billing, so the
  replication worker is not started.
- **The KEK is a local secret file**, not AWS KMS. It must be backed up separately.
- **sslip.io** gives a free hostname derived from the VM's IP; a real domain can replace it.
