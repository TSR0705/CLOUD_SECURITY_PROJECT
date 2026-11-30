# Production & Deployment Guide

## 1. Local Containerized Production Stack

All runtime services have multi-stage production Dockerfiles running as unprivileged `node` (`UID 1000`) with read-only root filesystems, dropped Linux capabilities, and healthchecks:

- `services/api/Dockerfile` (`sug-api` on `:3001`, `/healthz` + `/readyz`)
- `services/scanner/Dockerfile` (`sug-scanner`, isolated on internal `scan` network)
- `services/promotion/Dockerfile` (`sug-promoter`, decision + promotion workers)
- `apps/dashboard/Dockerfile` (Next.js standalone on `:3000`, `/api/health`, dynamic runtime proxy `/api/v1/*`)

### Prerequisites

1. Generate development/staging secrets (or provide production secrets under `secrets/`):
   ```bash
   bash scripts/gen-secrets.sh
   ```
2. Start the full hardened production stack (migrations and S3 buckets initialize automatically):
   ```powershell
   docker compose --env-file .env -f infrastructure/docker/docker-compose.prod.yml up -d --build
   ```
3. On first run, bootstrap the initial dashboard administrator and console application inside the running API container:
   ```powershell
   docker compose --env-file .env -f infrastructure/docker/docker-compose.prod.yml exec `
     -e DATABASE_URL="postgres://sug_admin:sug_dev_password@postgres:5432/sug" `
     -e SUG_ADMIN_EMAIL="admin@example.com" `
     -e SUG_ADMIN_PASSWORD="<12+ chars>" `
     api node scripts/bootstrap-dashboard.mjs
   ```

> **TLS / Cookies:** `SUG_COOKIE_SECURE` defaults to `false` in `docker-compose.prod.yml` for local HTTP (`http://127.0.0.1:3000`). Set `SUG_COOKIE_SECURE=true` and restrict `CORS_ORIGIN` when terminating TLS behind a production load balancer or reverse proxy.

## 2. Hybrid AWS S3 Mode (`ap-southeast-2`)

AWS infrastructure is managed via Terraform in `infrastructure/aws/`:

1. Apply budgets & cost-anomaly monitors (`P24`), then S3 buckets & least-privilege IAM roles (`P25`).
2. Generate per-service bootstrap profiles (`scripts/aws-p25-keys.ps1`).
3. Run `scripts/start-dashboard.ps1 -Aws` to connect local/container compute to real AWS S3 using `sts:AssumeRole` temporary credentials.
