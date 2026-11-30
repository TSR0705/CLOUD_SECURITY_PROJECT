# Secure Upload Gateway (SUG)

A quarantine-first security gateway for file uploads. Applications send uploads to SUG instead of
straight to storage. SUG streams each file into a quarantine bucket, scans it, makes a deterministic
decision bound to the exact stored artifact, and promotes only approved files, encrypted, into
trusted storage. Every step is recorded in a tamper-evident audit log.

> **Status: release candidate (proposed `1.0.0-rc.1`), self-hosted, single organisation.**
> AWS S3 is the verified primary storage. The Google Cloud replica is implemented and tested against
> the `fake-gcs-server` emulator; it has **not** been verified on real Google Cloud, because the
> project's billing account is closed. See [Known limitations](#known-limitations).

## How a file moves through SUG

```
client ──► API: upload session (policy pre-check: size, type, name)
       ──► API: streaming upload ──► S3 QUARANTINE (versioned; server SHA-256 + VersionId)
scanner ──► exact version: magic bytes, format checks, archive limits, ClamAV, YARA-X
decision ──► deterministic rules R1–R7, fail-closed, bound to (bucket, key, version, SHA-256, size)
promoter ──► re-reads that exact version, re-hashes, AES-256-GCM envelope (SUG1) ──► S3 CLEAN
replicator ──► same ciphertext, exact version ──► GCS REPLICA (write-once, Workload Identity Federation)
audit ──► hash-chained events + Ed25519-signed checkpoints (S3 audit bucket)
```

Security properties the code and tests enforce:

- **Fail-closed decisions.** A scanner error or timeout, an unknown file type, disagreeing detectors, a
  missing object version or a hash mismatch is never `ALLOW`.
- **Exact-artifact promotion (TOCTOU defence).** The promoter re-downloads the bound version and
  re-checks SHA-256 and size before encrypting. Any difference blocks promotion.
- **Privilege separation.** Six PostgreSQL roles and per-service AWS roles. Only the promoter can write
  clean objects; only the replicator can record replicas, and its Google identity can create objects
  but not read, overwrite or delete them.
- **Ciphertext-only replicas.** The KEK never leaves the primary environment.

## Repository layout

| Path                                                       | What it is                                                               |
| ---------------------------------------------------------- | ------------------------------------------------------------------------ |
| `services/api`                                             | Fastify API: upload sessions, streaming upload, files, decisions, audit  |
| `services/scanner`                                         | Scan worker (ClamAV, YARA-X, archive and format checks)                  |
| `services/promotion`                                       | Decision worker and exact-artifact promotion worker                      |
| `services/replication`                                     | S3 → GCS replication worker and real-cloud verification tools            |
| `packages/*`                                               | storage (S3, GCS), crypto, decision/policy/security engines, audit, SDK  |
| `apps/dashboard`                                           | Next.js operator dashboard                                               |
| `migrations/`                                              | PostgreSQL schema, roles, row-level security                             |
| `infrastructure/{docker,aws,gcp}`                          | Docker Compose (local emulators), Terraform for AWS and GCP              |
| `docs/adr`, `docs/threat-model.md`, `docs/audit`           | Architecture decisions, threat model, audit and roadmap                  |

## Quick start (local, no cloud account)

Requirements: Node.js 24, Docker Desktop, Windows PowerShell (the helper scripts) or any shell for
the `pnpm` commands.

```powershell
corepack pnpm install --frozen-lockfile
bash scripts/gen-secrets.sh            # local development secrets (gitignored)
copy .env.example .env
powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1          # LocalStack S3
powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1 -Gcp     # + GCS replica on fake-gcs-server
```

Open `http://localhost:3000/` for the product page and developer sign-up (`/console`); operators
sign in at `/login`, and staff administrators find the platform-owner console at `/admin`. The API
listens on `http://127.0.0.1:3001`
(OpenAPI: `docs/openapi.json`). More detail: [docs/development.md](docs/development.md).

## Cloud deployment

- **AWS (primary storage):** see [docs/deployment.md](docs/deployment.md) §2 and `infrastructure/aws`.
  Run `scripts\start-dashboard.ps1 -Aws`.
- **Google Cloud (replica):** see [docs/DEPLOYMENT_GCP.md](docs/DEPLOYMENT_GCP.md). Needs a project with
  active billing.

## Testing

| What                                                       | Command                                                    |
| ---------------------------------------------------------- | ---------------------------------------------------------- |
| Everything CI runs, on your machine, with a written report | `powershell -File scripts\release-verify.ps1`              |
| Static checks                                              | `corepack pnpm format:check`, `lint`, `typecheck`          |
| All tests (needs the Docker services)                      | `corepack pnpm test`                                       |
| Real-cloud checks                                          | `scripts\aws-p25-verify.ps1`, `scripts\gcp-p26-verify.ps1` |

Results that come from emulators (LocalStack, fake-gcs-server) are labelled as emulator results and
are not presented as cloud verification.

## Known limitations

These are open in this release candidate and are tracked in
[docs/audit/IMPLEMENTATION_ROADMAP.md](docs/audit/IMPLEMENTATION_ROADMAP.md):

- **Google Cloud replica:** emulator-verified only (billing blocked); cross-cloud signed checkpoints
  and the restore path (P28) are not built.
- **Key management:** the KEK is a local/Docker secret; there is no AWS KMS or SSM provider yet.
- **Accounts:** self-service sign-up, organisations, teams and projects exist (`/console`, ADR 0011), but
  there is no e-mail verification, password reset or e-mail invitation yet.
- **Webhooks:** not delivered. Integrations poll the API or use the TypeScript SDK in `packages/sdk`
  (not published to npm).
- **Monitoring:** worker heartbeats and health endpoints only; no metrics endpoint or alerting.
- **Performance:** no measured baseline yet.

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md). Do not open public issues for them.

## Contributing and licence

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md). **No licence has been chosen
yet**, so until one is added all rights are reserved by the authors.

Authors: Tanmay Singh and Raeesah Nuzhat (SRM Institute of Science and Technology, 21CSE736P).
