# Secure Upload Gateway (SUG)

**Quarantine-first file upload security: every upload is scanned, decided and re-verified before it
reaches trusted storage.**

[![CI](https://github.com/TSR0705/CLOUD_SECURITY_PROJECT/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/TSR0705/CLOUD_SECURITY_PROJECT/actions/workflows/ci.yml)
[![CodeQL](https://github.com/TSR0705/CLOUD_SECURITY_PROJECT/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/TSR0705/CLOUD_SECURITY_PROJECT/actions/workflows/codeql.yml)

Applications send uploads to SUG instead of writing straight to a bucket. SUG streams each file into
quarantine, inspects it with ClamAV, YARA-X and format-aware checks, makes a deterministic fail-closed
decision bound to the exact stored version, and only then re-reads, re-hashes and encrypts the file into
clean storage. Every step is written to a hash-chained audit log.

> **Status: release candidate (proposed `1.0.0-rc.1`, not yet tagged), student project (SRM IST, 21CSE736P).**
> Verified: AWS S3 primary storage (real IAM roles, 18 Nov 2026) and a single-VM developer beta on Azure
> with the dashboard on Vercel (30 Nov 2026). Google Cloud replication is tested **only against the
> `fake-gcs-server` emulator**. The key encryption key is a local secret; **there is no KMS integration**.
> Read [Known limitations](#known-limitations) before relying on it.

## Why

Accepting user uploads is a common way into a system: malware, files that lie about their type,
archive bombs, and files swapped after they were checked. Many applications check a file in memory
and then store whatever arrives. SUG separates **receiving** a file from **trusting** it, and refuses to
trust anything it could not fully check.

## How a file moves through SUG

```mermaid
flowchart LR
  A[Client app<br/>API key] -->|upload session + token| API
  API -->|stream, SHA-256, VersionId| Q[(Quarantine)]
  Q --> S[Scanner<br/>ClamAV · YARA-X · format · archive]
  S --> D{Decision<br/>R1–R7, fail-closed}
  D -->|ALLOW| P[Promoter<br/>re-read exact version<br/>re-hash · AES-256-GCM]
  D -->|BLOCK / QUARANTINE / ERROR| X[Stays in quarantine]
  P --> C[(Clean storage<br/>ciphertext only)]
  API -.->|every step| L[(Hash-chained audit log)]
```

More detail, including the trust zones, the R1–R7 rule order and the encryption envelope:
[docs/architecture/SYSTEM_ARCHITECTURE.md](docs/architecture/SYSTEM_ARCHITECTURE.md).

## Security properties

Each property below is implemented and has tests or recorded evidence. The full list, with code
locations, is in [docs/security/SECURITY_CONTROLS_MATRIX.md](docs/security/SECURITY_CONTROLS_MATRIX.md).

| Property | What it means | Evidence |
| -------- | ------------- | -------- |
| Fail-closed decisions | A scanner error or timeout, a missing required check, an undetermined type or a hash mismatch never yields ALLOW | 100 % branch coverage of the decision engine; 10,000-case property test ([p18](docs/evidence/p18)) |
| Exact-artifact promotion | The promoter re-downloads the bound storage version and re-checks SHA-256 and size; a difference blocks promotion | [p20](docs/evidence/p20) TOCTOU tests |
| Privilege separation | Six database roles; the scanner cannot write storage and never gets the KEK; only the promoter writes clean storage | 19/19 IAM checks on real AWS ([track4](docs/track4/p25-verify.txt)) |
| Encryption at rest | Per-file AES-256-GCM key, wrapped with the KEK; ciphertext bound to the file's identity | [p19](docs/evidence/p19) incl. NIST vectors |
| Tamper-evident audit | Append-only table, SHA-256 hash chain, Ed25519-signed checkpoints. Tampering is detectable, not impossible | [p21](docs/evidence/p21) |
| Tenant isolation | Customer data is scoped per organisation in the API and in the database; foreign IDs return 404 | [p23](docs/evidence/p23), live smoke test |

## What it is not

- **Not a complete malware defence.** ClamAV finds known malware; the six YARA-X rules target web
  shells and script downloaders. Unknown malware without a signature is not detected.
- **Not a key-management system.** See [docs/security/KEY_MANAGEMENT.md](docs/security/KEY_MANAGEMENT.md).
- **Not production-hardened as a service.** No high availability, no metrics or alerting, no e-mail
  verification, password reset or MFA for customer accounts.

## Screenshots

Real screens from a local run of this code, signed in as each role (30 Nov 2026; S3 emulated with
`moto`, ClamAV loaded with the EICAR test signature only). All 33 screens, with notes, are in
[docs/screenshots](docs/screenshots/README.md).

| Admin: overview | Admin: quarantine |
| --------------- | ----------------- |
| ![Admin overview](docs/screenshots/roles/admin-01-overview.png) | ![Quarantine](docs/screenshots/roles/admin-05-quarantine.png) |
| **Admin: trusted storage** | **Admin: platform owner console** |
| ![Trusted storage](docs/screenshots/roles/admin-06-storage.png) | ![Owner console](docs/screenshots/roles/admin-10-owner-console.png) |
| **Analyst: threat detection** | **Auditor: system audit log** |
| ![Analyst threat detection](docs/screenshots/roles/analyst-02-threats.png) | ![Auditor audit log](docs/screenshots/roles/auditor-02-audit.png) |
| **Customer owner: developer console** | **Customer owner: project files and decisions** |
| ![Developer console](docs/screenshots/roles/console-owner-01-overview.png) | ![Project files](docs/screenshots/roles/console-owner-03-project-files.png) |

## Quick start (local, no cloud account)

Requirements: Node.js 24, pnpm via Corepack, Docker. The helper scripts are PowerShell; the `pnpm`
commands work in any shell.

```bash
corepack enable
corepack pnpm install --frozen-lockfile
bash scripts/gen-secrets.sh          # local development secrets in ./secrets (git-ignored)
cp .env.example .env
corepack pnpm build                  # required before tests: the archive worker runs from dist/
node scripts/preflight.mjs           # checks Node, pnpm, Docker, secrets and .env
```

Then start the stack (Windows PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1          # LocalStack S3
powershell -ExecutionPolicy Bypass -File scripts\start-dashboard.ps1 -Gcp     # + GCS replica on fake-gcs-server
```

Open `http://localhost:3000/`. Developers sign up at `/console`; operators sign in at `/login`; staff
administrators find the owner console at `/admin`. The API listens on `http://127.0.0.1:3001`.

Integrating an application: [docs/api/DEVELOPER_QUICKSTART.md](docs/api/DEVELOPER_QUICKSTART.md).

## Testing

| What | Command |
| ---- | ------- |
| Everything CI runs, on your machine, with a written report | `powershell -File scripts\release-verify.ps1` |
| Static checks | `corepack pnpm format:check`, `corepack pnpm lint`, `corepack pnpm typecheck` |
| Unit tests (no Docker needed; build first) | `corepack pnpm build` then `npx vitest run tests/unit apps packages services` |
| All tests (needs the Docker services) | `corepack pnpm test` |
| Real-cloud checks | `scripts\aws-p25-verify.ps1`, `scripts\gcp-p26-verify.ps1` |

Latest recorded results: 1,181 passed and 8 skipped across unit, integration and security suites on
the maintainers' laptop ([docs/release/verification-2026-11-30_1445.txt](docs/release/verification-2026-11-30_1445.txt));
854/854 unit tests in a separate Linux run. The 8 skipped tests need real Google Cloud. Emulator results
are always labelled as emulator results. Index of all evidence: [docs/evidence/README.md](docs/evidence/README.md).

## Deployment

| Shape | Status | Docs |
| ----- | ------ | ---- |
| Single VM (Docker Compose: Caddy, API, workers, PostgreSQL, MinIO, ClamAV) + dashboard on Vercel | Running as a developer beta on Azure for Students; the VM stops itself after 2 hours without API traffic | [docs/deployment](docs/deployment/README.md) |
| AWS S3 primary storage with per-service IAM roles (Terraform) | Verified 18 Nov 2026 | [docs/deployment.md](docs/deployment.md), `infrastructure/aws` |
| Google Cloud replica (Terraform, Workload Identity Federation) | Emulator-verified only | [docs/DEPLOYMENT_GCP.md](docs/DEPLOYMENT_GCP.md), `infrastructure/gcp` |

## Repository layout

| Path | Contents |
| ---- | -------- |
| `services/api` | Fastify API: upload sessions, streaming upload, files, decisions, audit, console, dashboard |
| `services/scanner` | Scan worker: ClamAV, YARA-X, format and archive checks |
| `services/promotion` | Decision worker and exact-artifact promoter |
| `services/replication` | S3 → GCS replication worker |
| `packages/*` | `storage`, `crypto`, `security-engine`, `scanner`, `decision-engine`, `policy-engine`, `audit`, `shared`, `sdk` |
| `apps/dashboard` | Next.js: product page, developer console, operator dashboard, owner console |
| `migrations/` | PostgreSQL schema, roles, row-level security, tenancy functions |
| `infrastructure/` | `docker` (local emulators), `aws` and `gcp` (Terraform), `deploy` (single-VM kit) |
| `tests/` | unit, integration, security and end-to-end suites; fixtures (EICAR string only, no real malware) |
| `docs/` | [index](docs/README.md): architecture, security, API, ADRs, evidence, deployment |

## Known limitations

- **Google Cloud replica:** emulator-verified only (billing account closed); cross-cloud signed
  checkpoints and the restore path are not built.
- **Key management:** the KEK is a local or Docker secret; no AWS KMS, SSM or HSM provider.
- **Detection scope:** signature- and rule-based; archive contents are inspected for ZIP and Office files
  only (TAR and GZIP contents are not); polyglot detection covers ZIP-trailer polyglots only; no content
  disarm and reconstruction.
- **Accounts:** no e-mail verification, password reset, e-mail invitations or MFA.
- **Integration:** no webhooks; applications poll. The TypeScript SDK is not published to npm, and its
  `getFileMetadata()` calls a route that does not exist ([docs/api/SDK_INTEGRATION.md](docs/api/SDK_INTEGRATION.md)).
- **Operations:** health endpoints and worker heartbeats only; no metrics endpoint or alerting.
- **Performance:** no reproducible benchmark. Earlier ingestion-only figures from single local runs are
  not presented as performance claims.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public
issues.

## Contributing, support and licence

[CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) ·
[SUPPORT.md](SUPPORT.md) · [GOVERNANCE.md](GOVERNANCE.md) · [CHANGELOG.md](CHANGELOG.md) ·
[CITATION.cff](CITATION.cff)

**No open-source licence has been granted. All rights are reserved by the authors.** You may read the
code on GitHub; copying, modifying or redistributing it requires the authors' permission.

Authors: Tanmay Singh and Raeesah Nuzhat, SRM Institute of Science and Technology (course 21CSE736P).
