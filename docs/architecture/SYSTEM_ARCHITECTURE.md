# System Architecture

This page describes the system as implemented in this repository. Design rationale is in the
architecture decision records ([`docs/adr`](../adr)); the threat model is in
[`docs/threat-model.md`](../threat-model.md). Where the code and an older document disagree, the code wins
and this page follows the code.

## 1. Components

| Component       | Code                                 | Runs as                                        | Database role                 | Storage rights                                                 |
| --------------- | ------------------------------------ | ---------------------------------------------- | ----------------------------- | -------------------------------------------------------------- |
| API             | `services/api`                       | Fastify HTTP server                            | `sug_api`                     | write quarantine; read clean (download, verify-before-release) |
| Scanner         | `services/scanner`                   | worker, polls the PostgreSQL job queue         | `sug_scanner`                 | **read** quarantine only; no KEK                               |
| Decision worker | `services/promotion` (decision loop) | worker                                         | `sug_promoter`                | none                                                           |
| Promoter        | `services/promotion`                 | worker                                         | `sug_promoter`                | read quarantine by version; **only writer** of clean storage   |
| Replicator      | `services/replication`               | worker (multi-cloud design only)               | `sug_replicator`              | read clean; create-only on the GCS replica                     |
| Dashboard       | `apps/dashboard`                     | Next.js; server-side proxy to the API          | none (calls the API)          | none                                                           |
| ClamAV          | `clamd` container                    | daemon on an internal network                  | none                          | none                                                           |
| PostgreSQL 18   | `migrations/`                        | database, job queue (`SKIP LOCKED`), audit log | six roles, row-level security | —                                                              |

Shared libraries in `packages/`: `storage` (S3/GCS providers), `crypto` (SUG1 envelope),
`security-engine` (filename, magic bytes, MIME, size, format and archive checks), `scanner` (ClamAV and
YARA-X adapters, rules), `decision-engine` (R1–R7), `policy-engine` (policy schema and presets), `audit`
(hash chain and checkpoints), `shared` (configuration, job queue), `sdk` (TypeScript client).

## 2. Trust zones

```mermaid
flowchart LR
  subgraph Untrusted
    C[Client application<br/>API key]
    B[Browser<br/>console / operator]
  end
  subgraph Edge
    V[Dashboard<br/>Next.js BFF proxy]
    A[API<br/>Fastify]
  end
  subgraph QZ["Quarantine zone"]
    Q[(Quarantine bucket<br/>versioned)]
    S[Scanner<br/>ClamAV + YARA-X + format checks]
  end
  subgraph DZ["Decision zone"]
    D[Decision worker<br/>rules R1–R7]
    DB[(PostgreSQL<br/>jobs, decisions, audit chain)]
  end
  subgraph TZ["Trusted zone"]
    P[Promoter<br/>re-verify + encrypt]
    CL[(Clean bucket<br/>AES-256-GCM ciphertext)]
  end
  C -- HTTPS --> A
  B -- HTTPS --> V -- server-side --> A
  A -- stream upload --> Q
  A --> DB
  S -- read exact version --> Q
  S --> DB
  D --> DB
  P -- re-read exact version --> Q
  P -- write ciphertext --> CL
  P --> DB
  A -- verify-before-release download --> CL
```

The scanner can read quarantine but cannot write anywhere in storage and never receives the key
encryption key (`packages/shared/src/config.ts`: the KEK is optional only for the scanner). Only the
promoter can write clean storage; this was verified against real AWS IAM in
[`docs/track4/p25-verify.txt`](../track4/p25-verify.txt) (for example "scanner PUT clean → AccessDenied").

## 3. Upload lifecycle

```mermaid
sequenceDiagram
  autonumber
  participant App as Client app (API key)
  participant API
  participant Q as Quarantine storage
  participant DB as PostgreSQL
  participant Scan as Scanner
  participant Dec as Decision worker
  participant Pro as Promoter
  participant CL as Clean storage
  App->>API: POST /api/v1/upload/session {filename, declaredMime, declaredSize}
  API->>DB: policy pre-check, create session (pinned policy version)
  API-->>App: sessionId + upload token (EdDSA JWT, aud sug-upload, 10 min, single use)
  App->>API: PUT /api/v1/upload/{sessionId} (raw body, Bearer upload token)
  API->>Q: stream object, compute SHA-256 server-side
  Q-->>API: VersionId
  API->>DB: file version identity (bucket, key, versionId, sha256, size) + scan job
  API-->>App: 202 {fileId, scanJobId, sha256, versionId}
  Scan->>DB: lease job (SKIP LOCKED)
  Scan->>Q: GET exact versionId
  Scan->>DB: findings bound to the same identity
  Dec->>DB: evaluate R1–R7 → ALLOW / QUARANTINE / BLOCK / ERROR
  Pro->>Q: re-download exact versionId, recompute SHA-256 and size
  alt identity matches and decision is ALLOW
    Pro->>CL: SUG1 envelope (AES-256-GCM, AAD = identity)
    Pro->>DB: PROMOTED + audit event
  else mismatch
    Pro->>DB: BLOCKED (HASH_MISMATCH) + audit event
  end
  App->>API: GET /api/v1/upload/{sessionId}/status (poll)
  App->>API: GET /api/v1/files/{fileId} → decrypted, verified bytes
```

There are no webhooks: integrations poll the status endpoint. Upload request bodies are capped at
50 MB by the API (`bodyLimit`); policies can set lower limits.

## 4. Decision rules

The decision engine (`packages/decision-engine/src/engine.ts`) is a pure function. It evaluates the
rules in this order and stops at the first that fires.

```mermaid
flowchart TD
  start([Findings for one file version]) --> R1{R1 identity of every<br/>finding = file version?}
  R1 -- no --> BLOCK1[BLOCK]
  R1 -- yes --> R3{R3 threat: FAIL finding<br/>CRITICAL/HIGH, or archive<br/>not allowed by policy}
  R3 -- yes --> BLOCK3[BLOCK]
  R3 -- no --> R2{R2 required check<br/>missing or errored?}
  R2 -- yes --> ERR[ERROR — never promoted]
  R2 -- no --> R4{R4 suspicious / medium<br/>finding or detector disagreement}
  R4 -- yes --> Q4[QUARANTINE or BLOCK<br/>per policy.onSuspicious]
  R4 -- no --> R5{R5 CDR required<br/>but not done?}
  R5 -- yes --> Q5[QUARANTINE]
  R5 -- no --> R6{R6 risk score ≥<br/>manual-review threshold?}
  R6 -- yes --> Q6[QUARANTINE<br/>manual review]
  R6 -- no --> ALLOW[R7 ALLOW]
```

R3 is checked before R2 so that a file which is both malicious and partly unscanned is reported as
BLOCK, not ERROR. Branch coverage of the engine is 100 %
([`docs/evidence/p18/branch-coverage.txt`](../evidence/p18/branch-coverage.txt)), and a 10,000-case
property test checks that no error path yields ALLOW
([`docs/evidence/p18/property-test-10000.txt`](../evidence/p18/property-test-10000.txt)).

File status (`file_status` in `migrations/001_types.sql`): `QUARANTINED` → `SCANNING` → `SCANNED` →
`PROMOTING` → `PROMOTED`, or `BLOCKED`, `IN_REVIEW` (quarantined for a human decision) or `ERROR`;
`DELETED` after deletion.

## 5. Encryption at rest (SUG1 envelope)

```mermaid
flowchart LR
  F[Approved plaintext<br/>exact version] --> E[AES-256-GCM<br/>fresh 256-bit DEK<br/>96-bit random nonce]
  ID[AAD: SUG-AAD-V1 + appId, fileId,<br/>storageVersionId, plaintext SHA-256] --> E
  E --> CT[Ciphertext + 128-bit tag]
  DEK[DEK] --> W[RFC 3394 key wrap]
  KEK[KEK — local secret file<br/>no KMS] --> W
  W --> WD[Wrapped DEK, 40 bytes]
  CT --> ENV["SUG1 | v1 | nonce | len | wrapped DEK | tag | ciphertext"]
  WD --> ENV
```

Each file gets its own data key. The associated data binds the ciphertext to the file's identity, so
an envelope copied onto another file fails authentication. The KEK is a local secret (Docker secret
or environment variable); there is no cloud KMS integration. Details and limits:
[KEY_MANAGEMENT.md](../security/KEY_MANAGEMENT.md), [ENCRYPTION.md](../security/ENCRYPTION.md).

## 6. Identity and tenancy

| Who                | Authenticates with                                                          | Token                                                                               | Scope                                                    |
| ------------------ | --------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- | -------------------------------------------------------- |
| Client application | API key `sug_<8 hex>_<64 hex>`, stored as HMAC-SHA-256 with a server pepper | —                                                                                   | key scopes `upload`, `read`, `files:delete`; one project |
| Upload request     | single-use upload token                                                     | EdDSA JWT, audience `sug-upload`, 10 minutes, bound to the session                  | one upload session                                       |
| Customer (console) | e-mail + password (Argon2id)                                                | EdDSA access JWT, audience `sug-console`, 15 minutes; rotating 7-day refresh cookie | organisation role owner / admin / developer / viewer     |
| Operator (staff)   | e-mail + password (Argon2id)                                                | EdDSA JWT, audience `sug-dashboard`                                                 | role admin / analyst / auditor                           |

Customer organisation roles are enforced inside PostgreSQL `SECURITY DEFINER` functions
(`migrations/017_p40_customer_tenancy.sql`) as well as in the API. Cross-tenant reads return 404
([`docs/evidence/p23/tenant-isolation-matrix.md`](../evidence/p23/tenant-isolation-matrix.md); live
check in [LIVE_SMOKE_TEST.md](../deployment/LIVE_SMOKE_TEST.md)).

## 7. Audit log

Every security-relevant action is appended through the database function `audit_append()`. Each
event stores `prev_hash` and `event_hash = SHA-256(previous hash ‖ canonical event fields)`; database
triggers reject updates and deletes on `audit_events`. Checkpoints sign the latest chain hash with
Ed25519 and are written to versioned (on AWS, Object Lock) storage. `GET /api/v1/audit/verify`
recomputes the chain. This makes tampering **detectable**, not impossible: someone with database
superuser rights and the signing key could rebuild a consistent chain after the last externally stored
checkpoint. See [AUDIT_INTEGRITY.md](../security/AUDIT_INTEGRITY.md).

## 8. Deployment shapes

```mermaid
flowchart TB
  subgraph MC["Multi-cloud design (Terraform)"]
    direction LR
    AWSAPI[Services on Docker hosts] --> S3Q[(AWS S3 quarantine)]
    AWSAPI --> S3C[(AWS S3 clean)]
    AWSAPI --> S3A[(AWS S3 audit<br/>Object Lock)]
    S3C -. replicator, ciphertext only .-> GCS[(GCS replica<br/>emulator-verified only)]
  end
  subgraph VM["Single-VM beta (live)"]
    direction LR
    U[Browser] --> VC[Vercel: dashboard + /api/v1 proxy]
    VC -- HTTPS --> CA[Caddy :443<br/>Azure VM]
    CA --> API2[API] --> PG[(PostgreSQL)]
    API2 --> MI[(MinIO)]
    SC[Scanner + ClamAV<br/>internal network] --> MI
    PR[Decision + promotion] --> MI
  end
```

|                | Multi-cloud design                                                               | Single-VM beta                                                      |
| -------------- | -------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| Storage        | AWS S3 (verified 18 Nov 2026), GCS replica (emulator only)                       | MinIO on the VM (third-party image pinned by digest)                |
| Credentials    | per-service IAM roles via `sts:AssumeRole`; GCS via Workload Identity Federation | Docker secrets generated on the VM                                  |
| Public surface | not deployed publicly                                                            | Caddy only (80/443); PostgreSQL, MinIO, ClamAV on internal networks |
| Docs           | [deployment.md](../deployment.md), [DEPLOYMENT_GCP.md](../DEPLOYMENT_GCP.md)     | [deployment/](../deployment/README.md)                              |
