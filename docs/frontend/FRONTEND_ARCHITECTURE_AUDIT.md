# Secure Upload Gateway (SUG) — Current-State Frontend Architecture Audit

**Status**: COMPLETED  
**Date**: 2026-11-14  
**Author**: Principal Software Architect & DevSecOps Lead  
**Scope**: Complete repository inspection, frontend/backend architecture audit, and framework evaluation.

---

## 1. Executive Summary

This audit establishes the baseline architectural state of the **Secure Upload Gateway (SUG)** repository prior to the construction of the administrative security dashboard (`apps/dashboard`).

The backend has completed Track 3 (Local MVP through Phase P23), including zero-clean-writes promotion, multi-engine scanning (ClamAV & YARA-X), cryptographic envelope encryption (`SUG1`), hash-chained audit logging, database invariant validation, and privilege-separated local Docker infrastructure.

Inspection of `apps/dashboard` reveals that it is currently an **uninitialized TypeScript workspace stub** (`@sug/dashboard`) consisting solely of a skeleton `package.json`, `tsconfig.json`, and an exported version identifier in `src/index.ts`. No web framework (neither Next.js nor Vite/React) has been initialized in code, though **ADR 0006 (`DEC-004`)** and the authoritative Build Plan formally specify an isolated **Next.js 16 (App Router, Tailwind CSS v4, shadcn/ui)** container under **Zone 8 (Z8)** zero-secret trust boundaries.

---

## 2. Findings Classification Table

| #   | Audit Item                         | Classification            | Current State Summary                                                                                    |
| --- | ---------------------------------- | ------------------------- | -------------------------------------------------------------------------------------------------------- |
| 1   | Repository Monorepo Structure      | **ALREADY IMPLEMENTED**   | pnpm 12.5.1 workspace containing `apps/*`, `services/*`, `packages/*`.                                   |
| 2   | Existing Frontend Framework        | **MISSING**               | `apps/dashboard` is a bare Node.js package stub; no UI framework initialized.                            |
| 3   | Existing Backend Framework         | **ALREADY IMPLEMENTED**   | Fastify 5.12.5 edge API gateway in `services/api`.                                                       |
| 4   | Package Manager & Lockfile         | **ALREADY IMPLEMENTED**   | pnpm 12.5.1 with root `pnpm-lock.yaml`.                                                                  |
| 5   | Monorepo Shared Packages           | **ALREADY IMPLEMENTED**   | `@sug/shared`, `@sug/sdk`, `@sug/policy-engine`, `@sug/crypto`, etc.                                     |
| 6   | Architectural Boundary Enforcement | **ALREADY IMPLEMENTED**   | ESLint `boundaries` plugin strictly confines `app-dashboard` to `@sug/shared` and `@sug/sdk`.            |
| 7   | Dashboard User Authentication API  | **ALREADY IMPLEMENTED**   | Fastify `/api/v1/auth/login`, `/refresh`, `/logout` using Argon2id, Ed25519 JWT, and HttpOnly cookies.   |
| 8   | RBAC Authorization Model           | **ALREADY IMPLEMENTED**   | Database `role` check (`admin`, `analyst`, `auditor`) enforced by Fastify route preHandlers.             |
| 9   | API Integration Client             | **PARTIALLY IMPLEMENTED** | `@sug/sdk` provides `SugClient`, but browser-oriented session & refresh handling in UI is unbuilt.       |
| 10  | Frontend Routing System            | **MISSING**               | No route tree or page structure exists in `apps/dashboard`.                                              |
| 11  | Design System & UI Components      | **MISSING**               | No component library, CSS framework, or design tokens currently installed.                               |
| 12  | Frontend Test Framework            | **MISSING**               | Root uses Vitest 5.0.1 for backend tests; no React/DOM testing utilities configured in `apps/dashboard`. |
| 13  | Frontend Build Process             | **PARTIALLY IMPLEMENTED** | Only `tsc` exists in `apps/dashboard/package.json`; no web bundler/optimizer configured.                 |
| 14  | Docker Dashboard Service           | **MISSING**               | `docker-compose.yml` runs backing services and scanner; dashboard container not yet defined.             |
| 15  | Centralized Design Tokens          | **MISSING**               | Proposed dark security control plane palette exists in specification, not yet instantiated in code.      |
| 16  | Animation Foundation               | **MISSING**               | No motion library or reusable animation variants in place.                                               |

---

## 3. Deep-Dive Architecture Inspection

### 3.1 Repository Architecture & Workspace Organization

- **Workspace Tooling**: pnpm v12.5.1 with strict hoisted isolation.
- **Node.js Target**: Node.js v24.14.0 (Windows local execution environment).
- **TypeScript**: TypeScript 6.0.3 pinned monorepo-wide using project references (`composite: true`) referenced from root `tsconfig.json`.
- **Workspaces**:
  - `apps/`: `dashboard` (Z8 management frontend stub), `demo-client` (client integration stub).
  - `services/`: `api` (Fastify gateway), `scanner` (ClamAV & YARA-X queue worker), `promotion` (quarantine-to-clean promoter), `replication` (GCS replicator).
  - `packages/`: `shared`, `storage`, `policy-engine`, `security-engine`, `scanner`, `decision-engine`, `crypto`, `audit`, `sdk`.

### 3.2 Framework Verification (Frontend & Backend)

1. **Frontend (`apps/dashboard`)**:
   - `package.json`: Contains only `"main": "./dist/index.js"`, `"scripts": { "build": "tsc", "typecheck": "tsc --noEmit" }`, and dependencies on `@sug/shared` and `@sug/sdk`.
   - `vite.config.*`: **None** found anywhere in the repository.
   - `next.config.*`: **None** found currently in `apps/dashboard`.
   - **Conclusion**: The frontend has **not yet been scaffolded**.
   - **Framework Recommendation**: We recommend implementing **Next.js 16 (App Router)** in accordance with **ADR 0006 (`DEC-004`)** and the Build Plan. Next.js 16 provides the necessary server-side Route Handlers to reverse-proxy `/api/v1/auth` cookies safely, enforce CSP headers, and render server shells without leaking client credentials.

2. **Backend (`services/api`)**:
   - Framework: **Fastify v5.12.5**.
   - Security Plugins: `@fastify/helmet` (v13.1.1), `@fastify/cors` (v11.3.0), `@fastify/rate-limit` (v11.2.0), `@fastify/cookie` (v11.1.2), `@fastify/swagger` (v9.9.0).
   - Database Connection: PostgreSQL pool via `pg` (v8.23.0) using least-privilege `sug_api` database role.

### 3.3 Authentication & Authorization Implementation

The backend already provides complete, tested endpoints for dashboard user management in `services/api/src/routes/user-auth.ts`:

1. **`POST /api/v1/auth/login`**:
   - Accepts `{ email, password }`.
   - Validates password hash via Argon2id against PostgreSQL `users` table.
   - Enforces lockout protection (locks account for 15 minutes after 5 consecutive failed attempts, returning HTTP 423).
   - Generates an Ed25519 (EdDSA) short-lived JWT access token:
     - `iss`: `"sug-api"`
     - `aud`: `"sug-dashboard"`
     - `exp`: 900 seconds (15 minutes)
     - `role`: `'admin' | 'analyst' | 'auditor'`
   - Generates a cryptographically random, 7-day refresh token in `refresh_tokens` table.
   - Sets the refresh token as an `HttpOnly; Secure; SameSite=Strict` cookie named `sug_refresh_token` scoped to path `/api/v1/auth`.

2. **`POST /api/v1/auth/refresh`**:
   - Reads `sug_refresh_token` from cookie.
   - Detects token reuse (if reused, immediately revokes all user sessions and clears cookie).
   - Rotates the refresh token (issues a new cookie) and emits a fresh 15-minute access token.

3. **`POST /api/v1/auth/logout`**:
   - Revokes refresh token in database and clears the `sug_refresh_token` cookie.

4. **`GET /api/v1/auth/me`**:
   - Requires `Authorization: Bearer <accessToken>`.
   - Returns `{ id, email, role, createdAt }`.

5. **Role-Based Access Control (RBAC)**:
   - Backend enforces three distinct roles:
     - `admin`: Full administrative access (policies, users, overrides, configuration).
     - `analyst`: Operational security review (quarantined files, scans, decisions, manual review overrides).
     - `auditor`: Read-only compliance review (audit hash chain verification, security events, checkpoints).

### 3.4 API Integration Architecture

- **Canonical Specification**: Documented comprehensively in `docs/openapi.json` (31 distinct API paths).
- **Client SDK**: `packages/sdk` implements `SugClient`:
  - Supports `userToken` and `apiKey` authentication modes.
  - Implements typed endpoints for upload sessions, streaming upload, scan status retrieval, security decisions, manual review overrides, file metadata, security events query, and audit chain cryptographic verification.
- **Architectural Boundary (DEC-004 / ADR 0006 / ESLint `boundaries`)**:
  - `apps/dashboard` is classified as Zone 8 (Z8).
  - ESLint boundary rule:
    ```js
    {
      from: { element: { type: 'app-dashboard' } },
      allow: [
        { to: { element: { type: 'pkg-shared' } } },
        { to: { element: { type: 'pkg-sdk' } } },
      ],
    }
    ```
  - The dashboard **MUST NOT** import `@sug/storage`, `@sug/crypto`, `@sug/scanner`, or any database connection pools. Direct database access from the dashboard is prohibited by architectural policy and enforced by static analysis.

---

## 4. Architectural Risks & Compatibility Considerations

1. **Monorepo TypeScript Compatibility (`tsc -b`)**:
   - The root build script runs `tsc -b`, referencing `apps/dashboard`.
   - `apps/dashboard/tsconfig.json` must be structured so that project references, JSX compilation (`preserve` or `react-jsx`), and path aliases compile cleanly without breaking `pnpm typecheck` or `pnpm build`.
2. **ESLint Boundary Compliance**:
   - Any helper or utility placed in `apps/dashboard` must strictly adhere to the `eslint-plugin-boundaries` configuration.
3. **Cookie Scoping & CORS**:
   - The Fastify backend sets refresh cookies on path `/api/v1/auth`. In local development, the Next.js frontend (e.g. port 3000) and Fastify API (port 3001 or 3000) run across distinct origins unless reverse-proxied.
   - Next.js Route Handlers in `app/api/*` act as a secure BFF, proxying requests to the Fastify API so cookies and bearer tokens are managed without cross-origin friction.
4. **Zero-Secret Frontend Principle**:
   - No backend secrets (database credentials, AWS access keys, KEKs) must ever enter client bundles or `.env.local` files for the dashboard.
   - API URLs must be configurable via `NEXT_PUBLIC_API_URL` or server-only `SUG_API_URL`.

---

## 5. Existing Code That Must Be Preserved

1. **All Phase P0–P23 Backend Implementations**:
   - Database schema & migrations 001–014.
   - Cryptographic envelope encryption and key provider (`packages/crypto`).
   - Deterministic policy and decision engines (`packages/policy-engine`, `packages/decision-engine`).
   - Scanner worker, ClamAV, YARA-X rules (`services/scanner`, `packages/scanner`).
   - Promotion service and zero-clean-writes guarantees (`services/promotion`).
   - Audit hash chain and checkpoint verification (`packages/audit`).
2. **Package Interfaces**:
   - `@sug/shared` configuration and job schemas.
   - `@sug/sdk` types and client methods.
3. **Automated Test Suites**:
   - 76 existing test files (1,076 tests) passing cleanly with exit code 0.
   - All tests in `tests/integration/` and `tests/unit/` must remain passing.

---

## 6. Next Steps & Implementation Plan

1. Document complete frontend architecture (`docs/frontend/FRONTEND_ARCHITECTURE.md`).
2. Document dependency rationale and decisions (`docs/frontend/DEPENDENCY_DECISIONS.md`).
3. Formulate design system tokens, scales, and component guidelines (`docs/frontend/DESIGN_SYSTEM.md`).
4. Initialize the Next.js 16 App Router foundation in `apps/dashboard` with Tailwind CSS v4 and required utilities.
5. Build the application shell (responsive collapsible sidebar, top navigation, user profile, route foundation, error boundaries).
6. Implement the centralized API client and authentication foundation.
7. Verify typechecking, linting, formatting, and unit tests.
8. Produce final setup report (`docs/frontend/FRONTEND_SETUP_REPORT.md`).
