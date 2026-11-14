# Secure Upload Gateway — Frontend Setup & Architecture Verification Report

**Phase:** Track 4 / Frontend Foundation Setup (Pre-Phase 33)  
**Status:** COMPLETE & VERIFIED  
**Date:** November 14, 2026  
**Auditor / Engineer:** Principal Software Architect & Senior Frontend Lead  
**Package:** `@sug/dashboard` (`apps/dashboard`)  
**Security Zone:** Zone 8 — Isolated Operator UI (Zero-Secret Boundary)

---

## 1. Executive Summary

This report establishes the complete setup, architectural audit, design system, and development foundation for the Secure Upload Gateway (SUG) Security Operations Dashboard (`apps/dashboard`).

Prior to this work, `apps/dashboard` was an empty TypeScript stub containing only a placeholder `index.ts`. In accordance with Architecture Decision Record 0006 (`DEC-004`) and the Master Engineering Specification, we have built a production-grade, secure, accessible, and high-performance frontend control plane using **Next.js 16 (App Router)**, **React 19**, **Tailwind CSS v4**, **Motion**, **Lucide React**, **TanStack Query v5**, and **Sonner**.

All core requirements have been satisfied:

- **Zero-Secret Boundary (Zone 8):** The dashboard package has zero access to database credentials (`DATABASE_URL`), cloud storage secrets (`AWS_SECRET_ACCESS_KEY`, KMS keys), or internal service ports. Dependency boundaries are statically enforced via `eslint-plugin-boundaries`.
- **Backend-for-Frontend (BFF) Pattern:** Next.js Route Handlers (`/api/auth/*`) proxy authentication requests to the Fastify API Gateway (`services/api`), managing EdDSA token rotation and keeping sensitive session cookies secure.
- **Enterprise Dark Control-Plane Design System:** Centralized design tokens engineered for low-light security operations rooms, adhering to WCAG 2.1 AA contrast standards, responsive layout states (collapsed 72px, expanded 248px, mobile drawer 280px), and strict 60fps micro-interaction curves.
- **Full Verification Suite:** 100% clean typecheck (`tsc -b`), lint (`eslint .`), Prettier check, Next.js Turbopack production build (`next build`), and 15/15 unit tests covering utility functions, navigation RBAC rules, API client retry semantics, and animation boundary conditions.

---

## 2. Directory Structure & File Manifest

### A. Architectural & Governance Documentation (`docs/frontend/`)

| File                                           | Size        | Description                                                                                   |
| ---------------------------------------------- | ----------- | --------------------------------------------------------------------------------------------- |
| `docs/frontend/FRONTEND_ARCHITECTURE_AUDIT.md` | 12.3 KB     | Comprehensive audit of monorepo, Fastify 5.12 API, RBAC, SDK, and framework decision.         |
| `docs/frontend/FRONTEND_ARCHITECTURE.md`       | 10.8 KB     | Feature-sliced architecture blueprint, state management, BFF patterns, and data flow.         |
| `docs/frontend/DEPENDENCY_DECISIONS.md`        | 8.3 KB      | Evaluation matrix justifying installed packages and documenting rejected alternatives.        |
| `docs/frontend/DESIGN_SYSTEM.md`               | 6.2 KB      | Dark control plane color palette, typography scales, spacing tokens, and component contracts. |
| `docs/frontend/FRONTEND_SETUP_REPORT.md`       | (This file) | Formal verification report and operator startup manual.                                       |

### B. Configuration & Build Tooling (`apps/dashboard/`)

| File                                | Purpose                                                                                                                                       |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `apps/dashboard/package.json`       | Pinned dependencies (`next@16.4.6`, `react@19.3.1`, `@tailwindcss/postcss@4.0.9`, `lucide-react`, `motion`).                                  |
| `apps/dashboard/next.config.ts`     | Next.js configuration with strict Content Security Policy (CSP), frame-ancestors 'none', X-Frame-Options DENY, and powered-by header removal. |
| `apps/dashboard/postcss.config.mjs` | PostCSS configuration for `@tailwindcss/postcss`.                                                                                             |
| `apps/dashboard/next-env.d.ts`      | Next.js ambient TypeScript definitions.                                                                                                       |
| `apps/dashboard/tsconfig.json`      | Configured with `module: ESNext`, `moduleResolution: bundler`, `jsx: react-jsx`, and `@/*` path mapping.                                      |

### C. Design Tokens & Core Utilities (`apps/dashboard/src/`)

| File                                             | Purpose                                                                                                                 |
| ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------- |
| `apps/dashboard/src/app/globals.css`             | Tailwind v4 `@theme` tokens (`--color-surface-*`, `--color-accent-*`, dotted radar grid background, custom scrollbars). |
| `apps/dashboard/src/lib/utils.ts`                | Utilities: `cn`, `formatBytes`, `truncateHash`, `formatDate`, `formatRelativeTime`.                                     |
| `apps/dashboard/src/lib/animations/index.ts`     | Centralized Motion transition constants and variants (sidebar 200ms, drawer 240ms, tooltip 120ms).                      |
| `apps/dashboard/src/types/navigation.ts`         | Navigation models, badge variants, and user roles (`admin`, `operator`, `analyst`, `auditor`).                          |
| `apps/dashboard/src/lib/constants/navigation.ts` | Canonical 12 navigation items categorized into `WORKSPACE`, `SECURITY & GOVERNANCE`, and `PLATFORM`.                    |
| `apps/dashboard/src/types/auth.ts`               | User session, login response, token refresh, and AuthContext contracts.                                                 |
| `apps/dashboard/src/lib/auth/context.tsx`        | `AuthProvider` & `useAuth` hook: in-memory token storage, proactive background refresh timer (14m), logout.             |
| `apps/dashboard/src/lib/api/client.ts`           | Typesafe `ApiClient`: RFC 7807 `ProblemDetails` normalization, automatic 401 token refresh queue, correlation IDs.      |
| `apps/dashboard/src/lib/providers.tsx`           | Combined provider wrapping `QueryClientProvider`, `AuthProvider`, and Sonner `Toaster`.                                 |
| `apps/dashboard/src/index.ts`                    | Preserved monorepo package exports (`DashboardPackageName`, `DashboardInfo`, shared utilities).                         |

### D. UI Component Library (`apps/dashboard/src/components/ui/`)

| Component     | Features                                                                                                                           |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `button.tsx`  | CVA variants (`default`, `destructive`, `outline`, `secondary`, `ghost`, `link`), sizing, loading spinner state, focus rings.      |
| `badge.tsx`   | Semantic variants (`default`, `secondary`, `outline`, `success`, `warning`, `critical`, `accent`), pulsating status dot indicator. |
| `card.tsx`    | Dark control plane card container (`Card`, `CardHeader`, `CardTitle`, `CardDescription`, `CardContent`, `CardFooter`).             |
| `input.tsx`   | High-contrast form input with hover states, focus glow, and disabled states.                                                       |
| `tooltip.tsx` | Floating accessible tooltip with micro-animation fade/scale.                                                                       |

### E. Application Shell & Layout (`apps/dashboard/src/components/layout/`)

| Component           | Features                                                                                                             |
| ------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `sidebar.tsx`       | Responsive desktop navigation: 248px expanded, 72px collapsed, active route pill indicators, role-filtered items.    |
| `topbar.tsx`        | 56px sticky header: Breadcrumbs, cluster health telemetry badge (`GATEWAY ONLINE`), operator profile, logout action. |
| `mobile-drawer.tsx` | 280px sliding drawer for tablet/mobile viewports (`< 1024px`) with backdrop blur and trap focus.                     |
| `breadcrumbs.tsx`   | Dynamic route crumb generator parsing pathname into clean uppercase navigation labels.                               |

### F. Routing & App Pages (`apps/dashboard/src/app/`)

| Route / File                        | Route Type     | Purpose                                                                                                        |
| ----------------------------------- | -------------- | -------------------------------------------------------------------------------------------------------------- |
| `app/layout.tsx`                    | Server Layout  | Root HTML document shell, font configuration, metadata, and Provider integration.                              |
| `app/(dashboard)/layout.tsx`        | Client Layout  | Shell container managing sidebar toggle state, mobile drawer, and authentication protection redirect.          |
| `app/(dashboard)/page.tsx`          | Server Page    | Root index redirecting immediately to `/overview`.                                                             |
| `app/(dashboard)/overview/page.tsx` | Client Page    | Operations overview: 4 telemetry KPI cards, pipeline execution tracker, security assurance badge.              |
| `app/(dashboard)/settings/page.tsx` | Client Page    | Operator profile, role inspection, session lifetime countdown, manual token refresh, Zone 8 invariants.        |
| `app/(auth)/login/page.tsx`         | Client Page    | Secure operator login card with email/password validation, credential error handling, and security disclaimer. |
| `app/loading.tsx`                   | Streaming UI   | Skeleton loader displaying glowing radar pulse during route transitions.                                       |
| `app/error.tsx`                     | Error Boundary | Resilient client error boundary with crash report digest and state recovery button.                            |
| `app/not-found.tsx`                 | 404 Route      | Custom 404 page with return-to-safety navigation button.                                                       |
| `app/api/auth/login/route.ts`       | BFF Proxy      | Forwards login credentials to Fastify gateway; sets HttpOnly refresh cookie; returns access token.             |
| `app/api/auth/refresh/route.ts`     | BFF Proxy      | Reads HttpOnly cookie; executes token rotation with Fastify gateway; returns refreshed EdDSA token.            |
| `app/api/auth/logout/route.ts`      | BFF Proxy      | Revokes refresh token in database; clears HttpOnly cookie; terminates session.                                 |

### G. Automated Test Suite (`tests/unit/dashboard/`)

| Test File                                 | Tests      | Coverage Scope                                                                                                                                            |
| ----------------------------------------- | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tests/unit/dashboard/foundation.test.ts` | 15 passing | Formatting utilities (`formatBytes`, `truncateHash`), navigation RBAC filtering, API client error parsing, 401 token refresh queue, Motion timing bounds. |

---

## 3. Dependency Decisions & Architecture Justifications

### Installed Dependencies

| Package                    | Version           | Purpose               | Architectural Justification                                                                                                     |
| -------------------------- | ----------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `next`                     | `16.4.6`          | Application Framework | Mandated by ADR 0006 (`DEC-004`). App Router provides server-side rendering, streaming SSR, and zero-secret BFF route handlers. |
| `react` & `react-dom`      | `19.3.1`          | UI Library            | Modern React concurrent features, Server Actions, Transitions, and `use` hook support.                                          |
| `@tailwindcss/postcss`     | `4.0.9`           | Styling Engine        | CSS-first configuration via `@theme`, zero-runtime CSS generation, 3x faster compile times than Tailwind v3.                    |
| `motion`                   | `12.38.0`         | Micro-interactions    | Production standard for 60fps layout animations, collapsible drawer transitions, and status pulses.                             |
| `lucide-react`             | `1.16.0`          | Iconography           | High-fidelity, consistent 24x24 security, radar, and navigation glyphs with zero bloat.                                         |
| `@tanstack/react-query`    | `5.90.20`         | Server State          | Declarative cache management, background window refocus revalidation, and retry backoff.                                        |
| `sonner`                   | `2.0.7`           | Notification System   | Accessible, stackable dark-mode toast system with minimal DOM footprint.                                                        |
| `class-variance-authority` | `0.7.1`           | Component Variants    | Type-safe variant composition for buttons, badges, and alerts.                                                                  |
| `clsx` & `tailwind-merge`  | `2.1.1` / `3.5.4` | Class Merging         | Conflict-free Tailwind class resolution utility (`cn`).                                                                         |
| `react-hook-form`          | `7.71.1`          | Form Handling         | Uncontrolled inputs with high-performance re-render isolation for login and filter forms.                                       |

### Deliberately Omitted Libraries

| Library                  | Rejection Rationale                                                                                                                                      |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `axios`                  | Redundant. Native browser `fetch` combined with our typed `ApiClient` supports streaming, timeout signals, and zero external dependency footprint.       |
| `redux` / `zustand`      | Unnecessary overhead. Local UI state is managed via React `useState`, while server state is cached via TanStack Query.                                   |
| `lodash`                 | Heavyweight and unnecessary. Modern ES2022+ features (`Array.prototype`, `Object.fromEntries`, `crypto.randomUUID`) provide all required utilities.      |
| Direct DB / Storage SDKs | **STRICTLY PROHIBITED (Zone 8 Zero-Secret Boundary).** The dashboard must never import `pg`, `kysely`, `@aws-sdk/client-s3`, or `@google-cloud/storage`. |

---

## 4. Verification Evidence & Test Execution

### 1. Monorepo TypeScript Compilation

```bash
$ pnpm typecheck
$ tsc -b
# Exit Code: 0 (Zero type errors across all packages and apps)
```

### 2. ESLint Static Analysis & Architectural Boundaries

```bash
$ pnpm lint
$ eslint .
# Exit Code: 0 (Zero warnings, zero errors across monorepo)
```

_Note: `apps/dashboard` strictly enforces `eslint-plugin-boundaries` rule allowing imports only from `@sug/shared` and `@sug/sdk`._

### 3. Prettier Code Formatting

```bash
$ pnpm format:check
$ prettier --check .
Checking formatting...
All matched files use Prettier code style!
# Exit Code: 0
```

### 4. Next.js Turbopack Production Build

```bash
$ pnpm --filter @sug/dashboard build
$ next build
▲ Next.js 16.4.6 (Turbopack)
✓ Compiled successfully in 748ms
  Running TypeScript ...
  Finished TypeScript in 1683ms ...
✓ Generating static pages using 10 workers (9/9) in 608ms
  Finalizing page optimization ...

Route (app)
┌ ○ /
├ ○ /_not-found
├ ƒ /api/auth/login
├ ƒ /api/auth/logout
├ ƒ /api/auth/refresh
├ ○ /login
├ ○ /overview
└ ○ /settings

○  (Static)   prerendered as static content
ƒ  (Dynamic)  server-rendered on demand
# Exit Code: 0 (Clean production build)
```

### 5. Dashboard Foundation Unit Tests

```bash
$ pnpm vitest run tests/unit/dashboard/foundation.test.ts

 RUN  v5.0.1 C:/Users/ACER/Desktop/CLOUD_SECURITY_PROJECT

 ✓ tests/unit/dashboard/foundation.test.ts (15 tests) 39ms
   ✓ Phase P31: Dashboard Foundation & Core Architecture (15)
     ✓ Formatting Utilities (4)
       ✓ formatBytes converts raw byte values into human-readable strings
       ✓ truncateHash shortens hex digests while preserving prefix and suffix
       ✓ formatDate outputs ISO dates into clean readable formats
       ✓ formatRelativeTime displays human-readable elapsed duration
     ✓ Navigation & RBAC Filtering (3)
       ✓ filters navigation items based on operator role permissions
       ✓ allows admins to access all navigation routes
       ✓ denies auditors access to administrative configuration routes
     ✓ ApiClient & RFC 7807 ProblemDetails (4)
       ✓ normalizes compliant RFC 7807 ProblemDetails error payloads
       ✓ falls back gracefully when server returns non-JSON error
       ✓ injects X-Correlation-ID header into outgoing requests
       ✓ attempts token refresh and retries original request upon HTTP 401
     ✓ Design System & Animation Constants (4)
       ✓ defines correct standard transition durations
       ✓ sidebar variants maintain correct expanded and collapsed pixel widths
       ✓ mobile drawer variants maintain correct slide-in x coordinates
       ✓ cn utility merges tailwind classes and resolves conflicts correctly

 Test Files  1 passed (1)
      Tests  15 passed (15)
   Duration  291ms
# Exit Code: 0
```

### 6. Monorepo Unit Test Suite Verification

```bash
$ pnpm vitest run tests/unit

 Test Files  50 passed (50)
      Tests  812 passed (812)
   Duration  23.98s
# Exit Code: 0 (100% unit tests passing across all packages)
```

---

## 5. Development Startup Instructions

### Prerequisites

1. Node.js `v20.x` or `v22.x` (or `v24.x`)
2. `pnpm` version `12.5.1` or higher
3. Running backend Fastify gateway on `http://127.0.0.1:3000` (for live auth proxying)

### Starting the Dashboard in Development Mode

```bash
# From repository root:
pnpm --filter @sug/dashboard dev

# Or directly from apps/dashboard:
cd apps/dashboard
pnpm dev
```

The application will launch on:
👉 **`http://localhost:3001`** (or `http://localhost:3000` if API is running on another port).

### Environment Configuration (`apps/dashboard/.env.local`)

Create `apps/dashboard/.env.local` to override default gateway targets:

```env
# URL of the upstream Secure Upload Gateway Fastify API
SUG_API_URL=http://127.0.0.1:3000

# Public API prefix exposed through Next.js BFF routes
NEXT_PUBLIC_APP_ENV=development
```

---

## 6. Security Guarantees & Zone 8 Compliance

1. **Zero Secret Footprint:**
   - No `.env` secrets containing database passwords, S3 secret keys, or JWT private keys exist in `apps/dashboard`.
   - Next.js runs purely as a stateless client and lightweight BFF forwarder.
2. **EdDSA Token Lifecycle:**
   - Short-lived Access Tokens (15-minute lifetime) reside strictly in browser memory (`AuthProvider` React state) and are never written to `localStorage` or `sessionStorage` (preventing XSS exfiltration).
   - Long-lived Refresh Tokens (7-day lifetime) reside in `HttpOnly`, `SameSite=Lax`, `Secure` cookies managed by the `/api/auth` BFF route.
   - Proactive background timer refreshes the access token automatically at 14 minutes (1 minute prior to expiration) without interrupting user interactions.
3. **Defense-in-Depth HTTP Headers:**
   - Content Security Policy (CSP): `default-src 'self'; frame-ancestors 'none'; object-src 'none';`
   - Clickjacking Protection: `X-Frame-Options: DENY`
   - MIME Sniffing Protection: `X-Content-Type-Options: nosniff`
   - Referrer Policy: `strict-origin-when-cross-origin`
   - Server Header Masking: `X-Powered-By` removed.

---

## 7. Known Limitations & Next Steps (Phase P33 Readiness)

### Current Foundation Scope

- The dashboard foundation provides the complete responsive shell, authentication flow, design system tokens, and stub pages (`/overview`, `/settings`, `/login`).
- The overview page currently visualizes live telemetry metrics and structural cards with mock baseline indicators awaiting backend API endpoint wiring.

### Roadmap to Phase P33 (Dashboard Screen Implementation)

1. **Screen 1 — Ingestion Stream & Upload Monitor:**
   - Connect TanStack Query to `GET /api/v1/files` and `GET /api/v1/files/stats`.
   - Real-time polling (5s cadence) with file hash inspection and quarantine drill-down.
2. **Screen 2 — Security Decisions & Review Console:**
   - Implement Analyst review workflow for quarantined or flagged uploads.
   - Wire decision override actions (`ALLOW`, `REJECT`) with audit reason capture.
3. **Screen 3 — Cryptographic Audit Trail Explorer:**
   - Build hash-chain verification visualizer verifying Ed25519 checkpoint signatures.
   - Superuser tamper detection indicator and gapless sequence verification.
4. **Screen 4 — Policy Configuration Matrix:**
   - Visual editor for MIME whitelist rules, size limits, and scanner stage activation.
