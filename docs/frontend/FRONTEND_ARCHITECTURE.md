# Secure Upload Gateway (SUG) — Frontend Architecture Blueprint

**Status**: APPROVED  
**Date**: 2026-11-14  
**Target Application**: `apps/dashboard`  
**Security Zone**: Zone 8 (Z8 — Public Presentation & Analysis Control Plane)

---

## 1. Architectural Principles & Zero-Trust Boundary

The Secure Upload Gateway Dashboard is designed around four non-negotiable architectural axioms:

1. **Zero-Secret Zone 8 (Z8) Isolation**:
   The dashboard container holds **no database credentials**, **no cloud storage keys**, and **no encryption keys**. All data mutations and state queries are mediated exclusively through the Fastify API (`services/api`) via authenticated HTTPS requests.
2. **Authoritative Backend Decisioning**:
   The frontend never determines whether a file is safe, quarantined, or promoted. It visualizes authoritative backend cryptographic proofs, scan findings, and deterministic policy evaluations (`sug.decision/v1`).
3. **Backend-Enforced Authorization**:
   Navigation and UI controls reflect the user's role (`admin`, `analyst`, `auditor`), but frontend visibility is strictly a usability affordance. The backend independently validates EdDSA bearer tokens on every API transaction.
4. **Feature-Oriented Modular Architecture**:
   Code is organized by operational domain rather than horizontal technical silos. Each feature encapsulates its own API hooks, views, domain types, and sub-components.

---

## 2. Directory Structure & Module Topology

```text
apps/dashboard/
├── src/
│   ├── app/                               # Next.js App Router root
│   │   ├── (auth)/                        # Authentication route group (public layout)
│   │   │   └── login/                     # Login page (/login)
│   │   ├── (dashboard)/                   # Protected management control plane group
│   │   │   ├── layout.tsx                 # Core Dashboard Shell (Sidebar + Topbar)
│   │   │   ├── page.tsx                   # Overview redirect or default view
│   │   │   ├── overview/                  # System health, throughput, active alerts
│   │   │   ├── uploads/                   # Upload sessions and active transfers
│   │   │   ├── queue/                     # Real-time scan worker queue
│   │   │   ├── quarantine/                # Quarantined artifacts awaiting decision
│   │   │   ├── findings/                  # Threat findings & malware signatures
│   │   │   ├── policies/                  # Security policy editor & version diff
│   │   │   ├── integrity/                 # Exact artifact verification & TOCTOU status
│   │   │   ├── audit/                     # Cryptographic hash chain & checkpoints
│   │   │   ├── storage/                   # Storage provider & bucket telemetry
│   │   │   ├── integrations/              # ClamAV, YARA-X, and cloud sinks
│   │   │   ├── users/                     # RBAC users & role management
│   │   │   └── settings/                  # Dashboard & gateway configuration
│   │   ├── api/                           # Next.js Route Handlers (BFF reverse proxy)
│   │   │   └── auth/                      # Session cookie mediation (/api/auth/*)
│   │   ├── globals.css                    # Tailwind CSS v4 design tokens & base theme
│   │   ├── layout.tsx                     # Global Root Layout (Fonts, Providers)
│   │   ├── not-found.tsx                  # 404 Error view
│   │   ├── error.tsx                      # Global Error Boundary
│   │   └── loading.tsx                    # Top-level loading skeleton
│   ├── components/                        # Shared UI component library
│   │   ├── ui/                            # Atomic primitives (Button, Card, Badge, etc.)
│   │   ├── layout/                        # Shell layout components (Sidebar, Topbar, Nav)
│   │   ├── feedback/                      # Toast, Alerts, Loading states, Error displays
│   │   └── security/                      # Bound tuple badge, hash display, role guards
│   ├── features/                          # Domain-driven feature modules
│   │   ├── auth/                          # Auth state, login form, token rotation
│   │   ├── overview/                      # System metrics cards, pipeline throughput
│   │   ├── files/                         # File timeline, metadata inspector
│   │   ├── scans/                         # Scan findings table, engine outputs
│   │   ├── policies/                      # Policy rule viewer, schema validator
│   │   └── audit/                         # Chain verifier, checkpoint status
│   ├── lib/                               # Cross-cutting utilities & infrastructure
│   │   ├── api/                           # Centralized API client & fetch wrappers
│   │   ├── auth/                          # Token storage, role checks, session helpers
│   │   ├── animations/                    # Motion variants & transitions
│   │   ├── constants/                     # Centralized navigation items & app config
│   │   └── utils.ts                       # Class merging (cn) and formatting helpers
│   └── types/                             # Global & ambient TypeScript declarations
│       ├── auth.ts                        # User session & token types
│       ├── navigation.ts                  # Sidebar & breadcrumb contracts
│       └── api.ts                         # Standardized API response & problem details
├── public/                                # Static branding assets & favicon
├── next.config.ts                         # CSP headers, Turbopack, and build settings
├── package.json                           # App dependencies & scripts
├── tsconfig.json                          # Strict TypeScript project configuration
└── postcss.config.mjs                     # Tailwind CSS v4 processor configuration
```

---

## 3. Core Architectural Layers

### 3.1 Application Initialization & Providers

- **`app/layout.tsx`**: Bootstraps:
  - Font definitions (Geist Sans / Geist Mono or System Inter font scale).
  - `AuthProvider`: Context managing in-memory EdDSA access token, current user profile, and automatic proactive background refresh before the 15-minute expiration.
  - `QueryClientProvider`: TanStack React Query for caching, automatic revalidation, and request deduplication.
  - Global `Toaster`: Accessible notification stack (Sonner) styled to match the dark security control plane.

### 3.2 Global Layouts & Shell Architecture

- **Desktop Sidebar**:
  - Expanded width: `248px` with clear section headers (`WORKSPACE`, `SECURITY & GOVERNANCE`, `PLATFORM`).
  - Collapsed width: `72px` displaying centered icon buttons with accessible tooltips.
  - Interactive collapse/expand toggle persisted to localStorage.
- **Topbar**:
  - Breadcrumbs reflecting route hierarchy.
  - Gateway status indicator (connected to `/healthz`).
  - User role badge (`ADMIN`, `ANALYST`, `AUDITOR`).
  - User avatar/profile menu with explicit Logout action.
- **Mobile Responsive Drawer**:
  - Drawer sliding from left (`280px`) with backdrop blur.
  - Closes automatically on route navigation or escape key.

### 3.3 Navigation & Permission-Aware Rendering

- Centralized navigation configuration in `src/lib/constants/navigation.ts`:
  ```ts
  export interface NavItem {
    title: string;
    href: string;
    icon: React.ComponentType<{ className?: string }>;
    requiredRoles?: ('admin' | 'analyst' | 'auditor')[];
    badge?: string | number;
    disabled?: boolean;
  }
  ```
- Links evaluate current authenticated user role. Items with missing roles are cleanly hidden from navigation without leaking endpoints.

### 3.4 API & Data Architecture

- **Client Foundation**:
  - Centralized API layer (`src/lib/api/client.ts`) utilizing `@sug/sdk` types and typed HTTP fetch.
  - Automatically handles:
    - Base URL injection (`NEXT_PUBLIC_API_URL` or internal `/api/proxy`).
    - Injection of `Authorization: Bearer <accessToken>`.
    - Automatic 401 interception: triggers token rotation via `/api/v1/auth/refresh` before retrying failed queries.
    - Uniform RFC 7807 `ProblemDetails` error normalization.
- **Server State vs Local UI State**:
  - **Server State**: Managed strictly via TanStack React Query (`useQuery`, `useMutation`) with appropriate `staleTime` and cache invalidation keys.
  - **Local UI State**: Kept in local component state or URL search parameters for filters, pagination, dialog visibility, and tab selection.

### 3.5 Authentication & Session Lifecycle

```mermaid
sequenceDiagram
    actor Analyst as Security Analyst
    participant Browser as Browser Client
    participant NextBFF as Next.js BFF (/api/auth)
    participant Fastify as Fastify Gateway (/api/v1/auth)

    Analyst->>Browser: Enters credentials on /login
    Browser->>NextBFF: POST /api/auth/login { email, password }
    NextBFF->>Fastify: POST /api/v1/auth/login
    Fastify-->>NextBFF: 200 OK { accessToken, user } + Set-Cookie: sug_refresh_token
    NextBFF-->>Browser: 200 OK { accessToken, user } (stores token in-memory)

    loop Every 14 minutes (before 15m expiry)
        Browser->>NextBFF: POST /api/auth/refresh
        NextBFF->>Fastify: POST /api/v1/auth/refresh (forwards Cookie)
        Fastify-->>NextBFF: 200 OK { accessToken } + Rotated Cookie
        NextBFF-->>Browser: 200 OK { accessToken }
    end

    Analyst->>Browser: Clicks Logout
    Browser->>NextBFF: POST /api/auth/logout
    NextBFF->>Fastify: POST /api/v1/auth/logout
    NextBFF-->>Browser: 200 OK (clears in-memory token, redirects to /login)
```

---

## 4. Security & Accessibility Guardrails

1. **Content Security Policy (CSP)**:
   - Configured in `next.config.ts`:
     - `default-src 'self'`;
     - `script-src 'self' 'unsafe-eval' 'unsafe-inline'`;
     - `style-src 'self' 'unsafe-inline'`;
     - `connect-src 'self' http://localhost:* http://127.0.0.1:*`;
     - `img-src 'self' data:; frame-ancestors 'none'`.
2. **Safe Artifact Representation**:
   - Quarantined files are NEVER downloaded or previewed directly on the trusted dashboard origin.
   - All hashes (SHA-256) and filenames are sanitized and truncated safely using monospace badges.
3. **Accessibility**:
   - Full keyboard navigation (focus rings, `tabindex`, skip links).
   - High-contrast text compliance (APCA / WCAG AA on `#101110` background).
   - `prefers-reduced-motion` strictly honored by all animations.
