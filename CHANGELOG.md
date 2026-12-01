# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] — proposed 1.0.0-rc.1

### Added

- **Single-VM deployment kit** (`infrastructure/deploy`): Docker Compose with Caddy as the only public
  service, internal networks for PostgreSQL, MinIO and the scanner, generated Docker secrets, backup,
  update, admin-creation and smoke-test scripts, and an idle self-stop timer for Azure VMs. Documented in
  `docs/deployment/` (live on Azure for Students with the dashboard on Vercel, 30 Nov 2026).
- **Repository documentation:** `docs/architecture/SYSTEM_ARCHITECTURE.md` (Mermaid diagrams),
  ten pages in `docs/security/`, `docs/api/` (API reference, OpenAPI notes, quick start, SDK guide),
  `docs/evidence/README.md` (evidence index) and `docs/evidence/limitations/KNOWN_LIMITATIONS.md`,
  `docs/repository-audit/` (publication audit, cleanup log, quality report).
- **Responsive and accessibility pass of the dashboard** (`docs/ui-ux/`): UI audit, a 26-route ×
  15-viewport test matrix, before/after screenshots, an accessibility report and a final QA report.
  New `scripts/e2e-responsive.mjs` (Playwright, 146 checks: public pages at five widths, sign-in
  validation, the mobile navigation drawer for customers and, optionally, staff, the Add User dialog and
  13 operator routes).
- **Developer tooling:** `scripts/preflight.mjs` (read-only environment check).
- **Screenshots by role** (`docs/screenshots/`): 33 screens of the operator dashboard (admin, analyst,
  auditor) and the developer console (owner, developer, viewer), captured from a local run of the real
  code.
- **Community files:** `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `GOVERNANCE.md`, `CITATION.cff`, issue and
  pull-request templates.
- **CI:** CodeQL workflow and Dependabot configuration (npm, GitHub Actions, scanner Dockerfile).
- **Self-service product (P40, ADR 0011).**
  - Customer accounts with a separate token audience.
  - Organisations with owner/admin/developer/viewer roles.
  - Projects with policy presets.
  - API-key create, rotate, revoke and expiry.
  - Files and decisions per project; usage against developer-beta limits; onboarding checklist.
  - Customer console at `/console` and a public product page at `/welcome`.
  - Migration `017_p40_customer_tenancy.sql`: every customer write goes through a `SECURITY DEFINER`
    function that re-checks membership.
- **Platform-owner console** at `/admin`, built from the operator dashboard's existing components (KPI cards, chart panels, Service Status panel, User Management table, confirmation dialog) (`/api/v1/admin/*`, staff admins only): customers, organisations,
  adoption, security events, queues. Organisation suspension disables its API keys.
- **Limits.** Monthly upload quota (HTTP 429), organisation file-size limit, and the suspension check at
  upload-session creation.
- **Tests and tools.**
  - `tests/integration/api/p40-console.test.ts`: 15 tests, including cross-tenant checks.
  - `scripts/e2e-customer-journey.mjs`: Playwright browser journey, 20 steps.
- Google Cloud Storage provider (`packages/storage/src/gcs-provider.ts`). It uses the object generation as
  the artifact version and creates objects write-once (`ifGenerationMatch=0`). SHA-256 and length are
  enforced while streaming, so on a mismatch no object is created. Reads use the exact generation only.
- Replication worker (`services/replication`): S3 clean → GCS replica of the AES-256-GCM ciphertext.
  - Jobs are claimed with `FOR UPDATE SKIP LOCKED`, retried with backoff, and fail closed with audit events.
  - A reaper marks jobs stuck after their final attempt as `DEAD`.
  - The promoter queues replication inside the promotion transaction.
- AWS → Google Cloud Workload Identity Federation client, with no service-account keys.
- Terraform for Google Cloud (`infrastructure/gcp`): replica bucket with retention, scratch test bucket,
  create-only replicator and read-only auditor service accounts, WIF pool limited to two AWS roles, and
  an optional budget.
- Migration `016_p27_replication.sql`: replication heartbeats and a claim index.
- Scripts for GCP: `gcp-inspect`, `gcp-tf-plan`, `gcp-tf-apply`, `gcp-p26-verify`, `gcp-p27-verify`,
  and `release-verify.ps1`. Also `start-dashboard.ps1 -Gcp`.
- Release documents: `docs/audit/*`, `docs/DEPLOYMENT_GCP.md`, `SECURITY.md`, `CONTRIBUTING.md`, and a
  rewritten `README.md`.
- CI: Terraform `fmt`/`validate` for AWS and GCP, a production dependency audit that fails on high
  severity, and least-privilege workflow permissions.

### Fixed

- Sign-in and sign-up showed the proxy's raw text ("fetch failed (UND_ERR_CONNECT_TIMEOUT)") when the
  gateway server was down. They now say that the service is offline and that nothing was sent or
  saved; a failed network request gets its own message. Gateway messages (wrong password, validation,
  rate limit) are unchanged.
- Product page: capability cards broke at tablet widths (hash wrapped two characters per line, rule
  labels overlapped); empty band in the lead card; cURL payload overflowed its panel; dashboard
  screenshots unreadable on phones; long empty stretches in the seven-step story.
- The page metadata pointed at `/favicon.ico`, which did not exist (404 on every page load).
- Dashboard on phones and tablets (details in `docs/ui-ux/UI_AUDIT_REPORT.md`):
  - The operator dashboard's menu button did nothing: the drawer closed itself in the same render it
    opened. Both shells now share an accessible navigation drawer (focus handling, Escape, backdrop,
    closes on navigation and when widened to desktop). The developer console had no mobile navigation
    at all and now uses the same drawer.
  - Sign-in and sign-up forms submitted before JavaScript loaded sent the password in the URL; they now
    use `method="post"`.
  - `/` sent first-time visitors to the operator sign-in instead of `/welcome`.
  - Horizontal overflow and clipped controls at 320–375 px (landing header, Upload Center selector,
    pagination, Processing Operations chart, tables without a scroll container); squashed table columns;
    the notifications panel opened off-screen.
  - Layout shift of 0.21–0.33 on phones while data pages loaded (now 0).
- Accessibility: text and badge contrast raised to WCAG AA, `main` landmarks and a skip link, card titles
  as `h2`, focus moved into and kept inside dialogs, Escape closes menus, settings tabs follow the ARIA
  tabs pattern, scrollable regions are keyboard-focusable, rebuilt 404 page. axe-core reports 0
  violations on 26 routes at 390, 768 and 1440 px (automated scan only, not a conformance claim).
- `scripts/e2e-customer-journey.mjs` selectors updated for the redesigned console.
- Office documents under a policy that forbids archives (the `documents` preset) were always BLOCKED
  with `ARCHIVE_FORBIDDEN`: the scanner recorded their executable-entry check as
  `scanner.archive.entries`. It is now `scanner.ooxml.entries` for documents admitted as documents; an
  executable inside the document still blocks. New unit and integration tests.
- Developer-console customer accounts appeared in the operator dashboard's User Management (as
  "Auditor / Pending") and could be edited or deleted there. Staff user queries now exclude them.
- `scripts/git-publish.ps1` no longer contains the AWS account ID and personal e-mail fragments; they
  are read from a git-ignored local deny-list. (They remain in earlier commits; history was not
  rewritten.)
- The deployment scripts in `infrastructure/deploy` are now committed as executable, so `./install.sh`
  works on a fresh clone.
- Documentation: the deployment architecture page no longer says "not yet deployed"; file status values
  in the docs now match the `file_status` database type.
- The dashboard's `/api/v1` proxy returned 503 "fetch failed" instead of the API's 401 for requests with a
  body (for example a wrong password at `/console/login`). Bodies up to 1 MiB are now buffered; larger
  uploads are still streamed.
- `scripts/release-verify.ps1` runs the tests against a fresh `sug_verify` database (as CI does) instead of
  the development database, saves the full test output, and decodes tool output as UTF-8 so failing tests are
  listed.
- Test upkeep: migration and table counts for 016–017; the scan-job cleanup in four scanner suites skips jobs
  that have a decision; the two-build YARA test has a 120 s timeout.
- Owner console: the active-key count included operator and test applications; it now counts only customer
  projects. The worker list shows one row per service instead of every instance ever started.
- Reloading an operator dashboard page signed the operator out in development. The session restore and API
  retries now share one in-flight refresh, so the API's token-reuse detection is no longer triggered.

### Changed

- **One logo everywhere.** The brand-kit symbol (`components/brand/sug-symbol.tsx`) replaces the old
  mark in the operator and console headers, navigation drawers, sign-in and sign-up pages and the
  404 page, and is the browser and home-screen icon (`app/icon.svg`, `app/apple-icon.png`).
- **Public product page (`/welcome`) redesigned** to the brand kit (`docs/marketing/`): an animated
  hero in which files pass through the SUG gate and end PROMOTED, BLOCKED or IN_REVIEW as the real
  pipeline would; a seven-step scroll story; capability cards; a labelled browser simulation of four
  documented outcomes; real dashboard screenshots; cURL and TypeScript samples from the quick start;
  trust-boundary diagram; developer-beta limits. Self-hosted Geist and Inter (SIL OFL), Motion (already
  a dependency) for animation, reduced-motion and pause support, no new dependencies. Every claim on
  the page is taken from the code or the evidence in `docs/`; nothing unimplemented is advertised.
  `scripts/e2e-responsive.mjs` gained 11 landing checks.
- Developer console and sign-in/sign-up pages restyled with the operator dashboard's components
  (sidebar shell, KPI cards, tables, confirmation dialogs instead of browser `confirm()`).
- Course deliverables and design mock-ups moved out of the repository root into `docs/academic/` and
  `docs/design/mockups/` (labelled as pre-implementation mock-ups); `P23_FINAL_CLOSURE_REPORT.md` moved to
  `docs/audit/`. Redundant `.gitkeep` files and two empty placeholder directories removed.
- README rewritten around verified capabilities, evidence links and limitations.
- `zod` 4.6.5 → 4.6.7, `fastify` 5.12.5 → 5.12.6, `vitest` and `@vitest/coverage-v8` 5.0.1 → 5.0.3.
  Patched transitive versions are pinned through workspace overrides (`source-map-js`, `fast-uri`,
  `ip-address`, `fast-xml-parser`, `uuid` under `gaxios`, `handlebars`, `vite`). Production
  dependencies now report no known vulnerabilities.
- Removed the unused `zod` 3 dependency from the dashboard.
- The truncated-PDF unit test now asserts the fail-closed verdict rather than qpdf's exact wording.

### Known limitations

See README → Known limitations. The Google Cloud path is emulator-verified only.

## [0.1.0] — 2026-11-19

Track 1–5 course deliverable: the local pipeline (P1–P23), AWS deployment (P24–P25, verified on real
S3) and the operator dashboard.
