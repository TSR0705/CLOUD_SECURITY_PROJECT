# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] — proposed 1.0.0-rc.1

### Added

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
