# Product and codebase audit (marketing site)

Date: 1 Dec 2026. Base: `9fc3ebc` plus the uncommitted UI/UX pass. Every capability claim below was
checked against source code, not only against documentation.

## 1. What SUG does

Secure Upload Gateway sits between an application that accepts user uploads and the storage that
application trusts. A client opens an upload session (policy pre-check), streams bytes into a
**quarantine** bucket, the gateway analyses the stored object, a **deterministic decision engine**
(rules R1–R7) decides, and only an `ALLOW` decision lets the **promoter** re-read the _exact_ bound
object version, recompute SHA-256 and size, encrypt it (AES-256-GCM envelope, per-file key) and
write it once into trusted storage. Every step is written to a hash-chained audit log.

Verified in code:

| Step           | Source                                                                 | Behaviour                                                                                                                                                                                                   |
| -------------- | ---------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Upload session | `services/api/src/upload/session-service.ts`, `packages/policy-engine` | Name, declared type and size checked before any byte is sent; single-use EdDSA upload token                                                                                                                 |
| Quarantine     | `services/api/src/routes/upload.ts`                                    | Bytes go to the quarantine bucket only; server-side SHA-256 and storage version recorded                                                                                                                    |
| Analysis       | `services/scanner`, `packages/security-engine`, `packages/scanner`     | Magic bytes vs extension/MIME, PDF active content, OOXML macros/external links, image trailing data, ZIP polyglots, archive limits (size, ratio, entries, depth, traversal), ClamAV 1.4.6, YARA-X (6 rules) |
| Decision       | `packages/decision-engine/src/engine.ts`                               | R1 result identity, R2 missing checks/scanner error, R3 threat (outranks R2), R4 suspicious, R5 CDR requirement, R6 risk threshold, R7 default allow. Fail-closed                                           |
| Promotion      | `services/promotion/src/promoter.ts`                                   | Un-superseded ALLOW only; re-fetch exact version; recompute SHA-256 + size (`HASH_MISMATCH` / `SIZE_MISMATCH` → no promotion); AES-256-GCM `SUG1` envelope; `putIfAbsent` write                             |
| Audit          | `packages/audit`, migrations 007/008                                   | Append-only, hash-chained, signed checkpoints; `GET /api/v1/audit/verify`                                                                                                                                   |
| File states    | `migrations/001_types.sql`                                             | `QUARANTINED → SCANNING → SCANNED → PROMOTING → PROMOTED`, or `BLOCKED`, `IN_REVIEW`, `ERROR`, `DELETED`                                                                                                    |

## 2. Intended customers

Primary: SaaS and backend developers whose product accepts files from users. Secondary: security
and platform teams that need evidence of how uploads were handled. Current reality: a developer
beta with a self-service console (organisations, projects, API keys, policy presets) and an
operator dashboard. No customers, pricing or SLAs exist.

## 3. Strongest differentiators (all implemented)

1. **Exact-artifact binding.** The decision is bound to a SHA-256 and storage version; promotion
   refuses anything else (TOCTOU defence, evidence `docs/evidence/p20`).
2. **Fail-closed, explainable decisions.** Pure rule engine with recorded rule IDs; 100 % branch
   coverage and a 10,000-case property test (`docs/evidence/p18`).
3. **Quarantine-first architecture** with separate buckets and per-service identities.
4. **Tamper-evident audit chain** that can be verified through the API.
5. **Layered analysis** that is more than one antivirus engine (format, archive, signatures, rules).

## 4. Must not be advertised (not implemented or not verified)

Zero-day / AI detection, behavioural sandboxing, CDR (R5 only checks whether a policy requires it),
KMS-held key-encryption key (`KmsKeyProvider` fails closed), production GCP replication (emulator
only), a published npm SDK (workspace package only), webhooks or event streams, e-mail
verification / password reset / MFA, metrics and alerting, certifications, benchmarks, customers,
prices, uptime guarantees. `getFileMetadata()` in the SDK calls a route that does not exist (H-03),
so marketing code samples use `getUploadSession()`.

## 5. Frontend architecture

| Aspect             | Finding                                                                                                                                             |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Stack              | Next.js 16.4.6 (App Router, Turbopack), React 19.3, Tailwind CSS 4 (`@theme` in `src/app/globals.css`), `lucide-react`                              |
| Animation          | `motion` 12 is installed but **not imported anywhere**; existing motion is CSS only (`sug-drawer-in`, `sug-fade-in`, reduced-motion rule)           |
| Fonts              | Google Fonts `@import` in `globals.css` (Inter, Space Grotesk, JetBrains Mono). Not Geist                                                           |
| Public routes      | `/` (redirects to `/welcome` without a session), `/welcome` (simple product page, own CSS variables), `/login`, `/console/login`, `/console/signup` |
| Product routes     | `(dashboard)` operator routes, `/console/*` customer console, `/admin/*` owner console. Must not change                                             |
| Reusable pieces    | `KpiCard`, `data-kit` (`panel`, `tbl`, `StatusPill`), `CodeBlock` in `components/console/ui.tsx`, `NavDrawer`, lucide icons                         |
| API in the browser | Only through the BFF proxy `/api/v1/[...path]`. The marketing page needs no API calls                                                               |

## 6. Brand tokens: existing vs new brand kit

| Token          | Dashboard today                        | Brand kit v1.0 (concept)        |
| -------------- | -------------------------------------- | ------------------------------- |
| Accent         | `#d2f84b`                              | `#DFFF83`                       |
| Background     | `#0b0c0b`                              | `#101110`                       |
| Surface        | `#141614`                              | `#191B19`                       |
| Text secondary | `#8b8f8b` (after UI pass)              | `#A0A39C`                       |
| Fonts          | Inter / Space Grotesk / JetBrains Mono | Geist Sans / Inter / Geist Mono |

The design preview uses the brand-kit tokens, scoped to the preview route, so the dashboard is
unaffected. Aligning the dashboard is a separate decision.

## 7. Constraints and risks

- Geist is licensed under the SIL Open Font License and is available on Google Fonts, so it can be
  loaded the same way as today. Self-hosting through `next/font` would be better (see the UI QA report).
- Route groups: a `(marketing-preview)` group with its own layout avoids the dashboard's
  client-side auth redirect (the same problem that sent `/` to `/login`, UI-04).
- The dashboard on Vercel uses the same app, so a preview route would be public once deployed.
  It contains no data and no credentials, but should be removed or protected before launch.
- The brand logo is a concept: the guidelines require designer review and trademark clearance.

## 8. Opportunities without backend changes

A marketing page can be built entirely from static content, SVG and CSS/Motion: the pipeline
visualisation, a simulated (clearly labelled) demo, code samples taken from the quickstart and the
SDK guide, and real dashboard screenshots from `docs/screenshots`.
