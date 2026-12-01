# Final UI QA report

| Item         | Value                                                                                                                                                |
| ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| Date         | 1 Dec 2026                                                                                                                                           |
| Base         | `cf14904` plus the uncommitted repository-polish change set                                                                                          |
| Build tested | `next build` + `next start` (production) of `apps/dashboard`, real API and workers, PostgreSQL 16, `moto` S3 emulator, ClamAV (EICAR signature only) |
| Browser      | Chromium (Playwright). Safari, Firefox and real phones were **not** tested                                                                           |
| State        | Changes are in the working tree; **not committed, not pushed**                                                                                       |

## Verdict

The acceptance criteria were met in this environment, with the limits listed at the end:
every discovered route was rendered at 15 viewports with no overflow or clipping (390/390), the mobile
navigation works in both shells (42/42 checks), forms, dropdowns and dialogs pass at phone, tablet and
desktop widths (47/47 at each), axe reports 0 violations on all 26 routes at 390, 768 and 1440 px, the
customer and owner journey passes (20/20), the new responsive regression script passes (146/146), and
the existing test suites and production build pass.

## Routes inspected (26 + 3 states)

Public: `/` (redirect), `/welcome`, `/login`, `/console/login`, `/console/signup`, 404.
Operator: `/overview`, `/upload`, `/files`, `/threats`, `/quarantine`, `/storage`, `/policies`,
`/audit`, `/analytics`, `/admin`, `/admin/organizations`, `/admin/organizations/[id]`,
`/admin/customers`, `/users`, `/health`, `/settings`, and the "Access restricted" state (analyst and
auditor). Console: `/console`, `/console/projects/[id]` (4 tabs), `/console/files/[id]`,
`/console/team`, `/console/docs`. Error boundary (`error.tsx`): reviewed in code only; it could not
be triggered without breaking the app.

## Viewports tested

320×568, 360×640, 375×667, 390×844, 414×896, 430×932, 600×960, 768×1024, 820×1180, 1024×768,
1280×720, 1366×768, 1440×900, 1600×900, 1920×1080. Landscape phones were not run separately.

## Bugs found and fixed

22 frontend findings: 1 critical, 3 high, 13 medium, 5 low. Full table with root causes:
[UI_AUDIT_REPORT.md](UI_AUDIT_REPORT.md). The most important:

1. **UI-01 (critical)** Mobile menu did not open: the drawer's effect called `onClose` on every
   render because the parent passed a new function each time.
2. **UI-02** The customer console had no mobile navigation.
3. **UI-03** A sign-in submitted before JavaScript loaded put the password in the URL (forms had no
   `method`).
4. **UI-04** Visitors at `/` were sent to the operator sign-in instead of the product page.
5. Layout: landing header overflow, clipped selector, pagination, chart and tables at 320 px,
   squashed table columns, off-screen notifications panel.
6. Accessibility: contrast, landmarks, heading order, dialog focus, tabs pattern, keyboard access to
   scroll regions, skip link.
7. Performance: layout shift of 0.21–0.33 on phones while data pages loaded, now 0.

Three backend/deployment findings (rate limiting of the console token refresh and client-IP handling
behind Vercel and Caddy) are documented as BE-01–BE-03 and were **not** changed.

## Files changed (68 code/test files + documentation)

New: `components/layout/nav-drawer.tsx` (shared accessible drawer), `lib/hooks/use-dialog-focus.ts`,
`scripts/e2e-responsive.mjs`, `docs/ui-ux/*`. Moved: `app/(dashboard)/page.tsx` → `app/page.tsx`.
Changed: both app shells (`dashboard-layout.tsx`, `mobile-drawer.tsx`, `top-header.tsx`,
`console/ui.tsx`), `auth-shell.tsx`, the three sign-in/sign-up pages, `not-found.tsx`, `welcome`,
`globals.css` (contrast tokens, drawer animation), shared UI (`data-kit`, `table-pagination`,
`two-tone-header`, `state-panels`, `file-type-badge`, `card`), 13 modal components, 11 table
components, settings tabs, several chart cards (heading level only), and
`scripts/e2e-customer-journey.mjs` (selectors updated for the redesigned console). The exact list is in
the commit plan.

No backend code, API contract, authentication or authorization logic was changed. No dependency was
added (axe-core was used from a temporary folder outside the repository).

## Tests

| Test                                                                     | Result                                                                 |
| ------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| Responsive sweep: 26 routes × 15 viewports (overflow, clipping, session) | 390 / 390 pass                                                         |
| Mobile drawer, operator + console                                        | 42 / 42                                                                |
| Forms, dropdowns, 9 dialogs, tabs, tab order, target size                | 47 / 47 at 320, 768 and 1440 px                                        |
| `scripts/e2e-responsive.mjs` (new, committed)                            | 146 / 146                                                              |
| `scripts/e2e-customer-journey.mjs` (updated)                             | 20 / 20                                                                |
| axe-core, 26 routes                                                      | 0 violations at 390, 768, 1440 px                                      |
| Layout shift (CLS, 4× CPU throttling)                                    | phones 0 on all measured data pages (was 0.21–0.33); desktop 0.02–0.09 |
| `pnpm format:check`, `lint`, `typecheck`                                 | pass                                                                   |
| Unit tests (repository)                                                  | 855 / 855                                                              |
| Dashboard unit tests                                                     | 26 / 26                                                                |
| `next build`                                                             | pass                                                                   |

The last code change (loading-placeholder height, UI-20) was followed by the clipping check at 320
and 390 px, the axe scans and the dashboard unit tests. The full sweep, drawer and interaction suites
ran before it.

Test failures seen during the work, and why: the first sweep bounced console pages to sign-in because
of the console refresh rate limit (BE-01); the journey script failed at J1 (UI-04) and at J3/J11
(outdated selectors, UI-22); a back-to-back journey re-run within one minute hit the same rate limit.

## Screenshots

`docs/ui-ux/screenshots/after/` (26 images: phone, tablet and desktop for dashboards, sign-in,
file management, owner console, navigation open and closed, dialogs, notifications) and
`docs/ui-ux/screenshots/before/` (5 images from the first sweep). All are from the running
application; see [BEFORE_AFTER_FIXES.md](BEFORE_AFTER_FIXES.md).

## Remaining limitations

- Only Chromium was tested; no Safari/WebKit or Firefox, and no physical phones or tablets.
- No screen-reader testing; this is not a WCAG conformance claim.
- KPI cards stack one per row on phones, which makes pages long; this is the existing design and
  was kept.
- On laptops (1024–1919 px) the UI uses a 15 px root font by design, so controls are slightly smaller
  there.
- The `/welcome` page keeps its own simpler visual style.
- Fonts are loaded from Google Fonts with a CSS `@import`, which blocks rendering until the font CSS
  arrives (in this sandbox the request was blocked and the fallback font was used). Self-hosting the
  fonts with `next/font` would remove that dependency; not changed here.
- BE-01–BE-03 need backend or deployment changes.
- The error boundary page still uses technical wording ("Presentation Error Encountered").
