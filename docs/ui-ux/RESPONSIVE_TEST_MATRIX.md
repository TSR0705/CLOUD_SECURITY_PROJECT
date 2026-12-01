# Responsive test matrix

Final run: 1 Dec 2026, production build, Chromium (Playwright). Every cell is a real render of that
route at that viewport, signed in as the account that can open it (staff admin for operator routes,
customer owner for console routes). Phone and small-tablet contexts (< 768 px) used touch and mobile
emulation.

A cell is **pass** when all three automated checks hold:

1. no horizontal page overflow (`document.scrollWidth` ≤ viewport width);
2. nothing inside `<main>` extends past its right edge outside a scroll container (i.e. no content
   silently cut off by `overflow-x: hidden`);
3. the page was not bounced to a sign-in screen.

Screenshots of every cell were taken and reviewed as contact sheets; a curated set is in
[screenshots/](screenshots). Horizontal scrolling _inside_ a table container is intended on narrow
screens and is not a failure.

## Result: 390 / 390 renders pass

| Route                       | 320  | 360  | 375  | 390  | 414  | 430  | 600  | 768  | 820  | 1024 | 1280 | 1366 | 1440 | 1600 | 1920 |
| --------------------------- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `/welcome`                  | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/login`                    | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/console/login`            | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/console/signup`           | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/this-page-does-not-exist` | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/overview`                 | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/upload`                   | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/files`                    | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/threats`                  | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/quarantine`               | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/storage`                  | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/policies`                 | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/audit`                    | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/analytics`                | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/admin`                    | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/admin/organizations`      | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/admin/organizations/:id`  | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/admin/customers`          | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/users`                    | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/health`                   | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/settings`                 | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/console`                  | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/console/projects/:id`     | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/console/files/:id`        | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/console/team`             | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| `/console/docs`             | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |

Viewports (width × height): phones 320×568, 360×640, 375×667, 390×844, 414×896, 430×932; tablets
600×960, 768×1024, 820×1180, 1024×768 (landscape); laptops 1280×720, 1366×768, 1440×900; desktops
1600×900, 1920×1080. Landscape phone sizes were not run separately; 1024×768 covers tablet landscape.

## Before the fixes (first sweep, same 390 renders)

| Check                           | Failures                                                                                                                                                       |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Page overflow                   | `/welcome` at 320 (page 362 px wide)                                                                                                                           |
| Content clipped inside `<main>` | `/upload` at 320 and 375 (selector), pagination at 320 on `/upload`, `/threats`, `/audit`, `/overview` chart at 320, `/admin` table at 320                     |
| Bounced to sign-in              | console routes at several widths: caused by the console refresh rate limit (BE-01), not by layout. The final sweep gave each browser its own rate-limit bucket |

## Other automated suites (final runs)

| Suite                                                             | Widths                    | Result                |
| ----------------------------------------------------------------- | ------------------------- | --------------------- |
| Mobile navigation drawer, operator and console (`qa/drawer-test`) | 390 → 1280 → 390          | 42 / 42               |
| Forms, dropdowns, dialogs, tabs (`qa/interact`)                   | 320, 768, 1440            | 47 / 47 at each width |
| `scripts/e2e-responsive.mjs` (committed regression test)          | 320, 390, 768, 1024, 1440 | 146 / 146             |
| `scripts/e2e-customer-journey.mjs` (customer + owner journey)     | 1360                      | 20 / 20               |
| axe-core 4.10.2, WCAG 2.0/2.1/2.2 A+AA + best practice, 26 routes | 390, 768, 1440            | 0 violations          |
