# Accessibility report

Target: WCAG 2.2 level AA where practical. **This is not a conformance claim.** The checks below are
an automated scan plus scripted keyboard and focus tests; no screen-reader testing with real assistive
technology (NVDA, JAWS, VoiceOver, TalkBack) and no testing with disabled users was done.

## Method

| Method                                                                                             | Scope                                                                                   |
| -------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| axe-core 4.10.2, rule tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa`, `best-practice` | All 26 routes, signed in with the right role, at 390, 768 and 1440 px                   |
| Scripted keyboard tests (Playwright)                                                               | Navigation drawer (both shells), 7 dialogs, dropdowns, settings tabs, sign-in tab order |
| Contrast calculations                                                                              | WCAG relative-luminance formula for the colour pairs axe reported                       |
| Manual review                                                                                      | Heading structure, landmarks, labels, copy of the 404 and error pages                   |

## Automated results

| Rule                               | Impact   | Before (1440 px)                             | After (390 / 768 / 1440 px)                     |
| ---------------------------------- | -------- | -------------------------------------------- | ----------------------------------------------- |
| color-contrast                     | serious  | 42 elements on 15 routes                     | 0                                               |
| region (content outside landmarks) | moderate | 34 on 4 routes                               | 0                                               |
| heading-order                      | moderate | 8 routes                                     | 0                                               |
| landmark-one-main                  | moderate | 4 routes                                     | 0                                               |
| scrollable-region-focusable        | serious  | 2 routes (18 elements on 7 routes at 390 px) | 0                                               |
| link-in-text-block                 | serious  | 1                                            | 0                                               |
| page-has-heading-one               | moderate | 1 (404 page)                                 | 0                                               |
| aria-valid-attr-value              | critical | 1 (settings tabs)                            | 0                                               |
| **Total**                          |          | **8 rules, 93 elements**                     | **0 violations on all 26 routes at each width** |

The before-scan at 390 and 768 px was not run before the first fixes, so phone-specific "before"
figures exist only for `scrollable-region-focusable`.

## Changes made

| Area              | Change                                                                                                                                                                                                                                                                                                                                                 |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Contrast          | Tailwind `neutral-500` token (used only for secondary text) and `--color-text-tertiary` raised to `#8b8f8b`: 5.0–6.0:1 on all dark surfaces (was 3.15–3.9:1). Blue file-type badge text `#5b9bf3` (5.65:1); red risk badge text `#f26b6b` (5.19:1)                                                                                                     |
| Links             | Inline links in sign-in/sign-up copy are underlined (not distinguished by colour alone)                                                                                                                                                                                                                                                                |
| Landmarks         | `main` on the auth pages and the 404 page; skip link "Skip to main content" in both app shells                                                                                                                                                                                                                                                         |
| Headings          | Card titles changed from `h3` to `h2` so pages go h1 → h2                                                                                                                                                                                                                                                                                              |
| Navigation drawer | Real `button` trigger with `aria-label`, `aria-expanded`, `aria-controls`, `aria-haspopup="dialog"`; drawer is `role="dialog"` `aria-modal="true"` with a label; focus moves in, Tab is trapped, Escape and backdrop close it, focus returns to the trigger; current page has `aria-current="page"`; animation disabled under `prefers-reduced-motion` |
| Dialogs           | `useDialogFocus`: focus moves into each of 13 dialogs and the console confirmation dialog, Tab stays inside, focus returns to the opener                                                                                                                                                                                                               |
| Dropdowns         | Escape closes the profile and notification menus                                                                                                                                                                                                                                                                                                       |
| Tabs              | Settings tabs follow the WAI-ARIA tabs pattern (tab panel, roving tabindex, arrow/Home/End keys)                                                                                                                                                                                                                                                       |
| Scroll regions    | Horizontally scrolling tables, code samples, the console activity list and `<main>` are keyboard-focusable                                                                                                                                                                                                                                             |
| Pagination        | `nav` landmark "Pagination", page buttons labelled "Page N", current page `aria-current`                                                                                                                                                                                                                                                               |
| Forms             | Labels were already present; credential forms now use `method="post"`; auth buttons at least 44 px tall on phones                                                                                                                                                                                                                                      |
| Motion            | Existing global `prefers-reduced-motion` rule kept; new drawer animations respect it (verified: computed duration 0.01 ms)                                                                                                                                                                                                                             |

## Keyboard and focus tests (all passed in the final run)

Drawer, both shells (21 checks each): open from the menu button, focus to close button, Tab trapped,
Escape closes, focus back to the trigger, backdrop and close button close it, link navigates and
closes, `aria-current`, closes when widened to desktop, reduced motion. Dialogs (Add User, Generate
Report, Run Scan, Edit Policy, Audit event, File inspection, Rotate key, Revoke key, Remove member):
open as `dialog`, fit the viewport, take focus, close on Escape — at 320, 768 and 1440 px. Settings
tabs: ArrowRight moves to the next tab. Console sign-in: Tab order e-mail → password → Sign In.

## Known gaps

- No assistive-technology testing; live-region announcements (for example "upload finished") were not
  evaluated.
- Charts are visual only; their data is available through each chart's menu (CSV export) but there is
  no text alternative inside the chart itself.
- Touch targets: header icon buttons are 40 px and table action links are text-sized. They meet the
  WCAG 2.2 AA minimum (24 px) but not the 44 px AAA recommendation.
- At 1024–1919 px the interface renders with a 15 px root font by design, so controls are slightly
  smaller on laptops.
- Colour is not the only status signal (status pills carry text), but this was not audited screen by
  screen.
