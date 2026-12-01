# Before and after

All images are screenshots of the running application. "Before" images come from the first test
sweep on 1 Dec 2026, before any change; "after" images from the final build. Before-images that
exist only at 1× scale are compared with 1× after-images taken by the same sweep script. Finding IDs
refer to [UI_AUDIT_REPORT.md](UI_AUDIT_REPORT.md).

## UI-01 Mobile navigation (operator dashboard)

| Before: menu button tapped, no drawer                                   | After: drawer open                                           |
| ----------------------------------------------------------------------- | ------------------------------------------------------------ |
| ![Before](screenshots/before/mobile-390-menu-tapped-drawer-missing.png) | ![After](screenshots/after/mobile-390-overview-nav-open.png) |

The before image was taken on the development server (hence the small "N" badge); the defect is
identical in production builds. After: the drawer is a modal dialog with backdrop, close button,
Escape, focus handling and route-aware closing.

## UI-02 Customer console on a phone

| Before: icon rail always on screen, no menu                   | After: menu button, drawer                                  |
| ------------------------------------------------------------- | ----------------------------------------------------------- |
| ![Before](screenshots/before/mobile-390-console-overview.jpg) | ![After](screenshots/after/mobile-390-console-nav-open.jpg) |

## UI-05 Landing page header at 320 px

| Before: page 362 px wide, links wrap                 | After                                                 |
| ---------------------------------------------------- | ----------------------------------------------------- |
| ![Before](screenshots/before/mobile-320-landing.jpg) | ![After](screenshots/after/mobile-320-landing-1x.jpg) |

## UI-06 Upload Center application selector at 375 px

| Before: selector cut off at the right edge                 | After                                                       |
| ---------------------------------------------------------- | ----------------------------------------------------------- |
| ![Before](screenshots/before/mobile-375-upload-center.jpg) | ![After](screenshots/after/mobile-375-upload-center-1x.jpg) |

## UI-16 Not-found page

| Before: no `h1`/landmark, operator-only link, jargon   | After                                                |
| ------------------------------------------------------ | ---------------------------------------------------- |
| ![Before](screenshots/before/mobile-390-not-found.jpg) | ![After](screenshots/after/mobile-390-not-found.jpg) |

## Fixes without a visual before-image

These were found by measurement or interaction tests rather than a single screenshot; the after state
is shown where it is visible.

| Finding                                                       | Evidence of the fix                                                                                                                               |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| UI-03 credentials in the URL before hydration                 | interaction test "URL carries no credentials"; a native POST now renders the sign-in page with nothing in the URL                                 |
| UI-04 `/` sent visitors to sign-in                            | journey J1 passes (`/` → `/welcome`)                                                                                                              |
| UI-07 pagination, UI-08 chart, UI-09 tables clipped at 320 px | clipping check: 0 offenders at all 15 widths                                                                                                      |
| UI-10 squashed table columns                                  | ![File Explorer on a phone](screenshots/after/mobile-390-file-explorer.jpg)                                                                       |
| UI-11 notifications panel off-screen                          | ![Notifications on a phone](screenshots/after/mobile-390-notifications.jpg)                                                                       |
| UI-13 dialog focus                                            | ![Add User dialog](screenshots/after/mobile-390-add-user-dialog.jpg) ![Rotate key dialog](screenshots/after/mobile-390-console-rotate-dialog.jpg) |
| UI-15–UI-19 accessibility                                     | axe: from 8 rule groups (93 elements) on desktop to 0 at 390, 768 and 1440 px                                                                     |
| UI-20 layout shift on phones                                  | CLS 0.21–0.33 → 0 on the six affected pages                                                                                                       |

## Reference screenshots after the fixes

| Phone 390                                                                               | Tablet 768                                                                      | Desktop 1440                                                                          |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| ![mobile 390 overview nav closed](screenshots/after/mobile-390-overview-nav-closed.jpg) | ![tablet 768 overview](screenshots/after/tablet-768-overview.jpg)               | ![desktop 1440 overview](screenshots/after/desktop-1440-overview.jpg)                 |
| ![mobile 390 owner console](screenshots/after/mobile-390-owner-console.jpg)             | ![tablet 768 file explorer](screenshots/after/tablet-768-file-explorer.jpg)     | ![desktop 1440 owner console](screenshots/after/desktop-1440-owner-console.jpg)       |
| ![mobile 390 console api keys](screenshots/after/mobile-390-console-api-keys.jpg)       |                                                                                 | ![desktop 1440 console overview](screenshots/after/desktop-1440-console-overview.jpg) |
| ![mobile 390 operator sign in](screenshots/after/mobile-390-operator-sign-in.jpg)       |                                                                                 | ![desktop 1440 settings](screenshots/after/desktop-1440-settings.jpg)                 |
| ![mobile 390 console sign up](screenshots/after/mobile-390-console-sign-up.jpg)         | ![mobile 390 console sign in](screenshots/after/mobile-390-console-sign-in.jpg) | ![desktop 1440 file explorer](screenshots/after/desktop-1440-file-explorer.jpg)       |
| ![mobile 390 landing](screenshots/after/mobile-390-landing.jpg)                         | ![mobile 390 upload center](screenshots/after/mobile-390-upload-center.jpg)     | ![mobile 390 console overview](screenshots/after/mobile-390-console-overview.jpg)     |
