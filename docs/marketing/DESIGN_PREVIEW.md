# Public product page: design record and implementation

Status: **implemented at `/welcome`** on 1 Dec 2026 after the owner approved revision 2 ("proceed,
make it"). Not committed or deployed until the owner approves the commit. Revision 1 was rejected
(its hero diagram read like a README); revision 2 replaced it with a motion scene (section 3).

| Item                           | Where                                                                                                                                                             |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Page                           | `apps/dashboard/src/app/welcome/` (`page.tsx`, `welcome.module.css`, `_components/`, `_assets/`, `fonts/`). `/` still redirects signed-out visitors to `/welcome` |
| Screenshots                    | [`preview/`](preview/) (captured from a production build of `/welcome`, Chromium)                                                                                 |
| Audit                          | [PRODUCT_AND_CODEBASE_AUDIT.md](PRODUCT_AND_CODEBASE_AUDIT.md)                                                                                                    |
| Research                       | [MARKET_AND_DESIGN_RESEARCH.md](MARKET_AND_DESIGN_RESEARCH.md)                                                                                                    |
| Direction, tokens, motion spec | [CREATIVE_DIRECTION.md](CREATIVE_DIRECTION.md)                                                                                                                    |
| Regression test                | `scripts/e2e-responsive.mjs` (11 landing checks) and `scripts/e2e-customer-journey.mjs` (J1)                                                                      |

Figma was not used: no Figma file-creation tool was connected, so the design was reviewed as a
runnable prototype, which then became the page.

### Decisions taken at implementation

The owner did not answer the open questions, so the conservative option was taken for each; all are
easy to change.

| Question         | Decision                                                                                                                                                                              |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Route            | The new page replaces the old `/welcome`; `/` behaves as before                                                                                                                       |
| Dashboard brand  | Unchanged. The dashboard keeps `#d2f84b` and its fonts; the product page uses the brand kit (`#DFFF83`, Geist). The screenshots on the page therefore show the current dashboard look |
| Pricing          | Only the real plan (developer beta) is shown, with a "Good to know" list; the placeholder columns from the preview were removed                                                       |
| Preview route    | `/design-preview` and its banner were removed                                                                                                                                         |
| Old page content | "Operator sign-in" link kept (footer). The note that the Google Cloud replica is emulator-tested only is covered by the linked known-limitations page                                 |

## 1. What was selected and why

**Direction A, "The Passage".** The brand symbol's two interlocking paths become the gateway that a
file passes through; every frame shows a real state of the pipeline (file statuses, rule IDs,
finding codes and audit actions taken from the code). It is the only one of the three directions in
which the visual itself explains the product. Lime is used as the "verified/trusted" signal and for
primary actions only, plus one closing lime panel.

## 2. Page structure

| #   | Section                    | Content                                                                                                                                                                                                                                                                                                                                                                                     | Screenshot                                                                     |
| --- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| 1   | Navigation                 | Contained sticky bar; Product, Security, Developers, Architecture, Pricing; Sign in, Get started (real console routes)                                                                                                                                                                                                                                                                      | [02](preview/02-desktop-hero.jpg)                                              |
| 2   | Hero                       | Centered headline revealed word by word, beta pill with a travelling light border, two CTAs; **the gateway scene**: files ride a light rail through the SUG symbol, which opens as a gate inside rotating scanner rings; one short callout at a time; verified files leave lime and sealed, blocked or suspicious files drop into quarantine; perspective floor; marquee of what is checked | [02](preview/02-desktop-hero.jpg), [03](preview/03-hero-motion-storyboard.jpg) |
| 3   | How a file becomes trusted | 7 steps with a sticky **animated stage**: a large file whose state changes per step (policy ticks, quarantine frame drawn around it, scan beam with checks, R1–R7 and an ALLOW stamp, hash tags, cipher overlay, lime trusted frame); "when the decision is not ALLOW" branch                                                                                                               | [04](preview/04-desktop-workflow.jpg)                                          |
| 4   | Security capabilities      | Two-tone statement of the four pillars; bento of six cards, each with its own visual (hash compare, buckets, envelope layout, analysis layers, R1–R7, audit chain); link to what is _not_ included                                                                                                                                                                                          | [05](preview/05-desktop-capabilities.jpg)                                      |
| 5   | Simulation                 | Four samples (clean PDF, EICAR test string, renamed text file, file changed after the scan) → PROMOTED / BLOCKED / IN_REVIEW / BLOCKED with `HASH_MISMATCH`. Labelled as a browser simulation                                                                                                                                                                                               | [06](preview/06-desktop-simulation.jpg)                                        |
| 6   | Product                    | Tabs with three real screenshots in a browser frame, with numbered notes                                                                                                                                                                                                                                                                                                                    | [07](preview/07-desktop-product.jpg)                                           |
| 7   | Developers                 | Four steps; cURL / TypeScript tabs from the quick start and SDK guide; copy button; note that the SDK is not on npm and there are no webhooks                                                                                                                                                                                                                                               | [08](preview/08-desktop-developers.jpg)                                        |
| 8   | Use cases                  | Four fits, each tied to a real policy preset                                                                                                                                                                                                                                                                                                                                                | in [01](preview/01-desktop-full-page.jpg)                                      |
| 9   | Architecture               | Three trust zones with flow connectors, audit bar, three facts                                                                                                                                                                                                                                                                                                                              | [09](preview/09-desktop-architecture.jpg)                                      |
| 10  | Pricing                    | Developer beta (real limits: 3 projects, 10 keys, 1,000 uploads/month) and a short list of facts (no billing, no SLA or certification, link to known limitations)                                                                                                                                                                                                                           | [10](preview/10-desktop-pricing.jpg)                                           |
| 11  | Closing + footer           | Lime panel "Trust every file. Verify every byte."; footer links to docs, security matrix, limitations, changelog                                                                                                                                                                                                                                                                            | [11](preview/11-desktop-closing-footer.jpg)                                    |

Mobile: [12 hero](preview/12-mobile-hero.jpg), [12b menu](preview/12b-mobile-menu-open.jpg),
[13 full page](preview/13-mobile-full-page.jpg). Design system: [15](preview/15-design-system.jpg).

## 3. Motion (revision 2)

[03-hero-motion-storyboard.jpg](preview/03-hero-motion-storyboard.jpg) shows nine frames taken from
the running hero scene. Three kinds of file take turns, each with its documented outcome:

| File                                                | What you see                                                                                                                                                                                   | Outcome   |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| Clean (`report.pdf`, `avatar.png`, `contract.docx`) | Gate opens, ring sweeps, three check lights turn green, **ALLOW · R7** bursts in lime, the SHA-256 is re-read and locks character by character, the file is sealed and leaves on the lime rail | PROMOTED  |
| `notes.txt` with the EICAR test string              | Second check light turns red, the gate and glow turn red, **BLOCK · R3**, the file shakes and drops into the quarantine tray                                                                   | BLOCKED   |
| `statement.pdf`, a text file renamed to .pdf        | First light turns amber (`MAGIC_EXTENSION_MISMATCH`), **QUARANTINE · R4**, the file drops into the tray                                                                                        | IN_REVIEW |

Other motion on the page:

| Where            | Motion                                                                                                                                                |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hero copy        | Word-by-word blur-in headline; light sweep across "trusted."; rotating light border on the beta pill; shine on the primary button on hover            |
| Hero scene       | Pointer parallax on desktop; files bob gently; rail pulses; floor grid moves toward the viewer                                                        |
| Section heads    | Fade and lift into place when scrolled into view                                                                                                      |
| Story            | The stage reacts to the step you scroll to                                                                                                            |
| Capability cards | Light follows the pointer; rules R1–R7 light in order; analysis layers light in order; hash line shimmers; audit links pulse; ciphertext stripes move |
| Product          | The dashboard frame tilts flat as it scrolls into view                                                                                                |
| Closing panel    | Symbol pattern drifts slowly                                                                                                                          |

All looping animation stops with `prefers-reduced-motion` (the hero shows one promoted file,
[14](preview/14-reduced-motion-hero-stage.jpg)); the hero scene has a Pause button and pauses when
off-screen.

## 4. Technology

Next.js 16 / React 19 / Tailwind 4 as installed; **Motion 12 (`motion/react`)**, already a dependency
but previously unused, for layout animation, in-view triggers and reduced-motion detection; SVG and
CSS for every visual; `IntersectionObserver` for the scroll story (native scrolling, no hijacking).
**No new dependencies.** Fonts (Geist, Geist Mono, Inter; SIL OFL 1.1) are self-hosted from the route
folder with `next/font/local`. All styles are in one CSS module scoped to the preview.

## 5. Checks run on the implemented page

Production build (`next build` + `next start`) with the local API, Chromium.

| Check                                                                          | Result                                                                                                                                                                    |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Horizontal overflow at 1440, 1280, 768, 390, 360 px                            | none                                                                                                                                                                      |
| axe-core 4.10.2 (WCAG 2 A/AA, 2.1, 2.2 AA, best practice) at 390, 768, 1440 px | 0 violations                                                                                                                                                              |
| Layout shift during 12 s of the hero loop                                      | CLS 0.017 at 390 px, 0.009 at 1440 px                                                                                                                                     |
| Largest contentful paint, 4× CPU throttling, local server                      | about 1.05 s at 390 and 1440 px (it was 1.9–2.7 s before the lead paragraph and buttons were taken out of the entrance animation)                                         |
| `scripts/e2e-responsive.mjs` (with operator account)                           | 157 / 157, including 11 new landing checks: navigation anchors, single `h1`, pause control, four simulated outcomes, code tabs, sign-up link, reduced motion, mobile menu |
| `scripts/e2e-customer-journey.mjs`                                             | 20 / 20 (J1 now clicks "Get started")                                                                                                                                     |
| Dashboard unit tests / repository unit tests                                   | 26 / 26 and 855 / 855                                                                                                                                                     |
| ESLint, TypeScript, Prettier, `next build`                                     | pass                                                                                                                                                                      |
| Skip link                                                                      | first Tab stop; Enter moves focus to `main`                                                                                                                               |

Not done: Safari/Firefox, real devices, screen readers, Lighthouse on the deployed site.

## 6. Self-review (1–10)

| Criterion             | Score | Why                                                                                                                                                           |
| --------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Visual originality    | 8     | The symbol as a working gate with real outcomes is specific to SUG; rings, glow and a perspective floor are familiar motion-graphic devices                   |
| Brand identity        | 8     | Brand kit tokens and type throughout; the symbol is now the hero object; logo is still a concept                                                              |
| Typography            | 8     | Centered Geist display, word reveal; mono labels are small (11 px)                                                                                            |
| Layout and hierarchy  | 8     | Hero now has one focal object; at 1440 × 900 the lower part of the scene (hash line, quarantine tray) is below the fold                                       |
| Product clarity       | 8     | The scene shows allow, block and review outcomes in about 25 s; less text than revision 1, so details moved to the story section                              |
| Motion quality        | 8     | State-driven and layered; spring movement; not yet tuned on real devices                                                                                      |
| Technical credibility | 9     | Every status, rule and code comes from the repository; limitations are linked                                                                                 |
| Responsive quality    | 8     | No overflow; on phones the scene crops to the gate and its neighbours                                                                                         |
| Accessibility         | 8     | axe clean, keyboard paths tested, reduced motion, pause control; no assistive-technology testing                                                              |
| Performance           | 7     | No new libraries; transforms and opacity for moving parts; several looping CSS animations and blur filters, not profiled on low-end phones or with Lighthouse |
| Conversion            | 7     | CTAs in hero, pricing and closing; no social proof (none exists)                                                                                              |

## 6a. Review after launch (1 Dec 2026)

The owner asked for the new logo everywhere, a check of sign-in and sign-up, and a design review of
the page.

**Logo.** One component, `apps/dashboard/src/components/brand/sug-symbol.tsx`, now draws the symbol
for the product page, the operator and console headers, both navigation drawers, the sign-in and
sign-up pages and the 404 page ([16](preview/16-logo-in-app.jpg)). The old "S-ribbon" mark (four
copies) is gone. `app/icon.svg` and `app/apple-icon.png` replace a `/favicon.ico` reference that
pointed at a file that did not exist.

**Sign-in and sign-up.** The code works: the browser suites register, sign in and sign out against
a local stack (157/157 and 20/20). On the live site the gateway server (Azure VM) was not reachable:
every `/api/v1` call returned 503 after about 11 s. The VM has an idle auto-stop (120 minutes without
API traffic) and does not start by itself. The forms then showed the raw proxy text
"fetch failed (UND_ERR_CONNECT_TIMEOUT)". They now say that the service is offline and that nothing
was sent (`lib/api/problem-message.ts`, 7 unit tests; checked in a browser with the backend
switched off). Starting the VM is an owner action in the Azure portal.

**Design review: defects found and fixed.**

| Defect                                                                                    | Where                           | Fix                                                                                        |
| ----------------------------------------------------------------------------------------- | ------------------------------- | ------------------------------------------------------------------------------------------ |
| Hash comparison wrapped two characters per line; rule labels overlapped                   | Capability cards at 768–1099 px | Cards lay out their contents by their own width (container queries), not the viewport's    |
| Empty band inside the lead card; holes in the grid on tablets                             | Capability grid                 | Grid reordered: 2+1, 1+2, 1+2 on desktop; full, pair, pair, full on tablets                |
| Long stretches of empty scrolling                                                         | Seven-step story                | Step height 62 → 50 % of the viewport                                                      |
| JSON payload ran past the code panel                                                      | cURL sample                     | Payload wrapped over two lines (still valid when pasted)                                   |
| Dashboard screenshots unreadable on phones                                                | Product section                 | Screenshot keeps a readable size and scrolls sideways on phones                            |
| Screenshots showed the old logo; one listed a test file named like an SQL injection first | Product section                 | Re-captured with the new logo; file explorer shows the archive and document attack samples |

## 7. Known limitations

- The hero scene uses CSS container-query units and `color-mix()`; these need a browser from about
  2023 or later. Older browsers were not tested.
- Brand kit, logo and tagline are concepts (designer review and trademark clearance pending).
- The simulation is a scripted replay of documented behaviour, not a call to the API.
- The dashboard screenshots are from a local run with test data (fictional organisation and user).
- The app shell (root layout) shows its loader until scripts run, so the page needs JavaScript; this
  was already true of the old page. The headline entrance is CSS-only and section reveals never hide
  content that is already on screen.
- The page's JavaScript is about 0.8 MB uncompressed in total, most of it the dashboard app shell it
  shares with the product (providers, data layer); the page-specific code is small.
- The root layout still loads Google Fonts for the dashboard and runs the app providers, so the
  page also requests them (in the sandbox the font request was blocked and one auth request
  returned 401 because no one was signed in; neither affects the page).
