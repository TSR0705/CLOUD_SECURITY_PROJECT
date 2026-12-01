# Creative direction

Inputs: [PRODUCT_AND_CODEBASE_AUDIT.md](PRODUCT_AND_CODEBASE_AUDIT.md),
[MARKET_AND_DESIGN_RESEARCH.md](MARKET_AND_DESIGN_RESEARCH.md), the SUG brand kit v1.0 (concept)
and the brand identity brief ("Verified trust").

## 1. Three directions

|                             | A. The Passage                                                                                                                         | B. Evidence Ledger                                                                                          | C. Signal Field                                                                              |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Idea                        | The brand symbol's controlled passage becomes the product's stage: every section shows a file moving through a gate and changing state | The site reads like a signed technical record: hash chains, rule IDs, terminal output, mono type everywhere | Large blocks of lime and dark, bold diagonal shapes from the symbol, poster-like typography  |
| Hero                        | Two-line editorial headline; below it a wide "stage" where a file travels through the gateway, gets checked, re-verified and sealed    | Headline over a scrolling audit log whose hashes link line to line                                          | Full-bleed lime panel, black headline, oversized symbol cropped off the edge                 |
| Signature visual            | Animated SVG pipeline with true states and rule IDs                                                                                    | Hash-chain ledger                                                                                           | Diagonal stripe composition                                                                  |
| Motion                      | Purposeful: movement = state change. Scroll advances the file through stages                                                           | Typing and line reveal                                                                                      | Large parallax shapes                                                                        |
| Type                        | Geist 400–500, tight tracking; Inter body; Geist Mono for data                                                                         | Geist Mono dominant                                                                                         | Geist 700, very large                                                                        |
| Strengths                   | Explains the product in seconds; every frame is true; ownable through the symbol                                                       | Maximum credibility for security engineers                                                                  | Most memorable at a glance                                                                   |
| Weaknesses                  | Most engineering work (SVG choreography)                                                                                               | Cold and hard to scan for non-specialists; weak conversion                                                  | Lime overload contradicts "lime is a signal"; says little about the product; contrast issues |
| Accessibility / performance | Good: SVG + CSS transforms; full content without motion                                                                                | Good                                                                                                        | Risky contrast on lime fields; heavy shapes                                                  |

**Chosen: A, The Passage**, with B's evidence details (real rule IDs, finding codes, hashes) used
inside it and C's lime panel used exactly once, for the closing call to action. It is the only
direction in which the visual is the explanation.

## 2. Signature experience: the file's journey

The sequence follows `services/api`, `services/scanner`, `packages/decision-engine` and
`services/promotion`:

```
Client app ─▶ Upload session ─▶ Quarantine ─▶ Layered analysis ─▶ Decision (R1–R7)
                (policy pre-check)  (SHA-256 + version    (format, archive,     │
                                     recorded)             ClamAV, YARA-X)      │
          ┌───────────────────────────────────────────────────────────────────┘
          ├─ ALLOW ─▶ Exact-artifact verification ─▶ AES-256-GCM envelope ─▶ Trusted storage (PROMOTED)
          │             (re-read bound version,          (per-file key,
          │              recompute SHA-256 + size)        SUG1 format)
          │             └─ mismatch ─▶ BLOCKED, PROMOTION_REJECTED, nothing written
          ├─ BLOCK  ─▶ stays in quarantine (BLOCKED)
          ├─ REVIEW ─▶ stays in quarantine (IN_REVIEW, operator decides)
          └─ ERROR  ─▶ stays in quarantine (ERROR, fail-closed)
```

Visual rules: the file is a small card (name, size, short SHA-256). The gateway is the brand
symbol split into its two paths, opening as a gate. Checks light up one by one. The decision chip
shows the rule that fired. On ALLOW the hash is recomputed character by character and matched,
then the card is wrapped ("sealed") and moves into the trusted store, which turns lime. On a
failure path the card turns amber or red and stays behind the quarantine line.

## 3. Design system (preview scope)

Tokens live only in the preview's CSS module so the dashboard is unchanged.

| Group       | Tokens                                                                                                                                                                                                                                                                                  |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Colour      | `--bg #101110`, `--bg-deep #0D0E0E`, `--surface #191B19`, `--hover #222522`, `--line #292C28`, `--text #F4F5F1`, `--muted #A0A39C`, `--lime #DFFF83`, `--success #24C875`, `--warning #E8B84C`, `--critical #EF5555`, `--info #5B9BF3`                                                  |
| Type        | Geist (variable) for display/UI, Inter (variable) for body, Geist Mono for data. Display: `clamp(2.6rem, 6.2vw, 5.25rem)`, weight 500, tracking −0.045em, line-height 1.02. H2: `clamp(2rem, 3.6vw, 3.25rem)`, −0.035em. Body 17/1.6 Inter. Labels: Geist Mono 12px, uppercase, +0.08em |
| Spacing     | 4-px base; section padding `clamp(96px, 12vw, 168px)`; content width 1200 px; 12-column grid, 24-px gutter                                                                                                                                                                              |
| Radius      | 6 (chips), 10 (controls), 16 (cards), 24 (stage panels)                                                                                                                                                                                                                                 |
| Lines       | 1-px hairlines `--line`; dashed trust-boundary lines                                                                                                                                                                                                                                    |
| Shadow      | None on cards; one soft lime bloom behind the gateway only                                                                                                                                                                                                                              |
| Breakpoints | 390, 768, 1024, 1280, 1440                                                                                                                                                                                                                                                              |
| Motion      | `--ease-out: cubic-bezier(.2,.8,.2,1)`, `--ease-in-out: cubic-bezier(.65,0,.35,1)`; durations 160 / 320 / 600 / 1200 ms                                                                                                                                                                 |

Lime is reserved for: primary buttons, "verified / trusted" states, the gateway's cut and the closing
panel. Status colours keep their meanings: blue processing, amber review, red blocked, green promoted.

## 4. Page structure

1. Navigation: contained bar; Product, Security, Developers, Architecture, Pricing; Sign in, Get started.
2. Hero: headline, subline, two CTAs, the animated passage stage.
3. "How a file becomes trusted": scroll-linked stage list with a sticky file-state panel.
4. Security capabilities: six-card bento, each with its own small visual.
5. Simulation: pick a sample (clean PDF, EICAR test string, renamed text file, file changed after
   the scan) and watch the documented outcome. Labelled as a browser simulation.
6. Product: real dashboard screenshots with annotations.
7. Developers: four steps, cURL / TypeScript tabs from the quick start, copy buttons.
8. Use cases: four honest fits, with the matching policy preset.
9. Architecture: trust-boundary diagram (untrusted, analysis, trusted zones; audit underneath).
10. Pricing: developer beta only (real limits from migration 017); the preview's placeholder columns were dropped at implementation.
11. Closing lime panel and footer.

## 5. Motion specification

| Animation           | Trigger                                  | Duration / easing                                                                                                        | From → to                                                                                    | Scroll                                               | Mobile                                               | Reduced motion                                 | Performance                                        |
| ------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------- | ---------------------------------------------------- | ---------------------------------------------------- | ---------------------------------------------- | -------------------------------------------------- |
| Headline reveal     | Load                                     | 600 ms per line, 80 ms stagger, ease-out                                                                                 | `y 24px, opacity 0` → `0, 1`                                                                 | —                                                    | Same                                                 | Shown immediately                              | Transform/opacity only                             |
| Passage loop (hero) | In view                                  | 9 s loop: enter 1.2 s, gate open 0.6 s, checks 5 × 0.35 s, decision 0.5 s, hash match 1.2 s, seal 0.6 s, store 1 s, rest | File card x-translate, gate paths rotate ±8°, check dots fill, hash characters change colour | Pauses when off-screen                               | Vertical layout, same steps                          | Static final frame showing all states labelled | One rAF timeline in Motion; SVG transforms         |
| Pipeline story      | Scroll position in a 7-step tall section | Step change 320 ms ease-out                                                                                              | Active step text opacity 0.35 → 1; rail fill 0 → 100 %; state card status crossfade          | `useScroll` progress, native scrolling, sticky panel | Panel not sticky; each step shows its own state card | Rail and states shown statically               | No layout-triggering properties                    |
| Bento micro-visuals | Hover / in view                          | 1.2–2.4 s                                                                                                                | Hash scan, chain links pulse, envelope closes                                                | —                                                    | In-view only                                         | Static                                         | CSS keyframes                                      |
| Simulation          | Button                                   | 450 ms per event                                                                                                         | Event rows appear, progress fills, status pill changes                                       | —                                                    | Same                                                 | Instant result with full log                   | State machine with timeouts, cleaned up on unmount |
| Buttons / links     | Hover / focus                            | 160 ms                                                                                                                   | Background, arrow translate 2px                                                              | —                                                    | Tap feedback                                         | No translate                                   | —                                                  |

## 6. Technology decision

Use what is installed: Next.js 16, React 19, Tailwind 4 and **Motion 12 (`motion/react`)**, which
covers scroll-linked values, in-view triggers and timelines. SVG and CSS for every visual. No GSAP,
Three.js or smooth-scroll library: none adds something Motion and SVG cannot do here, and each
adds bundle weight and maintenance. Fonts are self-hosted with `next/font/local` (Geist and Inter
are SIL OFL 1.1; licence files kept beside them), which also removes the render-blocking Google
Fonts dependency noted in the UI QA report.
