# Market and design research

Date: 1 Dec 2026. Method: each site was opened in a browser at 1440 × 900, scrolled through, and
measured with the browser's computed styles (headline font, size, weight, letter spacing,
background). Observations are of the public pages on that day; no screenshots of these
sites are stored in the repository (they are other companies' work).

## 1. What the reference sites do

| Site       | Hero                                                                                                               | Type (measured)                                                          | What is worth learning                                                                                                                                                                                                                                | What to avoid copying                                                 |
| ---------- | ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Linear     | Left-aligned two-line statement, short subline, real product UI starts directly under the fold line                | Inter Variable 64 px, weight 510, −1.4 px tracking; background `#08090A` | Product UI _is_ the hero image. A two-tone paragraph (white sentence + grey continuation) as the section opener. Monospace "FIG 0.1" labels over fine line-art diagrams. Sections split into big title left, short copy right, separated by hairlines | Its isometric illustration style and exact layout                     |
| Vercel     | Brand mark itself, lit from behind, as the only hero object; two CTAs; three short capability lines on the right   | Geist 64 px, weight 400, −3.84 px (−0.06 em) tracking; pure black        | Turning the logo geometry into the hero object. Very tight tracking on a regular weight. Extreme restraint: one light source, no decoration                                                                                                           | The triangle-glow composition                                         |
| Stripe     | Headline in dark ink that continues in a muted colour as its own subline; thin vertical guide lines frame the grid | Söhne 48 px, weight 300, −0.96 px                                        | Orthogonal connector diagrams with pill nodes for "how it fits your stack". Visible layout grid as a design element. Two CTAs: docs + GitHub for developers                                                                                           | Live metric tickers (SUG has no traffic to show and must not fake it) |
| Raycast    | Centered, short, two-line headline over a diagonal light shape derived from the logo; contained floating nav bar   | Inter 64 px, weight 600                                                  | A diagonal stripe language taken from the logo (SUG's symbol is also diagonal). An interactive product window with a dock of tabs that switch the demo                                                                                                | The red glow treatment                                                |
| Supabase   | Two-line headline, second line in brand colour; copy block on the right                                            | Manrope 46 px, weight 500                                                | Bento grid where one large card leads and each card has its own small product visual (grid lines, mini UI, code) instead of an icon on top                                                                                                            | Logo wall of customers (SUG has none)                                 |
| Snyk       | Centered headline, product screenshot in a browser frame with an annotation card overlapping it                    | Geist 64 px, weight 700                                                  | Annotations over product UI explain what the viewer is looking at                                                                                                                                                                                     | Superlatives ("independent check that fixes") that SUG cannot claim   |
| 1Password  | Very large, light-weight centered headline on a dark-to-blue field, product UI rising from the bottom              | agileSans 88 px, weight 300                                              | Large light type reads as calm confidence in a security product                                                                                                                                                                                       | Analyst-badge and leader claims                                       |
| Cloudflare | A single brand-colour panel inset with rounded corners, dot-matrix texture and a light source at the bottom edge   | STK Bureau Sans 56 px, weight 500                                        | A full brand-colour block as a confident, ownable moment (used once)                                                                                                                                                                                  | Scale claims ("20 % of the Internet")                                 |

## 2. Patterns that recur among the best sites

1. **The product is the illustration.** Linear, Raycast, Snyk and Supabase show their real UI or a
   faithful miniature of it; none rely on stock security imagery.
2. **One idea per section.** A big statement, two sentences, one visual.
3. **Restrained type.** 48–88 px headlines, regular to medium weight, negative tracking, two lines.
   Weight 700+ is the exception (Snyk).
4. **A single accent colour used sparingly.** Supabase green, Raycast red, Cloudflare orange each
   appear in a few places only.
5. **Technical drawing language.** Hairlines, mono labels, grid guides, orthogonal connectors.
6. **Proof over adjectives.** The strongest sections show a diagram, a code sample or a UI state.

## 3. Current SUG landing page (`/welcome`)

Centered headline, two CTAs, then a six-card icon grid ("How it protects uploads"). It is
accurate and honest but visually generic: identical cards, a shield icon in the logo, no product
visual, no explanation of the pipeline beyond text.

## 4. Opportunities for SUG

- **The pipeline is the story.** No reference site has a product whose core is a sequence of
  verifiable states. SUG can make the file's journey the signature visual.
- **Own the symbol's diagonal.** The brand mark is two interlocking paths with a diagonal cut. The
  "passage" can become the gateway in the hero animation and a pattern for section dividers.
- **Exact-artifact verification is visualisable.** A SHA-256 being recomputed and compared, and a
  version ID matched, are concrete, unique and true.
- **Use honest, real data.** Real file states, rule IDs (R1–R7), finding codes
  (`MAGIC_EXTENSION_MISMATCH`, `HASH_MISMATCH`) and code from the quickstart.
- **Lime as a signal, not a coat of paint.** Lime marks "verified/trusted" and primary actions;
  amber, red and blue keep their status meanings.

## 5. Contemporary techniques considered

| Technique                                       | Use for SUG                             | Decision                                                                                           |
| ----------------------------------------------- | --------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Scroll-linked storytelling with a sticky visual | Workflow section                        | Yes, using Motion `useScroll` (already installed) with a CSS sticky container; no scroll hijacking |
| SVG path drawing                                | Pipeline connectors, gateway activation | Yes                                                                                                |
| Word-by-word headline reveal                    | Hero                                    | Yes, short and once                                                                                |
| 3D / WebGL                                      | Hero object                             | No: adds weight and says nothing the SVG cannot                                                    |
| GSAP ScrollTrigger                              | Pinned sections                         | Not needed: Motion covers it; avoids a second animation library                                    |
| Smooth-scroll libraries (Lenis)                 | —                                       | No: changes native scrolling, hurts accessibility                                                  |
| Particle fields / neon glow                     | —                                       | No: explicitly excluded by the brand brief                                                         |

## 6. Second research pass: design galleries (revision 2)

After the first preview was rejected (the hero diagram read like documentation), Dribbble searches
for dark cybersecurity, data-pipeline and developer-infrastructure landing pages, the Awwwards
technology category and a curated design feed were reviewed in the browser on 1 Dec 2026. No shot was
copied or used as a template; the recurring patterns below were applied to SUG's own symbol and
product states.

| Pattern seen repeatedly                                                         | How it is used for SUG                                                                    |
| ------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| One glowing hero object in the center, text centered above it                   | The SUG symbol as a gate, lit from behind, with the headline centered above               |
| Circular HUD: rings, tick marks and small nodes around a core                   | Scanner rings around the gate; three nodes are the real check results (green, amber, red) |
| Objects travelling along a line of light                                        | Files riding a rail from "untrusted uploads" to "trusted storage"                         |
| Depth from a perspective grid floor and soft radial light                       | Moving floor grid and a glow that changes colour with the decision                        |
| One short floating callout instead of panels of text                            | A single pill above the gate that changes with each step                                  |
| Large, tilted product mock-up that straightens on scroll                        | The real dashboard screenshot in a frame that tilts flat while scrolling                  |
| Cards with a light that follows the pointer; small looping visuals inside cards | Capability cards                                                                          |

Deliberately not taken: purple/blue neon palettes, stock 3D shields and padlocks, fake statistics and
customer logos (all excluded by the brand brief or untrue for SUG).
