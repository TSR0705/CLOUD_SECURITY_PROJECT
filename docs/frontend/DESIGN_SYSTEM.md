# Secure Upload Gateway (SUG) — Design System & Visual Specification

**Design Identity**: Premium Dark Enterprise Security Control Plane  
**Target Application**: `apps/dashboard`  
**Theme**: Cyber-hardened dark console with high-contrast neon-lime telemetry accents.

---

## 1. Centralized Color Tokens

All design tokens are centralized and exposed via standard CSS variables in `globals.css` and mapped to Tailwind CSS v4 `@theme` tokens. Arbitrary hex values are strictly banned from individual feature components.

```css
:root {
  /* Surfaces & Structural Backgrounds */
  --color-bg: #101110; /* Primary application background */
  --color-sidebar: #0d0e0e; /* Left-rail navigation background */
  --color-surface: #191b19; /* Card and elevated container surface */
  --color-surface-hover: #222522; /* Interactive row and button hover surface */
  --color-surface-active: #2b2f2a; /* Active selection surface */

  /* Borders & Dividers */
  --color-border: #292c28; /* Primary boundary border (1px solid) */
  --color-border-subtle: #1f221e; /* Subtle inner table grid border */
  --color-border-focus: #dfff83; /* Keyboard focus ring color */

  /* Typography & Foreground */
  --color-text-primary: #f4f5f1; /* Main headers and primary content */
  --color-text-secondary: #a0a39c; /* Meta labels, captions, and muted descriptions */
  --color-text-tertiary: #6e726a; /* Disabled states and timestamp hints */

  /* Brand & Telemetry Accents */
  --color-accent: #dfff83; /* Neon-lime primary action & active indicator */
  --color-accent-hover: #caef6e; /* Darkened accent for pressed states */
  --color-accent-subtle: rgba(223, 255, 131, 0.12); /* 12% opacity accent badge fill */

  /* Status & Security Decision Semantics */
  --color-status-success: #24c875; /* ALLOW, PROMOTED, CLEAN, VERIFIED */
  --color-status-success-bg: rgba(36, 200, 117, 0.12);
  --color-status-warning: #e8b84c; /* QUARANTINE, IN_REVIEW, SUSPICIOUS */
  --color-status-warning-bg: rgba(232, 184, 76, 0.12);
  --color-status-critical: #ef5555; /* BLOCK, MALWARE, TAMPER, ERROR */
  --color-status-critical-bg: rgba(239, 85, 85, 0.12);
  --color-status-info: #5b9bf3; /* QUEUED, PROCESSING, REPLICATING */
  --color-status-info-bg: rgba(91, 155, 243, 0.12);
}
```

---

## 2. Typography Scale

The interface uses a clean, high-legibility geometric sans-serif for UI chrome, paired with a monospaced typeface for cryptographic hashes, SHA-256 strings, UUIDs, and storage version identifiers.

| Token       | Class       | Size                 | Line Height | Weight    | Usage                                    |
| ----------- | ----------- | -------------------- | ----------- | --------- | ---------------------------------------- |
| `text-xs`   | `text-xs`   | `11px` (`0.6875rem`) | `16px`      | 400 / 500 | Metadata tags, tooltips, timestamps      |
| `text-sm`   | `text-sm`   | `13px` (`0.8125rem`) | `20px`      | 400 / 500 | Sidebar items, table cells, form labels  |
| `text-base` | `text-base` | `15px` (`0.9375rem`) | `22px`      | 400 / 500 | Body text, card descriptions             |
| `text-lg`   | `text-lg`   | `18px` (`1.125rem`)  | `26px`      | 600       | Card titles, section headers             |
| `text-xl`   | `text-xl`   | `22px` (`1.375rem`)  | `30px`      | 600       | Page titles, key metric numbers          |
| `text-2xl`  | `text-2xl`  | `28px` (`1.75rem`)   | `36px`      | 700       | Dashboard overview counters              |
| `font-mono` | `font-mono` | —                    | —           | 400 / 600 | SHA-256 (`[a-f0-9]{64}`), UUIDs, S3 keys |

---

## 3. Spacing, Heights & Sizing Scales

### 3.1 Layout Dimensions

- **Sidebar Desktop Expanded**: `248px`
- **Sidebar Desktop Collapsed**: `72px`
- **Sidebar Mobile Drawer**: `280px`
- **Topbar Height**: `56px`
- **Content Max Width**: `1600px` (fluid with `16px`–`32px` padding)

### 3.2 Component Heights

- **Button / Input `sm`**: `32px` (`h-8`)
- **Button / Input `md`**: `38px` (`h-9.5`)
- **Button / Input `lg`**: `44px` (`h-11`)
- **Table Row**: `48px` default, `40px` dense
- **Badge Height**: `22px` (`h-5.5`)

### 3.3 Border Radius Scale

- `rounded-xs`: `3px` (subtle badges, checkboxes)
- `rounded-sm`: `6px` (buttons, inputs, dropdown items)
- `rounded-md`: `8px` (cards, dialogs, containers)
- `rounded-lg`: `12px` (floating modals, alert banners)
- `rounded-full`: `9999px` (status pills, avatars)

---

## 4. Shadows & Atmospheric Texture

- **Background Dotted Grid**:
  ```css
  background-image: radial-gradient(#292c28 1px, transparent 1px);
  background-size: 24px 24px;
  ```
- **Card Elevation**:
  ```css
  box-shadow:
    0 1px 3px 0 rgba(0, 0, 0, 0.4),
    0 1px 2px -1px rgba(0, 0, 0, 0.4);
  ```
- **Floating Modals / Dropdowns**:
  ```css
  box-shadow:
    0 10px 25px -5px rgba(0, 0, 0, 0.7),
    0 8px 10px -6px rgba(0, 0, 0, 0.7);
  ```

---

## 5. Animation Timings & Reduced Motion

All transitions are subtle and rapid to ensure zero perceived latency during analytical review:

| Component Interaction      | Duration | Easing                          |
| -------------------------- | -------- | ------------------------------- |
| Sidebar Expand / Collapse  | `200ms`  | `cubic-bezier(0.16, 1, 0.3, 1)` |
| Navigation Item Hover      | `150ms`  | `ease-out`                      |
| Tooltip Appearance         | `120ms`  | `ease-out`                      |
| Mobile Drawer Open / Close | `240ms`  | `cubic-bezier(0.16, 1, 0.3, 1)` |
| Modal Dialog Appearance    | `180ms`  | `cubic-bezier(0.16, 1, 0.3, 1)` |
| Toast Notification         | `200ms`  | `cubic-bezier(0.16, 1, 0.3, 1)` |

**Accessibility Requirement**:
When `@media (prefers-reduced-motion: reduce)` is enabled, all durations transition instantaneously (`0ms`) without transform animation.

---

## 6. Responsive Breakpoints

- **`sm` (640px)**: Mobile portrait breakpoint; sidebar converts to slide-out drawer.
- **`md` (768px)**: Tablet portrait; metrics collapse to 2 columns.
- **`lg` (1024px)**: Laptop / tablet landscape; desktop sidebar in collapsed mode by default if width < 1200px.
- **`xl` (1280px)**: Desktop; sidebar expanded to 248px.
- **`2xl` (1536px)**: High-resolution security operations console.
