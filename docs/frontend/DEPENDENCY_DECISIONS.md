# Secure Upload Gateway (SUG) — Frontend Dependency & Package Decisions

**Status**: APPROVED  
**Date**: 2026-11-14  
**Target Application**: `apps/dashboard`  
**Package Manager**: `pnpm@12.5.1`

---

## 1. Existing Monorepo Dependencies

Before adding dependencies to `apps/dashboard`, we audited the monorepo root and workspace packages:

| Package       | Existing Version | Scope       | Assessment                                                                  |
| ------------- | ---------------- | ----------- | --------------------------------------------------------------------------- |
| `typescript`  | `6.0.3`          | Root devDep | Pinned monorepo-wide. Dashboard must strictly compile against 6.0.3.        |
| `zod`         | `4.6.5`          | Root devDep | Available for schema validation. Compatible with React Hook Form resolvers. |
| `vitest`      | `5.0.1`          | Root devDep | Available for unit/component testing.                                       |
| `@types/node` | `24.13.6`        | Root devDep | Available for Node.js typings.                                              |
| `eslint`      | `10.11.0`        | Root devDep | Flat config with `eslint-plugin-boundaries` enforced.                       |
| `@sug/shared` | `workspace:*`    | Workspace   | Shared configurations and job types.                                        |
| `@sug/sdk`    | `workspace:*`    | Workspace   | Typed client SDK for gateway API communication.                             |

---

## 2. Dependency Evaluation Matrix

Each candidate dependency was assessed against security, bundle impact, framework compatibility (Next.js 16 / React 19), and overlap with existing code:

| Package Candidate                    | Category        | Decision     | Justification                                                                                                |
| ------------------------------------ | --------------- | ------------ | ------------------------------------------------------------------------------------------------------------ |
| `next` (`16.4.6`)                    | Core Framework  | **APPROVED** | Mandated by DEC-004 & ADR 0006. Provides App Router, server shells, CSP enforcement, and BFF route handlers. |
| `react` (`19.3.1`)                   | Core Library    | **APPROVED** | Required peer dependency for Next.js 16.                                                                     |
| `react-dom` (`19.3.1`)               | Core Library    | **APPROVED** | Required peer dependency for Next.js 16.                                                                     |
| `tailwindcss` (`4.3.5`)              | Styling         | **APPROVED** | Modern CSS engine with zero-config `@theme` directives for custom dark palette.                              |
| `@tailwindcss/postcss` (`4.3.5`)     | Styling Tooling | **APPROVED** | Official PostCSS plugin for Tailwind CSS v4 in Next.js builds.                                               |
| `clsx` (`2.1.1`)                     | Styling Utility | **APPROVED** | High-performance conditional class string construction (~500 bytes).                                         |
| `tailwind-merge` (`3.5.2`)           | Styling Utility | **APPROVED** | Resolves conflicting Tailwind utility classes safely for customizable components.                            |
| `class-variance-authority` (`0.7.1`) | UI Primitives   | **APPROVED** | Type-safe variant management for buttons, badges, and layout blocks.                                         |
| `lucide-react` (`1.16.0`)            | Icons           | **APPROVED** | Consistent, tree-shakeable iconography for security controls, files, and statuses.                           |
| `motion` (`12.38.0`)                 | Animation       | **APPROVED** | Standard React animation library (`motion/react`) with out-of-the-box `prefers-reduced-motion` support.      |
| `@tanstack/react-query` (`5.90.2`)   | Server State    | **APPROVED** | Manages asynchronous server state, cache deduplication, and proactive background polling for scan queues.    |
| `react-hook-form` (`7.71.2`)         | Forms           | **APPROVED** | Uncontrolled form state management with zero unnecessary re-renders.                                         |
| `@hookform/resolvers` (`5.2.2`)      | Form Validation | **APPROVED** | Seamlessly connects `react-hook-form` to our existing `zod` schemas.                                         |
| `sonner` (`2.0.7`)                   | Notifications   | **APPROVED** | Accessible, customizable toast notifications with dark theme support.                                        |

---

## 3. Packages Deliberately NOT Installed (With Rationales)

| Candidate Package          | Decision                | Technical Rationale                                                                                                                                                            |
| -------------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `redux` / `zustand`        | **NOT INSTALLED**       | Unnecessary architectural bloat. Server state belongs in React Query; local UI state (collapsed sidebar, open modal) is cleanly handled with React `useState` and URL params.  |
| `axios`                    | **NOT INSTALLED**       | Native `fetch` is standard in Node 24 and modern browsers. `@sug/sdk` and our typed API client layer use native `fetch`.                                                       |
| `date-fns` / `moment`      | **NOT INSTALLED**       | Native JavaScript `Intl.DateTimeFormat` and `Intl.RelativeTimeFormat` provide full localization without adding 70KB+ to the bundle.                                            |
| `recharts` / `chart.js`    | **NOT INSTALLED (YET)** | Overview cards in the foundation phase display aggregate metric counters and progress bars. Full charting library deferred to Phase P33 when telemetry charts are constructed. |
| `@tanstack/react-table`    | **NOT INSTALLED (YET)** | Foundation shell uses responsive CSS grid and flex tables. Headless table engine deferred to P33 when multi-column sorting and filtering across thousands of files are needed. |
| `radix-ui` (Full Monolith) | **NOT INSTALLED**       | We build lightweight, accessible compound components directly using HTML5 semantics, ARIA attributes, and Tailwind v4, keeping the bundle lean.                                |

---

## 4. Newly Installed Packages Summary

The following packages will be added specifically to `apps/dashboard/package.json`:

```json
{
  "dependencies": {
    "@hookform/resolvers": "^5.2.2",
    "@sug/sdk": "workspace:*",
    "@sug/shared": "workspace:*",
    "@tanstack/react-query": "^5.90.2",
    "class-variance-authority": "^0.7.1",
    "clsx": "^2.1.1",
    "lucide-react": "^1.16.0",
    "motion": "^12.38.0",
    "next": "^16.4.6",
    "react": "^19.3.1",
    "react-dom": "^19.3.1",
    "react-hook-form": "^7.71.2",
    "sonner": "^2.0.7",
    "tailwind-merge": "^3.5.2",
    "zod": "^4.6.5"
  },
  "devDependencies": {
    "@tailwindcss/postcss": "^4.3.5",
    "@types/node": "24.13.6",
    "@types/react": "^19.0.0",
    "@types/react-dom": "^19.0.0",
    "postcss": "^8.5.3",
    "tailwindcss": "^4.3.5",
    "typescript": "6.0.3"
  }
}
```

---

## 5. Dependency Risk Assessment & Mitigation

1. **TypeScript 6.0.3 Strictness**:
   - `typescript` is pinned at `6.0.3` monorepo-wide. Next.js typically bundles its own typechecker during `next build`, but `tsc -b` at the root must compile `apps/dashboard` cleanly.
   - _Mitigation_: Ensure `apps/dashboard/tsconfig.json` maintains project reference integrity and uses `isolatedModules: true` and `verbatimModuleSyntax: false` (or compatible with React JSX).
2. **React 19 Ecosystem Transitions**:
   - React 19 changes certain ref typings (`ref` as prop) and deprecates legacy lifecycle hooks.
   - _Mitigation_: All components are authored natively for React 19 and Next.js 16 App Router using modern functional patterns (`useActionState`, server components where appropriate, client boundaries marked with `'use client'`).
