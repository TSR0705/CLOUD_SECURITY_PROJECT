# Dashboard screenshots by role

Captured on 30 Nov 2026 from the **real application** (this repository's code, unmodified) running
locally: API, scanner, decision and promotion workers, Next.js dashboard (production build) and
PostgreSQL 16. Two parts were stand-ins and the images must be read with that in mind:

- **Storage:** the `moto` S3 emulator, not AWS S3.
- **ClamAV:** real `clamd`, but loaded with only the EICAR test signature (the full signature database
  could not be downloaded in that environment). YARA-X, format, archive and polyglot checks were the
  real ones.

Every number, file and decision on these screens comes from that run (after the fixes for audit
findings M-11 and M-12, which an earlier capture had exposed): 38 files from the project's
harmless demo attack kit uploaded by an operator, 3 files uploaded by a customer through an API key,
two human reviews by the analyst, three generated reports, an integrity check and an audit checkpoint.
The people are test accounts (`@sug.local`, `@example.test`); passwords were random and discarded.
Each screen was signed in as the role shown; nothing was edited after capture.

## Operator dashboard: admin

The admin sees every page.

| | |
| - | - |
| ![Admin overview](roles/admin-01-overview.png) Overview | ![Upload center](roles/admin-02-upload.png) Upload Center |
| ![File explorer](roles/admin-03-files.png) File Explorer | ![Threat detection](roles/admin-04-threats.png) Threat Detection |
| ![Quarantine](roles/admin-05-quarantine.png) Quarantine | ![Trusted storage](roles/admin-06-storage.png) Trusted Storage (AES-256-GCM, integrity verified) |
| ![Security policies](roles/admin-07-policies.png) Security Policies (versioned, hash-pinned) | ![Audit log](roles/admin-08-audit.png) System Audit Log |
| ![Analytics and reports](roles/admin-09-analytics.png) Analytics & Reports | ![Platform owner console](roles/admin-10-owner-console.png) Platform Owner Console |
| ![User management](roles/admin-11-users.png) User Management (staff only) | ![System health](roles/admin-12-health.png) System Health |
| ![Settings](roles/admin-13-settings.png) Settings | |

## Operator dashboard: analyst

The sidebar shows only what the role may use (no Trusted Storage, Audit Log, Owner Console, Users,
Health). Pages outside the role are refused in the browser **and** by the API.

| | |
| - | - |
| ![Analyst overview](roles/analyst-01-overview.png) Overview | ![Analyst threats](roles/analyst-02-threats.png) Threat Detection |
| ![Analyst quarantine](roles/analyst-03-quarantine.png) Quarantine (reviews files) | ![Analyst policies](roles/analyst-04-policies.png) Security Policies |
| ![Analyst refused](roles/analyst-05-denied-users.png) User Management: access restricted | |

## Operator dashboard: auditor

Read-only governance role: audit log and reports; no quarantine or threat actions.

| | |
| - | - |
| ![Auditor overview](roles/auditor-01-overview.png) Overview | ![Auditor audit log](roles/auditor-02-audit.png) System Audit Log |
| ![Auditor analytics](roles/auditor-03-analytics.png) Analytics & Reports | ![Auditor refused](roles/auditor-04-denied-quarantine.png) Quarantine: access restricted |

## Developer console: organisation owner

| | |
| - | - |
| ![Owner overview](roles/console-owner-01-overview.png) Console overview | ![API keys](roles/console-owner-02-project-keys.png) Project API keys (prefixes only; one revoked) |
| ![Project files](roles/console-owner-03-project-files.png) Project files and decisions | ![Upload policy](roles/console-owner-03b-project-policy.png) Upload policy (versioned) |
| ![Team](roles/console-owner-04-team.png) Team: change roles, remove members | ![Quick start](roles/console-owner-05-quickstart.png) Quick start |

## Developer console: developer and viewer

Same organisation, lower roles: a developer can manage API keys but not members; a viewer can only
read, and can leave the organisation.

| | |
| - | - |
| ![Developer overview](roles/console-developer-01-overview.png) Developer: overview | ![Developer team](roles/console-developer-02-team.png) Developer: team (read-only) |
| ![Viewer overview](roles/console-viewer-01-overview.png) Viewer: overview | ![Viewer project](roles/console-viewer-02-project.png) Viewer: project |
| ![Viewer team](roles/console-viewer-03-team.png) Viewer: team (read-only) | |
