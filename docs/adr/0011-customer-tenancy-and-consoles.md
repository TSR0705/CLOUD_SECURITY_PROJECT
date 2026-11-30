# ADR 0011: Customer tenancy, customer console and platform-owner console

Status: Accepted (2026-11-30, implemented in migration `017_p40_customer_tenancy.sql`)

## Context

Until P39 SUG had one kind of human user: platform staff (admin / analyst / auditor) using the operator
dashboard. Tenants were `applications`, which only an operator could create (bootstrap script), and API
keys were created by script. A developer could not sign up, create a project or manage keys, and the
owner could not see customers as customers.

## Options considered

1. **Separate `accounts` table for customers.** Strong separation, but every existing foreign key to
   `users` (`applications.owner_user_id`, `api_keys.created_by`, `security_policies.created_by`) would
   need a parallel column, which touches the core schema.
2. **Customers in `users`, with a new role and a separate token audience (chosen).** It is additive. The
   operator dashboard's JWT verifier already rejects any role outside admin/analyst/auditor, so a customer
   token cannot open an operator route even before the audience check.
3. **Single-organisation, self-hosted only.** No self-service at all; this was rejected by the product goal.

## Decision

- **Users.** `user_role` gains `customer`. A trigger forbids converting between customer and staff accounts,
  and allows customer rows to be inserted only through `console_register`.
- **Sessions.** Customer sessions use the audience `sug-console`, the endpoints `/api/v1/console/*` and a
  refresh cookie scoped to that path. Staff log-in refuses customers, and console log-in refuses staff.
- **Organisations.** `organizations` is the tenant. `organization_members` assigns owner / admin /
  developer / viewer. `applications` become *projects* through `applications.organization_id`. Existing
  rows stay platform-owned (`NULL`).
- **Writes.** Every customer write is a `SECURITY DEFINER` function. Each one re-checks membership, role and
  organisation status in the database and appends to the audit chain in the same transaction.
  `sug_api` still has no `INSERT` on users, applications or api_keys.
- **Reads.** Console reads join `organization_members` on the authenticated user. Another tenant's resource
  is therefore indistinguishable from a missing one (404).
- **Developer-beta limits.** These are stored per organisation: 3 projects, 10 active keys, 1,000 uploads a
  month and 25 MB per file. They are enforced in the database functions (projects, keys, policy size) and at
  upload-session creation (monthly quota → 429, organisation file limit, suspension).
- **Owner console.** It is part of the operator dashboard (`/admin`, `/api/v1/admin/*`) and is restricted to
  staff admins. Opening one organisation's details and changing an organisation's status are audited.
  Suspending an organisation disables all of its API keys at the next request.
- **New read access for `sug_api`.** `organizations`, `organization_members`, `promotion_jobs` and
  `replication_jobs`, all read-only. The job tables are needed for the operations view and contain no file
  content or secrets.

## Consequences

- Rolling back migration 017 cannot remove the enum value. This is documented in the migration.
- E-mail verification, invitations by e-mail, billing and per-request API usage metering are not part of
  this decision. They are listed as open items.
