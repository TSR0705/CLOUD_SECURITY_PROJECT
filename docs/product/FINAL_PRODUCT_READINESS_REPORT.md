# Final product readiness report — 2026-11-30

There is no single overall score; every area is rated on its own. Each statement points to evidence in this
folder.

Two caveats apply throughout:

- **Runtime evidence is from the sandbox and the laptop.** On the laptop, `scripts\release-verify.ps1`
  passed on 2026-11-30 at 14:39 (all 15 steps; 1,181 tests passed, 8 real-GCS tests skipped), and the
  customer journey passed in the browser. The owner console was also browser-tested on the laptop.
  See [LOCAL_RUNTIME_TEST.md](LOCAL_RUNTIME_TEST.md).
- **Nothing is committed.**

| Area                                                              | Status                                                                         |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| Customer self-service (sign-up → project → key → upload → result) | **READY WITH LIMITATIONS**                                                     |
| Platform-owner console                                            | **READY WITH LIMITATIONS**                                                     |
| Tenant isolation                                                  | **READY**: verified by direct API tests and in the browser, sandbox and laptop |
| AWS workflow (primary storage)                                    | **READY**: verified on real S3 18–19 Nov; not re-run today                     |
| GCP replica                                                       | **BLOCKED**: code complete, emulator-only; billing inactive                    |
| Webhooks, monitoring and alerts                                   | **NOT READY** (missing)                                                        |
| Commercial launch (billing, legal, support)                       | **NOT READY**                                                                  |
| Production launch overall                                         | **NOT READY**: see §13                                                         |

## 1. Can a new customer use SUG without help?

**Yes, for the developer beta.** The browser journey went through every step with no manual intervention:
landing page → sign-up → project → key → uploads through the documented API → results → team →
sign-out. The steps passed 20/20, and they cover clean, malware, blocked extension and a disguised type.

What a customer cannot do yet:

- verify their e-mail;
- reset a forgotten password;
- receive webhooks;
- download from the console (the API download works).

## 2. Onboarding

Six steps are tracked from stored data, so the customer can leave and resume:

1. account and organization;
2. project;
3. policy;
4. API key;
5. first upload;
6. first decision.

See [CUSTOMER_JOURNEY.md](CUSTOMER_JOURNEY.md).

## 3. What a customer manages

- organizations and members (four roles);
- projects;
- policy presets and size, with version history;
- API keys (scopes, expiry, rotate, revoke, one-time display);
- files (search, filter, per-file decision, checks, artifact identity, trusted copy);
- usage against limits;
- the activity feed from the audit chain.

## 4–8. What the owner manages and sees

The owner console is at `/admin` and is restricted to staff admins (API-enforced).

**Customers.** Every organization (owner, members, projects, uploads and blocked or error files in the last
30 days, last activity, status) and every customer account (registration, last sign-in, memberships).

**Uploads and decisions.** Uploads by status, block reasons, and the organizations with the most blocked
files.

**Infrastructure failures.**

- worker heartbeats;
- queue depths and the oldest queued job;
- stuck jobs;
- failed replication jobs;
- last success per stage;
- GCP status, shown as emulator-only.

**Adoption.** Registrations and upload sessions per day, uploading organizations, and onboarding state per
organization.

**Actions.** Suspend and reactivate an organization (reason, confirmation, audit). Viewing an organization is
audited.

**Not available:** alerting, API request volume, uptime, per-day active users, and cost in the console. AWS
budgets e-mail separately.

## 9. Tenant isolation

`tests/integration/api/p40-console.test.ts` checks that customer B gets 404 on every read and 403/404 on every
write of customer A's resources, using B's own valid token in direct API calls. It also checks:

- that roles grant exactly what they say;
- that the database refuses role crossing and direct writes;
- that customer and staff tokens are not interchangeable.

The browser confirms "not found" for A's project and file URLs.

**Design:** every console query joins membership; every write is a `SECURITY DEFINER` function that
re-checks membership and role (ADR 0011).

## 10. AWS workflow

Verified on 18–19 Nov 2026 on real S3 in ap-southeast-2: P25 checks 19/19 and the 47-file end-to-end run
47/47. This session did not touch AWS.

## 11. GCP

Implemented:

- the GCS provider (write-once, exact generation);
- Workload Identity Federation from the AWS roles;
- the replication worker;
- Terraform;
- the real-cloud verification scripts.

Verified only against an in-process stub and the fake-gcs-server emulator (CI and `release-verify`). It is
**not verified on Google Cloud**, because the authorised project's billing account is closed.

## 12. Security limitations that remain

- **No e-mail verification.** Someone can register another person's e-mail address first. A teammate who
  later adds that address to an organization would then add the impostor's account. Until verification
  exists, add members only when they confirm their account to you directly.
- **KEK is a local secret.** There is no KMS yet.
- **Rate-limit events are not stored**, so abuse is visible only as authentication failures and blocked files.
- **Organization and account deletion are missing.**
- **Older claim queries use JS time** for scan and promotion jobs; this can only delay a job.
- **Dependency audit:** production is clean; two moderate advisories remain in development-only tooling.

## 13. What prevents a production launch

1. The local development database's audit chain is broken (test data, 2026-11-14).
2. E-mail verification and password reset are missing.
3. There is no alerting or on-call path.
4. There are no terms, privacy policy, retention policy or support process.
5. The KEK is not in a key management service.
6. The services run on a developer laptop, not hosted infrastructure.
7. There is no performance baseline.
8. GCP is not verified on the real cloud.

## 14. Next priorities

1. The owner reviews the changes and decides on the commit (`release-verify.ps1` passes on the laptop).
2. Webhooks.
3. Metrics and alerts.
4. E-mail verification, reset and invitations (needs an e-mail provider, and approval).
5. Performance baseline.
6. Legal and support texts (owner).
7. KMS.
8. GCP once billing is available.

See [PRODUCT_IMPLEMENTATION_PLAN.md](PRODUCT_IMPLEMENTATION_PLAN.md).
