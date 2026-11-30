# Customer journey (as built, 2026-11-30)

1. **Discover.** The visitor opens `/` and lands on `/welcome`, which explains:
   - what SUG does and the protection pipeline;
   - the three-call integration;
   - the developer-beta limits;
   - the honest status (a student project; no SLA or certification; GCP emulator-only).
2. **Sign up.** `/console/signup` asks for name, e-mail, organization name and a password (at least 12
   characters, mixed case and a digit). The account and the organization are created together, and the user
   becomes its owner. E-mail is not verified; the form says so.
3. **Onboarding checklist** on `/console`:
   1. Account and organization.
   2. Create a project.
   3. Choose an upload policy.
   4. Create an API key.
   5. Upload a test file.
   6. See the security decision.

   The steps are computed from stored data, so they resume after leaving.

4. **Project** (`/console/projects/:id`) has four tabs:
   - **Quick start:** curl and SDK examples for the real endpoints, and the difference between console
     sign-in, API key and upload token.
   - **API keys:** create (scopes, optional expiry), shown once; list (prefix, scopes, status, creator,
     last use); rotate; revoke.
   - **Upload policy:** active version, change by preset and size (each change makes a new immutable
     version), history.
   - **Files:** search, status filter and pagination; each file opens its detail page.
5. **Integrate.** The customer's server creates an upload session (API key), PUTs the bytes (upload token),
   polls status and downloads approved files. All of these calls exist and are exercised in the journey.
6. **Results.** The file detail page shows the decision, the reason, every check, the exact artifact
   identity (size, SHA-256, storage version) and the encrypted trusted copy.
7. **Team.** Add an existing SUG account by e-mail with a role, change roles, remove members or leave.
   Create further organizations.
8. **Usage.** Uploads this month, projects and active keys against their limits, and data received.
   Exceeding the monthly quota returns HTTP 429 for new sessions.

**Not yet in the journey:**

- e-mail verification and invitations by e-mail;
- password reset;
- webhooks;
- a download button in the console (the API download works);
- renaming or deleting projects;
- bring-your-own cloud storage.
