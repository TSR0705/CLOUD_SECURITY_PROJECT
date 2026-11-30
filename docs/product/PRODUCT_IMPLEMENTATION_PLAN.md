# Product implementation plan

Done in this session (P40): tenancy model, customer console, owner console, limits, suspension, landing page,
and a defect fix. Next, in order:

1. **Owner:** run `scripts\release-verify.ps1` on the laptop and share the report, then decide what to commit.
2. **Webhooks (P41).** Store per-project endpoint and secret (KEK-encrypted); add a `webhook_deliveries`
   table and a delivery worker using the existing PostgreSQL queue pattern.
   - Events: `scan.completed`, `file.approved`, `file.blocked`, `file.rejected`, `replication.*`.
   - Signing: HMAC-SHA256 over timestamp and body, with a 5-minute replay window.
   - Delivery: exponential backoff (max 10 attempts), idempotency key per event, delivery log in the console.
   - Tests: invalid signature, retry, duplicate event, timeout. Only a local test receiver is used; no real
     external sends.
3. **Observability (P42).**
   - A `/metrics` endpoint (Prometheus text) built from heartbeats, queue depths, decision counts and
     request counters.
   - Persist rate-limit rejections and per-key request counts (hourly rollup).
   - Alert rules as code.
   - The owner console shows the alert state.
4. **Account lifecycle (P43).** E-mail provider (approval), verification, password reset, invitations;
   organization deletion with a retention window; data export.
5. **Performance baseline (P44).** A k6 or autocannon script against the local stack: concurrent sessions,
   scan latency, queue latency and memory. Results labelled as local measurements.
6. **Commercial (owner).** Terms, privacy policy, support process; decide pricing before any billing work.
