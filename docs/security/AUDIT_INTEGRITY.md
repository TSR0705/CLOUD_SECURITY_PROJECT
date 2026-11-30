# Audit integrity

## Mechanism

1. **Append-only table.** Events are written only through the database function `audit_append()`
   (`migrations/007_audit.sql`). Statement-level triggers reject `UPDATE`, `DELETE` and `TRUNCATE` on
   `audit_events` and `audit_checkpoints` (`migrations/008_indexes_constraints_triggers.sql`), and the
   service roles have no direct write grant on the table.
2. **Hash chain.** Each event stores `prev_hash` and
   `event_hash = SHA-256(prev_hash ‖ actor_type|actor_id|action|occurred_at|refs|details)`. The first
   event has an all-zero `prev_hash`. Changing, removing or reordering any event breaks every later link.
3. **Signed checkpoints.** `POST /api/v1/audit/checkpoints` signs the latest sequence number and chain
   hash with an Ed25519 key and writes the checkpoint to versioned object storage (on AWS, a bucket
   with S3 Object Lock). Existing checkpoints are re-read by version and their signature verified
   before they are trusted (`docs/evidence/p21/audit-security-architecture.md`).
4. **Verification.** `GET /api/v1/audit/verify` recomputes the chain in `packages/audit/src/verify.ts`
   and checks the latest checkpoint signature.

Evidence: `docs/evidence/p21/audit-verify-tamper.txt` (tampered rows are detected), unit tests in
`tests/unit/audit/`, integration tests in `tests/integration/audit/`.

## What "tamper-evident" means here

The chain makes tampering **detectable**; it does not make it impossible.

- An attacker with PostgreSQL superuser rights can disable the triggers and rewrite rows. They would
  then have to recompute every later hash, which is easy, so the chain alone does not stop them.
- The signed checkpoints are what anchor the chain: a rewrite of events **before** the last checkpoint
  is detected as long as the checkpoint signing key and the checkpoint object were not also
  compromised. Events **after** the last checkpoint are protected only by the database controls.
- Checkpoints are created on request (operator action or API call). There is no scheduler that creates
  them automatically, so the unanchored window is as long as the time since the last request.
- In the single-VM beta, the database, MinIO (holding checkpoints) and the signing key are on the
  same machine. Someone with root on that VM could rewrite everything consistently. Object Lock and
  separate cloud roles exist only in the AWS design.
