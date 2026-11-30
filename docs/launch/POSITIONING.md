# Positioning and launch drafts

Drafts for the maintainers to edit and publish themselves. Every statement below is backed by the
repository; do not add numbers, users or comparisons that are not.

## One-line tagline

Quarantine-first file upload security: every upload is scanned, decided and re-verified before it
reaches trusted storage.

## GitHub "About" description (≤ 350 characters)

Upload gateway that streams files into quarantine, scans them (ClamAV, YARA-X, format and archive
checks), decides with fail-closed rules bound to the exact stored version, then re-hashes and encrypts
approved files into clean storage. Hash-chained audit log. TypeScript, Fastify, PostgreSQL, Next.js.

## Suggested topics

`file-upload` `upload-security` `malware-scanning` `clamav` `yara` `quarantine` `fail-closed`
`envelope-encryption` `aes-gcm` `audit-log` `fastify` `postgresql` `nextjs` `typescript` `aws-s3`
`security-engineering`

## Short announcement (LinkedIn / X)

> We built SUG, a quarantine-first upload gateway, as our cloud security course project at SRM IST.
> Files go to quarantine first, get scanned (ClamAV, YARA-X, format and archive checks), and a
> fail-closed rule engine decides on the exact stored version. Approved files are re-downloaded,
> re-hashed and encrypted before they reach clean storage, and every step lands in a hash-chained audit
> log. Verified on real AWS S3 with per-service IAM roles; Google Cloud replication is emulator-tested
> only. Code, threat model and test evidence: <repository link>

## Blog post outline

1. **The problem:** "check, then store" leaves a gap between what was checked and what is stored.
2. **Quarantine first:** why uploads land in a versioned quarantine bucket and nothing reads them
   directly.
3. **Decisions that fail closed:** the R1–R7 order, why R3 (threat) outranks R2 (error), and the
   10,000-case property test that checks no error path yields ALLOW.
4. **Closing the TOCTOU gap:** the promoter re-downloads the exact version and re-hashes before
   encrypting.
5. **Encryption and audit, honestly:** per-file AES-256-GCM keys wrapped by a local KEK (no KMS yet); a
   hash chain that makes tampering detectable, not impossible.
6. **What we did not build:** CDR, KMS, webhooks, MFA; GCS verified only on an emulator.
7. **Running it for free:** one VM with Docker Compose, Caddy, and a VM that switches itself off when
   idle.

## Demo script (5 minutes)

1. Developer console: sign up, create a project with the `documents` preset, create an API key
   (shown once).
2. Upload a small clean PDF with `curl` (see [DEVELOPER_QUICKSTART.md](../api/DEVELOPER_QUICKSTART.md));
   watch it reach `PROMOTED`; download it and compare the SHA-256.
3. Upload the EICAR test string: `BLOCKED`, reason `MALWARE_DETECTED`; the download is refused.
4. Upload a text file renamed to `invoice.pdf`: `IN_REVIEW`, reason `MAGIC_EXTENSION_MISMATCH`.
5. Sign in as a second organisation and request the first file's ID: `404`.
6. Operator dashboard: show the decision trace and run audit chain verification.

Use only the EICAR string and harmless files. Never show a real API key on screen.
