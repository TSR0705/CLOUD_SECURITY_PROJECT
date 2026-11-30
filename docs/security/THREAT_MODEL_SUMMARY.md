# Threat model summary

The full model, with a STRIDE analysis, data-flow diagram and residual risks, is
[docs/threat-model.md](../threat-model.md). This page is the short version.

## What is protected

1. **Downstream systems** that consume uploaded files: they must only receive files that passed a
   decision for exactly those bytes.
2. **Stored files**: confidentiality and integrity at rest, and isolation between tenants.
3. **The evidence trail**: scan results, decisions and the audit log.
4. **Credentials**: API keys, signing keys, the key encryption key, database passwords.

## Who attacks it

| Actor                        | Goal                                                                         | Main defences                                                                                                          |
| ---------------------------- | ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Anonymous internet user      | Abuse the API, guess keys, exhaust resources                                 | API key HMAC check, rate limits (100/min anonymous, 10/min console auth), body limit, Caddy as the only public service |
| Client with a valid key      | Upload malware, polyglots, archive bombs; swap the file after it was scanned | Quarantine-first flow, scanners, R1–R7, exact-version promotion                                                        |
| Customer of another tenant   | Read or change someone else's files or projects                              | Organisation checks in the API **and** in `SECURITY DEFINER` database functions; 404 on foreign IDs                    |
| Compromised scanner process  | Write a malicious file into trusted storage                                  | Scanner has read-only quarantine access and no KEK                                                                     |
| Insider with operator access | Hide an action                                                               | Hash-chained audit log, signed checkpoints, immutable tables                                                           |

## Trust boundaries

Untrusted client → API (edge) → quarantine storage and scanner (untrusted content) → decision
(trusted logic, untrusted input) → promoter → clean storage (trusted, encrypted). Diagram:
[SYSTEM_ARCHITECTURE.md §2](../architecture/SYSTEM_ARCHITECTURE.md#2-trust-zones).

## Main residual risks (accepted or open)

- Detection is signature- and rule-based. New malware with no ClamAV signature and no matching YARA
  rule is not detected ([MALWARE_SCANNING.md](MALWARE_SCANNING.md)).
- The KEK is a local secret, not held in a KMS or HSM ([KEY_MANAGEMENT.md](KEY_MANAGEMENT.md)).
- A database superuser who also holds the checkpoint signing key can rewrite audit history after the
  last externally stored checkpoint ([AUDIT_INTEGRITY.md](AUDIT_INTEGRITY.md)).
- The live beta runs on one VM: no high availability, and MinIO there is a third-party build.
- No e-mail verification, password reset or MFA for customer accounts yet.
