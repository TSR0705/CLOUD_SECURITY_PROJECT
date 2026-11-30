# Security documentation

Each page states what is implemented, where the code is, what evidence exists and what is **not**
covered. Nothing here describes planned work as done.

| Page | Topic |
| ---- | ----- |
| [THREAT_MODEL_SUMMARY.md](THREAT_MODEL_SUMMARY.md) | Assets, attackers, trust boundaries; links the full STRIDE model |
| [SECURITY_CONTROLS_MATRIX.md](SECURITY_CONTROLS_MATRIX.md) | Every control, its code location and its evidence |
| [FILE_VALIDATION.md](FILE_VALIDATION.md) | Filename, extension, magic bytes, MIME consistency, size, PDF/OOXML/image checks, polyglots |
| [MALWARE_SCANNING.md](MALWARE_SCANNING.md) | ClamAV and YARA-X, fail-closed behaviour, what scanning cannot catch |
| [ARCHIVE_SECURITY.md](ARCHIVE_SECURITY.md) | ZIP bomb, traversal and nesting limits |
| [ENCRYPTION.md](ENCRYPTION.md) | SUG1 envelope, AES-256-GCM, associated data |
| [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md) | KEK, DEK, signing keys, peppers; the absence of KMS |
| [AUDIT_INTEGRITY.md](AUDIT_INTEGRITY.md) | Hash chain, signed checkpoints, what "tamper-evident" means here |
| [AUTHENTICATION_AND_ACCESS_CONTROL.md](AUTHENTICATION_AND_ACCESS_CONTROL.md) | API keys, upload tokens, sessions, roles, tenancy, least privilege |
| [SUPPLY_CHAIN_SECURITY.md](SUPPLY_CHAIN_SECURITY.md) | Dependencies, container images, CI, secret scanning |

To report a vulnerability, follow [SECURITY.md](../../SECURITY.md).
