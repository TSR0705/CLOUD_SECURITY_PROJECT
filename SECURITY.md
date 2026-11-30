# Security Policy

## Supported versions

Only the latest commit on `main` is supported. There is no long-term support branch yet.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems. Use GitHub's private vulnerability
reporting for this repository (the **Security** tab, then **Report a vulnerability**). Include:

- the affected component (API, scanner, promotion, replication, dashboard, infrastructure);
- steps to reproduce, with a minimal sample file if the issue concerns file handling;
- the impact you expect (for example "a blocked file reaches clean storage").

Do not include real malware in reports. Use the EICAR test string or a harmless reproduction.

We aim to acknowledge reports within 7 days. This is a student-maintained project, so fix timelines
depend on severity and availability.

## Security model in one paragraph

SUG treats every upload as hostile until a deterministic, fail-closed decision approves the exact
stored artifact (bucket, key, version, SHA-256, size). Only the promotion service can write trusted
storage, and it re-verifies the artifact first. Trusted and replica storage hold only AES-256-GCM
ciphertext. Audit events are hash-chained and checkpointed with Ed25519 signatures. The full threat
model and its trust assumptions are in [docs/threat-model.md](docs/threat-model.md); known gaps are in
[docs/audit/SECURITY_GAP_ANALYSIS.md](docs/audit/SECURITY_GAP_ANALYSIS.md).

## Handling secrets

- Never commit credentials. `secrets/`, `.env`, `terraform.tfvars` and Terraform state are gitignored.
  CI runs gitleaks.
- Cloud access uses short-lived credentials: AWS role assumption and Google Workload Identity
  Federation. Service-account key files are not used and must not be added.
