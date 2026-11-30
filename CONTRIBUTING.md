# Contributing

Thank you for helping. SUG is a security product, so changes are judged first on whether they keep
its guarantees intact.

## Ground rules

1. **Do not weaken fail-closed behaviour.** A scanner failure, timeout, unknown type, missing version or
   hash mismatch must never produce `ALLOW` or a promotion. A change that relaxes this needs an ADR in
   `docs/adr`.
2. **Keep the promotion boundary.** Only `services/promotion` writes clean storage, and only after
   re-verifying (bucket, key, version, SHA-256, size).
3. **Least privilege everywhere.** New database grants go in a new migration with a down section. New
   cloud permissions are bucket- or resource-scoped and appear in Terraform.
4. **No secrets in code, tests, Terraform outputs or logs.**
5. **Label emulator results.** Tests against LocalStack or fake-gcs-server must not be described as
   cloud verification.

## Workflow

```powershell
corepack pnpm install --frozen-lockfile
corepack pnpm format:check; corepack pnpm lint; corepack pnpm typecheck
corepack pnpm test                       # needs the Docker services
powershell -File scripts\release-verify.ps1   # the full CI-equivalent run with a report
```

- Add or update tests with every change; integration tests go under `tests/integration`, unit tests
  under `tests/unit`.
- Keep commits small and focused, with a message that says why.
- Update `CHANGELOG.md` under **Unreleased**.
- Architecture changes (new services, brokers, frameworks, a change in a cloud's role) need an ADR and
  maintainer approval before implementation.
