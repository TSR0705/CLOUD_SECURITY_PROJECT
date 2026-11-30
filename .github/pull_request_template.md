## What and why

<!-- What does this change do, and why is it needed? Link the issue if there is one. -->

## Security checklist

- [ ] No path to `ALLOW` or promotion on a scanner error, timeout, unknown type, missing version or hash mismatch
- [ ] Only `services/promotion` writes clean storage, after re-verifying the exact version
- [ ] New database or cloud permissions are least-privilege and live in a migration / Terraform
- [ ] No secrets, account IDs or personal data in code, tests, logs or docs
- [ ] Emulator results are labelled as emulator results

## Checks

- [ ] `corepack pnpm format:check`, `lint`, `typecheck`
- [ ] Tests added or updated; `corepack pnpm build` then the relevant test suites pass
- [ ] `CHANGELOG.md` updated under **Unreleased**
- [ ] ADR added for architecture or security-model changes
