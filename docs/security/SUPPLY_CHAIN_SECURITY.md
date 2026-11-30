# Supply-chain security

## JavaScript dependencies

- One lockfile (`pnpm-lock.yaml`), installed with `--frozen-lockfile` in CI and in the release script.
  The package manager version is pinned (`"packageManager": "pnpm@12.5.1"`).
- Install scripts are blocked except for `argon2`, which needs its native build (`allowBuilds` in
  `pnpm-workspace.yaml`).
- Known-vulnerable transitive versions are forced up through `overrides` in `pnpm-workspace.yaml`.
- `pnpm audit --prod --audit-level=high` runs in CI and in `scripts/release-verify.ps1`. Result on
  2026-11-30: no known vulnerabilities.
- `.github/dependabot.yml` opens weekly update pull requests for npm and GitHub Actions.

## Container images

| Image                                                | Pinning                                                                      | Note                                                                                                                                                             |
| ---------------------------------------------------- | ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `node:24-bookworm-slim` (API, workers, scanner base) | tag                                                                          |                                                                                                                                                                  |
| `clamav/clamav:1.4.6`                                | exact version tag                                                            | official image                                                                                                                                                   |
| `postgres:18-alpine`                                 | major-version tag                                                            | official image                                                                                                                                                   |
| `caddy:2.10-alpine`                                  | minor-version tag                                                            | official image                                                                                                                                                   |
| `pgsty/minio`, `pgsty/mc`                            | version tag **and** `@sha256` digest (`infrastructure/deploy/install.sh`)    | third-party build. The official `minio/minio` image could not be pulled when the beta was deployed and MinIO stopped publishing community images in October 2025 |
| YARA-X `yr` binary                                   | release download verified against a SHA-256 in `services/scanner/Dockerfile` |                                                                                                                                                                  |

Tags other than digests can move. Pinning the remaining images by digest, and scanning built images
(for example with Trivy), are open follow-ups.

## CI pipeline (`.github/workflows/ci.yml`)

Terraform `fmt` and `validate`; dependency audit; Prettier; ESLint; TypeScript; YARA-X rule gate;
build; OpenAPI drift check; PostgreSQL, LocalStack, fake-gcs-server and ClamAV service containers;
migrations; the full test suite; gitleaks secret scanning. The workflow sets an explicit
`permissions:` block. `.github/workflows/codeql.yml` adds CodeQL analysis of the TypeScript code.

Third-party actions are referenced by version tag (`@v4`, `@v3`, `@v2`), not by commit SHA. Dependabot
keeps them current; replacing tags with SHAs is an open follow-up.

## Secrets

`.gitignore` excludes `.env*` (except `.env.example`), `secrets/`, `*.pem`, `*.key`, Terraform state
and `terraform.tfvars`. gitleaks runs on every push and pull request. A full-history scan on
2026-11-30 found no credentials; it did find the AWS account ID in `scripts/git-publish.ps1`, which has
been removed from the current tree but remains in earlier commits
([REPOSITORY_AUDIT.md](../repository-audit/REPOSITORY_AUDIT.md), H-01).
