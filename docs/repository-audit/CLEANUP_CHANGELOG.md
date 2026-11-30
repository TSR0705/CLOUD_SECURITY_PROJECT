# Cleanup changelog

Changes made while preparing the repository for publication, on top of `cf14904`. Every move is a
git rename, so history follows the files. Nothing that is evidence, a migration, infrastructure code, a
test fixture, an ADR or a legal document was deleted.

## Moved

| From                                                  | To                                       | Why                                                                                                                           | References updated                                                       |
| ----------------------------------------------------- | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `FRONTEND  DESIGN IMAGES/` (12 PNG)                   | `docs/design/mockups/`                   | Root clutter; a folder name with two spaces; the images are design concepts and are now labelled so (`docs/design/README.md`) | `.dockerignore`                                                          |
| `PPT AND REPORT outputs/` (Review 2 `.pptx`, `.pdf`)  | `docs/academic/review-2/`                | Course deliverables, not product code                                                                                         | `.dockerignore`                                                          |
| `DOCUMENTS/` (roadmap, build plan, literature survey) | `docs/academic/planning/`                | Same                                                                                                                          | `.dockerignore`, `docs/decision-register.md`                             |
| `P23_FINAL_CLOSURE_REPORT.md`                         | `docs/audit/P23_FINAL_CLOSURE_REPORT.md` | Phase report belongs with the other audit documents                                                                           | Mentions in other documents are by file name and still resolve by search |

## Removed

| Path                                                                                                                                                                | Why it was safe                                                          |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `.gitkeep` in `infrastructure/aws`, `infrastructure/docker`, `infrastructure/gcp`, `scripts`, `tests/fixtures`, `tests/integration`, `tests/security`, `tests/unit` | These directories contain tracked files, so the placeholder does nothing |
| `infrastructure/local/.gitkeep`, `infrastructure/observability/.gitkeep` (the directories disappear with them)                                                      | Empty placeholder directories; a reference search found no use           |

Kept on purpose: `infrastructure/docker/init/data/sug-replica-local/.gitkeep`, which creates the
fake-gcs-server bucket directory used by tests and scripts.

## Edited

| File                                           | Change                                                                                                                                                  |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scripts/git-publish.ps1`                      | Removed the AWS account ID and personal e-mail fragments from the deny-list regex; they now load from the git-ignored `scripts/.publish-denylist.local` |
| `.gitignore`                                   | Added `scripts/.publish-denylist.local`                                                                                                                 |
| `docs/deployment/DEPLOYMENT_ARCHITECTURE.md`   | Status line said "not yet deployed" and linked a file that does not exist; now points to the Azure deployment and smoke test                            |
| `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md` | Rewritten / extended (see the diff)                                                                                                                     |

## Added

`docs/repository-audit/*`, `docs/architecture/SYSTEM_ARCHITECTURE.md`, `docs/security/*` (11 files),
`docs/api/*` (4), `docs/evidence/README.md`, `docs/evidence/test-results/unit-2026-11-30-sandbox.txt`,
`docs/evidence/limitations/KNOWN_LIMITATIONS.md`, `docs/README.md`, `docs/deployment/README.md`,
`docs/design/README.md`, `docs/academic/README.md`, `docs/launch/POSITIONING.md`,
`docs/screenshots/README.md` and 33 role screenshots in `docs/screenshots/roles/`,
`scripts/preflight.mjs`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `GOVERNANCE.md`, `CITATION.cff`,
`.github/dependabot.yml`, `.github/workflows/codeql.yml`, `.github/ISSUE_TEMPLATE/*` (3),
`.github/pull_request_template.md`.

## Deliberately not changed

| Item                                                                          | Reason                                                                                                                                                               |
| ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `chaos.ts`, `invariants.sql` at the root                                      | Used by `pnpm chaos`, `scripts/run-invariants.ts` (resolves the SQL file from the working directory) and integration tests that cannot be re-run in this environment |
| `docs/review2/_transfer/` (git bundle and diff)                               | Unreferenced transfer artifact; untracking it needs the owners' approval (audit L-08)                                                                                |
| `docs/track4/*`, `docs/track5/*`, `docs/release/*`, `docs/evidence/p14`–`p23` | Evidence; kept byte-for-byte                                                                                                                                         |
| Git history                                                                   | Not rewritten; the account ID remains in earlier commits (audit H-01)                                                                                                |
| Licence and repository visibility                                             | Owners' decision                                                                                                                                                     |
