# Final repository quality report

| Item        | Value                                                                                                                                                                   |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Date        | 2026-11-30                                                                                                                                                              |
| Base commit | `cf14904` (current `main` and `frontend` on GitHub)                                                                                                                     |
| Change set  | 117 paths against `cf14904`: 72 added (incl. 33 screenshots), 8 edited, 8 made executable, 19 renamed, 10 removed (`.gitkeep` only); 2,027 text lines added, 88 removed |
| State       | **Not committed, not pushed.** Waiting for the owners' review                                                                                                           |

## Verdict

**Ready for owner review. Not yet ready to call "published"**, because two required checks could not
run in the preparation environment and two decisions belong to the owners:

1. The integration, security and end-to-end suites must pass on this exact tree
   (`scripts\release-verify.ps1` on the laptop, or GitHub Actions after the push).
2. The CodeQL and Dependabot configuration only take effect on GitHub; their first runs have not
   happened.
3. Licence (H-02) and the account ID in history (H-01) need a decision.

Integration failures seen in the partial environment, none caused by this change: seven in
`p14-clamav.test.ts` (they expect the official ClamAV 1.4.6 container, its signature names and
`docker kill`), and one in `p20-promotion.test.ts` that only fails when `SECRETS_DIR` points at real
secrets (12/12 pass without it).

## Quality gate

| Check                                                                     | Result                                                                                     | How it was checked                                                                                                                                                                                       |
| ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Secrets in the new and changed files                                      | PASS                                                                                       | Pattern scan (AWS keys, private keys, `sug_` API keys, the account ID, personal e-mail fragments) over every new or modified file; the only hit is the AWS documentation example key quoted in the audit |
| Account ID removed from the current tree                                  | PASS                                                                                       | `git grep` for the account ID finds no tracked file in the working tree                                                                                                                                  |
| Formatting                                                                | PASS                                                                                       | `corepack pnpm format:check`                                                                                                                                                                             |
| Lint                                                                      | PASS                                                                                       | `corepack pnpm lint`                                                                                                                                                                                     |
| Type check                                                                | PASS                                                                                       | `corepack pnpm typecheck`                                                                                                                                                                                |
| Unit tests                                                                | PASS, 855/855                                                                              | `npx vitest run tests/unit apps packages services` after `pnpm build`, Node 22.23.4 (includes the new M-11 decision test)                                                                                |
| Dashboard production build                                                | PASS (earlier today, before the docs-only changes)                                         | `next build`                                                                                                                                                                                             |
| Dependency audit                                                          | PASS, 0 known vulnerabilities                                                              | `pnpm audit --prod`                                                                                                                                                                                      |
| Relative links in new and changed Markdown                                | PASS, 0 broken                                                                             | script over 34 files                                                                                                                                                                                     |
| Mermaid diagrams                                                          | PASS, 5/5 render                                                                           | `mmdc`                                                                                                                                                                                                   |
| YAML (workflows, templates, Dependabot, CITATION)                         | PASS                                                                                       | parsed with PyYAML                                                                                                                                                                                       |
| `scripts/preflight.mjs`                                                   | PASS (exit 0; Node 22 and missing Docker reported as warnings)                             | executed                                                                                                                                                                                                 |
| Integration tests (api, scanner, decision, promotion)                     | 185/193 passed in a partial local environment; the 8 failures are environmental, see below | PostgreSQL 16 with a `uuidv7()` shim, `moto` S3, local `clamd` 1.5.4 with the EICAR signature only                                                                                                       |
| New regression tests for M-11 and M-12                                    | PASS, and FAIL on the old code                                                             | `p16-archive.test.ts`, `p31-dashboard.test.ts`, run with the fix and with the fix reverted                                                                                                               |
| Security, end-to-end and GCS suites; full integration run on the CI stack | **NOT RUN**                                                                                | need the Docker images (PostgreSQL 18, LocalStack, ClamAV 1.4.6, fake-gcs-server)                                                                                                                        |
| CodeQL, Dependabot                                                        | **NOT RUN**                                                                                | run on GitHub only                                                                                                                                                                                       |

## Accuracy review

Every capability claim in the new README and docs was checked against code before it was written.
Corrections made during that review, so the documents now say:

- File statuses are those of the `file_status` database type (`ERROR`, not `FAILED`/`REJECTED`).
- The SDK's `getFileMetadata()` calls a route that does not exist (documented, not hidden).
- `image.maxPixels` is in the policy schema but not enforced.
- Archive content inspection covers ZIP/OOXML, not TAR/GZIP.
- An undetermined file type is a detector disagreement (R4), which a policy can set to "flag".
- Audit checkpoints are created on request, not on a schedule.
- The key reference for rotation is stored with the clean-object record, not in the envelope.
- The design images in the repository are mock-ups, not screenshots.
- Performance figures from earlier runs are ingestion-only, unreproduced and inconsistent, so none is
  claimed.

Nothing in the documentation claims KMS integration, real Google Cloud verification, comprehensive
malware detection, a repository-wide coverage figure, users, stars or certifications.

## Screenshots

`docs/screenshots/` holds 33 screenshots, one set per role (admin, analyst, auditor; customer owner,
developer, viewer), captured on 30 Nov 2026 from this code running locally with real data produced by
the pipeline. Storage was the `moto` S3 emulator and ClamAV had only the EICAR test signature; the
gallery page says so. The earlier console preview images, which used mocked API responses, were **not**
added. An earlier capture exposed two defects, M-11 (Documents preset blocked DOCX/XLSX) and M-12
(customer accounts in the staff user list). Both are fixed with tests, and the screenshots were
re-captured from a fresh run with the fixed code.

## Open follow-ups (recommended, not done)

| Priority | Item                                                                                |
| -------- | ----------------------------------------------------------------------------------- |
| High     | Run `scripts\release-verify.ps1` on this tree; push only if it passes               |
| High     | Decide the licence; decide whether to accept the account ID in history              |
| Medium   | Fix `SugClient.getFileMetadata()` (or remove it) with a test against the real route |
| Medium   | Add `summary` and `security` to route schemas; set OpenAPI `info.version`           |
| Medium   | Pin GitHub Actions and remaining images by SHA/digest; add image scanning           |
| Medium   | Write the YARA manifest to `dist/` so builds stop dirtying the tree                 |
| Low      | Untrack `docs/review2/_transfer/` (approval needed)                                 |
| Low      | Capture real screenshots of the restyled console                                    |
| Low      | Bump `package.json` and OpenAPI versions in the release commit                      |
