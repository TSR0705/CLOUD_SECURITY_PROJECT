# Evidence index

Every claim in the README and the security documents should be traceable to a file listed here. The
files are kept as they were produced; they are not edited afterwards. Dates matter: a result describes
the commit and environment it ran on, not the current state.

How to read the labels:

- **Real cloud**: ran against real AWS or Azure resources.
- **Local stack**: ran against Docker containers on a developer machine (PostgreSQL, ClamAV, and
  LocalStack or fake-gcs-server as storage **emulators**).
- **Unit**: in-process, no services.

## Test results

| File | What | Environment | Date |
| ---- | ---- | ----------- | ---- |
| [release/verification-2026-11-30_1445.txt](../release/verification-2026-11-30_1445.txt) | Full release verification: 15/15 stages; 1,181 passed, 8 skipped (real-GCS tests) | Local stack, Node 24.14.0 | 30 Nov 2026 |
| [test-results/unit-2026-11-30-sandbox.txt](test-results/unit-2026-11-30-sandbox.txt) | 854/854 unit tests after `pnpm build`; the 10 failures before building, explained | Unit, Linux, Node 22 | 30 Nov 2026 |
| [p23/regression-summary.md](p23/regression-summary.md) | Regression run at phase P23 | Local stack | Oct 2026 |
| [../review2/evidence-logs](../review2/evidence-logs) | Logs behind the Review 2 deck | Local stack | Nov 2026 |

## Security tests

| Area | Files |
| ---- | ----- |
| ClamAV: EICAR, benign, daemon killed mid-scan, size limit, unreachable | [p14](p14) |
| YARA-X: match, multiple matches, invalid rule build gate, error handling, benign corpus | [p15](p15) |
| Archives: bombs, traversal, memory | [p16](p16) |
| Format checks: PDF active content, OOXML macros, image trailing data, polyglot matrix | [p17](p17) |
| Decision engine: R1–R7 matrix, 10,000-case property test, branch coverage (decision engine only) | [p18](p18) |
| Crypto: test vectors, nonce uniqueness, envelope matrix | [p19](p19) |
| TOCTOU and hash mismatch on promotion | [p20](p20) |
| Tenant isolation and cross-tenant attacks | [p23](p23) |

## Architecture and privilege separation

| Files | What |
| ----- | ---- |
| [p22/service-matrix.md](p22/service-matrix.md), [p22/network-segmentation.md](p22/network-segmentation.md), [p22/scanner-hardening.txt](p22/scanner-hardening.txt) | Which service can reach and write what |
| [../architecture/SYSTEM_ARCHITECTURE.md](../architecture/SYSTEM_ARCHITECTURE.md) | Diagrams derived from the code |

## Cloud verification

| File | What | Label |
| ---- | ---- | ----- |
| [../track4/p25-verify.txt](../track4/p25-verify.txt) | 19 IAM allow/deny checks with per-service roles, ap-southeast-2 | Real cloud (AWS), 18 Nov 2026 |
| [../track4/aws-e2e-results.txt](../track4/aws-e2e-results.txt) | Demo attack kit through the pipeline on real S3 | Real cloud (AWS) |
| [../deployment/LIVE_SMOKE_TEST.md](../deployment/LIVE_SMOKE_TEST.md) | Sign-up, key, clean PDF, EICAR, fake PDF, `.exe`, cross-tenant, bad keys through Vercel → Azure | Real cloud (Azure + Vercel), 30 Nov 2026 |
| `tests/integration/storage/gcs-provider.test.ts`, `tests/integration/replication/p27-replication.test.ts` (results inside the release verification) | GCS replica | **Emulator only** (fake-gcs-server) |

## Integrity

| Files | What |
| ----- | ---- |
| [p21](p21) | Audit hash chain, tampering detected, checkpoint signatures |
| [p20](p20) | Exact-version re-hash before promotion |

## Performance

There is **no reproducible benchmark**. What exists:

| File | What | Caveat |
| ---- | ---- | ------ |
| [p16/arc-02-performance.txt](p16/arc-02-performance.txt) | Time and memory to reject two archive bombs | Single runs on one machine |
| [p23/chaos-run-summary.md](p23/chaos-run-summary.md), [../audit/P23_FINAL_CLOSURE_REPORT.md](../audit/P23_FINAL_CLOSURE_REPORT.md) | 1,000 parallel uploads: 167.2 and 178.8 uploads/s | Ingestion only (no scanning), LocalStack, one laptop, not re-run; the two documents disagree |

## Limitations

[limitations/KNOWN_LIMITATIONS.md](limitations/KNOWN_LIMITATIONS.md) lists what is not implemented or not
verified, in one place.

## Reproducing

- Everything CI runs, with a written report: `powershell -File scripts\release-verify.ps1` (writes
  `docs/release/verification-<date>.txt`).
- Unit tests only: `corepack pnpm build` then `npx vitest run tests/unit apps packages services`.
- Real AWS checks: `scripts\aws-p25-verify.ps1` (needs the Terraform stack in `infrastructure/aws`).
- Live deployment: `sudo bash infrastructure/deploy/smoke-test.sh <base-url>` on the VM.
