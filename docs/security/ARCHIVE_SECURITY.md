# Archive security

## Scope

Content inspection is implemented for **ZIP** and ZIP-based Office files (DOCX, XLSX, PPTX). TAR and
GZIP are recognised as types (`packages/security-engine/src/type-map.ts`) but their contents are
**not** inspected. Whether the `archives-strict` preset, which lists `.tar` and `.gz`, then fails
closed through its required archive checks was not verified for this document; treat TAR/GZIP
uploads as uninspected.

## Two-phase inspection

1. **Structural (no decompression)** — `archive/structural.ts` reads the central directory and checks
   declared sizes, compression ratio, entry count, absolute paths, `..` traversal, UNC paths and
   reserved device names.
2. **Streaming decompression** — `archive/streaming.ts` decompresses inside a worker thread
   (`archive/worker.ts`) and stops as soon as any budget is exceeded, so a lying central directory
   cannot make the process expand the whole bomb.

## Default budget (`DEFAULT_ARCHIVE_BUDGET`)

| Limit             | Default | `archives-strict` preset |
| ----------------- | ------- | ------------------------ |
| Compressed size   | 50 MB   | 50 MB                    |
| Uncompressed size | 100 MB  | 100 MB                   |
| Entries           | 1,000   | 100                      |
| Nesting depth     | 3       | 2                        |
| Compression ratio | 100 : 1 | 20 : 1                   |
| Extraction time   | 10 s    | 10 s                     |
| Worker memory     | 256 MB  | 256 MB                   |

The `documents` and `images-only` presets set `archiveAllowed: false`; any archive is then R3 → BLOCK.

## Evidence

`docs/evidence/p16/arc-02-performance.txt` measures both paths on one machine: a 1,151-byte archive
declaring 1 GB (≈ 936,130 : 1) was stopped in the structural phase in about 48 ms without
decompressing anything. These are single measurements, not a benchmark.

## Known caveat for contributors

The worker is loaded from `dist/archive/worker.js`. Running the unit tests before `pnpm build`
makes the inspector fail closed with `ERROR` and 10 archive tests fail. Build first.
