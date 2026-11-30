# File validation

Validation runs twice: a cheap **pre-check** when the upload session is created (declared name, size
and MIME type against the policy), and the full **content checks** in the scanner on the stored bytes.
The declared values are never trusted for the decision.

## Content checks (scanner)

| Check ID                 | What it does                                                                                                                                                            | Code                                       |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| `filename.safe`          | Flags control characters, path separators and traversal, reserved Windows device names, names over 1,024 raw / 255 normalised characters                                | `packages/security-engine/src/filename.ts` |
| `extension.allowed`      | Extension against the policy allow/deny lists; double extensions such as `invoice.pdf.exe`                                                                              | `extension.ts`, `double-extension.ts`      |
| `magic.detect`           | Identifies the real type from the first bytes (built-in table plus libmagic)                                                                                            | `magic.ts`, `libmagic.ts`, `type-map.ts`   |
| `type.consistency`       | Extension, declared MIME and detected type must agree (`MAGIC_EXTENSION_MISMATCH`)                                                                                      | `consistency.ts`, `mime.ts`                |
| `size.limit`             | Actual stored size against the policy limit                                                                                                                             | `size.ts`                                  |
| PDF                      | Normalises with `qpdf`, then looks for `/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFiles`, `/SubmitForm`, `/XFA`, `/OpenAction`, `/RichMedia`; encrypted PDFs per policy | `format/pdf.ts`                            |
| OOXML (DOCX, XLSX, PPTX) | VBA projects and macro-enabled content types; external relationships (remote templates)                                                                                 | `format/ooxml.ts`                          |
| Images (PNG, JPEG, GIF)  | Data after the format's end marker (PNG `IEND`, JPEG `EOI`, GIF trailer)                                                                                                | `format/image-trailing.ts`                 |
| `polyglot.basic`         | A file that starts as GIF, JPEG or PDF but also carries a ZIP end-of-central-directory record                                                                           | `format/polyglot.ts`                       |

Evidence: `docs/evidence/p17/*`; live example: a text file named `invoice.pdf` was held for review with
`MAGIC_EXTENSION_MISMATCH` ([LIVE_SMOKE_TEST.md](../deployment/LIVE_SMOKE_TEST.md)).

## Limits — read before relying on this

- **Polyglot detection is narrow.** It finds ZIP-trailer polyglots (three cases detected in
  `docs/evidence/p17/polyglot-matrix.txt`). The fourth case in that matrix, a payload hidden without
  a ZIP trailer, is a **documented miss**. Other polyglot families (for example PDF/HTML or
  JPEG/JavaScript) are not specifically detected.
- **PDF checks are keyword-based** after normalisation. They flag active-content features; they do not
  prove a PDF is harmless.
- **No content disarm and reconstruction.** Files are accepted or refused as uploaded; nothing is
  rewritten to remove active content.
- If no detector can identify the type, the result is `TYPE_UNDETERMINED`, which the decision engine treats as a detector disagreement (R4): QUARANTINE or BLOCK, unless a policy sets `disagreementAction: FLAG`.
- The policy field `image.maxPixels` exists in the schema, but no check enforces it yet.
