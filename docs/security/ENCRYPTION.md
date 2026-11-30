# Encryption at rest

Files that pass the decision are encrypted by the promoter before they are written to clean storage.
Quarantine objects are **not** encrypted by SUG (on AWS the buckets use S3 server-side encryption;
in the single-VM beta, MinIO stores them on the VM disk).

## SUG1 envelope (`packages/crypto`)

| Offset | Size | Field                                                  |
| ------ | ---- | ------------------------------------------------------ |
| 0      | 4    | Magic `SUG1`                                           |
| 4      | 1    | Format version `1`                                     |
| 5      | 12   | Nonce (96 bits, random per file)                       |
| 17     | 2    | Wrapped-DEK length (uint16, big-endian)                |
| 19     | 40   | Data encryption key wrapped with RFC 3394 AES key wrap |
| 59     | 16   | GCM authentication tag                                 |
| 75     | …    | Ciphertext                                             |

- **Cipher:** AES-256-GCM, a fresh 256-bit data encryption key (DEK) for every file.
- **Associated data:** `SUG-AAD-V1` with the application ID, file ID, storage version ID and the
  plaintext SHA-256. The ciphertext only decrypts in the context of the file it was made for; moving an
  envelope to another file record fails authentication.
- **Download:** the API reads the clean object by version, unwraps the DEK, decrypts, checks the tag and
  the SHA-256 before sending bytes ("verify-before-release"). The live smoke test downloaded a promoted
  PDF and got byte-identical content.

Evidence: `docs/evidence/p19/crypto-matrix.txt`, `nonce-uniqueness.txt`, `test-vectors.json`,
unit tests in `tests/unit/crypto/` (83 tests in the 2026-11-30 run).

## What this does and does not give you

- It protects stored files against someone who can read the storage bucket but not the KEK.
- AES-GCM provides confidentiality and integrity of each file. It does **not** provide key management:
  protection is only as good as the protection of the KEK ([KEY_MANAGEMENT.md](KEY_MANAGEMENT.md)).
- Hashing (SHA-256) is used for identity and integrity checks, not for confidentiality. It is not
  encryption.
- Data in transit is protected by TLS at Caddy (Let's Encrypt) and between Vercel and the VM; traffic
  between containers on the VM's internal Docker networks is not encrypted.
