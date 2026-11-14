# SUG Review 2 — Live Demo Runbook (P0–P23)

**Length:** about 10 minutes of demo, after the 1–2 minute architecture introduction (slide 11).
**Where:** your laptop, project root, a standalone **PowerShell** window (not inside an IDE). Make the window large and raise the font size (Ctrl + scroll).

## What already existed vs. what was added for the demo

| Demo                  | Already in the repository                                                                                                                                                                                             | Added in `docs/review2/demo/`                                                                                                                |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| 1 — legitimate upload | Same flow as **Path 1** in `tests/integration/lifecycle.test.ts`, but only as an automated test with assertions (no readable output)                                                                                  | `sug-demo.mjs`: runs the same real code step by step and prints the HTTP requests and responses, the database rows and the stored ciphertext |
| 2 — EICAR             | EICAR assembled at runtime in `lifecycle.test.ts` (Path 2) and `p14-clamav.test.ts`                                                                                                                                   | Same script, Demo 2 section                                                                                                                  |
| 3 — exact artifact    | `tests/integration/promotion/p20-promotion.test.ts` (real LocalStack): version replaced, version deleted, hash mismatch, size mismatch; `tests/unit/decision-engine/property.test.ts` (identity tamper ⇒ never ALLOW) | Read-only identity inspection in `sug-demo.mjs` plus `demo-3-4-tests.ps1`, which runs those tests                                            |
| 4 — failure safety    | `tests/integration/chaos.test.ts`, `chaos.ts` (`pnpm chaos`), `p14-clamav.test.ts` (scan-07, scan-10), `invariants.sql` (`pnpm db:invariants`)                                                                        | `demo-3-4-tests.ps1` runs them in order with talking points                                                                                  |

`apps/demo-client` and `apps/dashboard` are empty placeholders in P23, so there is **no UI**. The demo is terminal-based.

**Things to say honestly when they come up**

- Tenants, API keys and the policy are created directly in the database by the demo harness, the same way the tests do it. P23 has no onboarding API.
- The **decision engine** and the **promotion service** are invoked by the harness. In P23 they are tested libraries with no long-running worker.
- The scanner step runs the real `ScannerWorker` class in-process. The `sug-scanner` container runs the same class, but is kept in standby so it doesn't race the demo for jobs.

---

## A. One-time rehearsal (do it the day before, and again on the morning of the review)

```powershell
cd C:\Users\ACER\Desktop\CLOUD_SECURITY_PROJECT
powershell -ExecutionPolicy Bypass -File docs\review2\demo\demo-prep.ps1
node docs\review2\demo\sug-demo.mjs all --no-pause
powershell -ExecutionPolicy Bypass -File docs\review2\demo\demo-3-4-tests.ps1 -Full
```

Check during rehearsal:

1. `sug-demo.mjs` ends with _"Demo harness finished"_. Demo 1 shows **ALLOW → PROMOTED**; Demo 2 shows **MALWARE_DETECTED → BLOCK**, with 0 promotion jobs and 0 clean objects.
2. `demo-3-4-tests.ps1`: P20 suite 12/12, property 2/2, chaos 5/5, clamd tests 2/2, invariants 16/16 with 0 violations.
3. If `yr` is not on PATH, the demo prints a yellow ⚑ and skips the in-process YARA check. That's fine, but know it in advance.
4. **Known open issue:** on 5 Nov, `p21-audit › audit-01` reported the local audit chain as INVALID. If `pnpm db:invariants` shows a non-zero INV-03x row, or the full suite fails only on audit-01, don't hide it: present it as the verifier correctly failing closed on a local chain that was damaged earlier. Fixing it needs a local reset (`docker compose down -v`), which **deletes local data**, so do that only if the team decides to, then re-run the prep script.
5. Take screenshots of the good rehearsal run. They are your fallback evidence (label them as _"rehearsal run, <date>"_).

## B. Before the review starts (≈10 minutes early)

```powershell
cd C:\Users\ACER\Desktop\CLOUD_SECURITY_PROJECT
powershell -ExecutionPolicy Bypass -File docs\review2\demo\demo-prep.ps1
```

Have open: this runbook, the deck (slide 11, architecture), Docker Desktop → Containers → `docker`, and the PowerShell window.

---

## C. The demo — timings and talk track

### Demo 0 — Stack health (≈1 min) · `node docs\review2\demo\sug-demo.mjs all`

Show the Docker Desktop containers first, then the script's **0.1–0.3** output.

- **Point at:** PostgreSQL with 14 migrations, versioned S3 buckets, ClamAV `VERSION`, `/healthz` and `/readyz` both 200, two tenants created.
- **Say:** _"These are the real gateway components running locally on Docker Compose. Cloud deployment is the next track, P24 onwards."_

### Demo 1 — Legitimate PDF (≈3 min) · same run, press Enter between steps

| Step              | Point at                                                                                                                                  | Say                                                                                                                                                                              |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| a. session        | `sessionId`, `quarantineKey`, `policy.id`, `precheck.allowed`, `expiresInSeconds: 600`                                                    | "The session is pinned to this tenant's policy; the token is single-use and expires in 10 minutes."                                                                              |
| b. PUT bytes      | HTTP **202**, `status: QUARANTINED`, `identity` (bucket, key, **versionId**, **sha256**, size); the two SHA-256 lines match               | **"The upload endpoint does not decide that the file is safe. It accepts the bytes into quarantine, and the security pipeline decides whether those bytes can become trusted."** |
| c. status         | `status: UPLOADED`, `fileStatus: QUARANTINED`                                                                                             | "Accepted is not the same as approved."                                                                                                                                          |
| d. scan           | findings table: clamav, yara, pdf, polyglot, embedded signature are all PASS; the _"every finding is bound to version … sha256 …"_ line   | "Every finding records exactly which version and hash it scanned."                                                                                                               |
| e–f. decision     | **ALLOW · R7 · risk 0**, rule trace R1…R7, decision API with `boundStorageVersionId` / `boundSha256` / `boundSize`                        | "Deterministic: the same evidence always gives the same answer. The decision is bound to the exact artifact."                                                                    |
| g. promotion      | `bound …` lines, **PROMOTED**, clean key `objects/<app>/<file>`, ciphertext SHA-256                                                       | "The promoter fetched that exact version again, re-hashed it, then encrypted it."                                                                                                |
| h. trusted record | `cloud_objects (clean)`, `AES-256-GCM / local:default`, first bytes **`SUG1`**, "does not contain the plaintext"; `files.status PROMOTED` | "Trusted storage only ever holds ciphertext, bound to the artifact identity."                                                                                                    |
| i. download       | owner **200** with matching hash; tenant B **403**                                                                                        | "Decryption is verified before release, and tenants are isolated."                                                                                                               |

### Demo 2 — EICAR (≈2 min)

Say first: _"EICAR is the harmless industry-standard antivirus test string, not malware. We assemble it at runtime."_

- **d.** `scanner.clamav FAIL MALWARE_DETECTED CRITICAL` and the evidence line with `"signature":"Eicar-Test-Signature"`.
- **e.** **BLOCK · R3 · risk 100**, rule trace `R3: TRIGGERED (MALWARE_DETECTED)`.
- **g.** ✔ promotion jobs **0**, ✔ clean objects **0**, `files.status BLOCKED`, download → **HTTP 400** _not promoted_.
- **Say:** _"A scanner finding alone proves nothing. The gateway enforces it: no promotion job, no clean object, and the download is refused."_

### Demo 3 — Exact-artifact verification (≈2.5 min)

1. The script's **3.1–3.2** output: one table showing the same version_id, size and SHA-256 at upload, in the findings and in the decision, then an independent re-fetch and re-hash that matches.
2. Explain the scenario **before** running anything: _scanner approves version A → the object at the same key is replaced → the promoter must not publish the replacement._
3. Run `powershell -ExecutionPolicy Bypass -File docs\review2\demo\demo-3-4-tests.ps1` and press Enter for blocks **3a** and **3b**.

What the tests prove, and how SUG behaves:

| Check                                              | SUG behaviour (from the code and tests)                                                                                       | Test                               |
| -------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- |
| Same version, hash and size                        | Promoted (if the decision is an un-superseded ALLOW)                                                                          | p20 `toctou-01`                    |
| A newer version uploaded at the same key           | The promoter still fetches **only the bound version_id** and publishes the approved bytes; the replacement is never published | p20 `toctou-02` (first test)       |
| Bound version deleted or missing                   | Promotion aborted, file → ERROR, no clean write                                                                               | p20 `toctou-02` (second test)      |
| Different SHA-256                                  | **HASH_MISMATCH**, file BLOCKED, `PROMOTION_REJECTED` audit, no clean write                                                   | p20 `toctou-03`                    |
| Different size                                     | **SIZE_MISMATCH**, no clean write                                                                                             | p20 `toctou-04`                    |
| Finding produced for another version / hash / size | Decision can never be ALLOW (R1)                                                                                              | property test (1,000 random cases) |
| Required scan evidence missing or errored          | Decision ERROR, never ALLOW (R2)                                                                                              | property test (10,000 cases)       |

Wording to use precisely: a different version_id does not "reject" the upload. SUG simply never reads the _current_ object; it reads only the version the decision is bound to. **Say:** _"A hash is only useful if it is compared at the right moment. Ours is re-computed by the promotion service just before encryption."_

Don't edit data by hand during the demo. The tests perform the substitution in their own isolated fixtures.

### Demo 4 — Failure safety (≈2.5 min) · continue `demo-3-4-tests.ps1` blocks 4a–4c

State the expected property first, then show the result:

| Scenario                                  | Property                                | What the test really does                                                                                                |
| ----------------------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Scanner worker crash (chaos 1)            | Job is not lost or double-processed     | Worker claims a job and "dies" (lease expired); the reaper re-queues it; a healthy worker completes it on attempt 2      |
| Database interruption (chaos 2)           | No partial state, no unauthorised write | Inserts a session and a file inside a transaction, then rolls back; checks no orphan rows; invariants hold               |
| Client abort / truncated upload (chaos 3) | Partial uploads are never trusted       | Declares 150 bytes, sends 20 → **HTTP 400**; no clean object                                                             |
| Duplicate job claims (chaos 4)            | No duplicate processing                 | 20 workers race for one job → exactly 1 claims it (`SKIP LOCKED`)                                                        |
| Concurrent tenants (chaos 5)              | Isolation under load                    | **100** concurrent uploads across 2 tenants in `chaos.test.ts`; cross-tenant access denied                               |
| Scanner unavailable (4b)                  | Never treated as clean                  | Simulated clamd connection drop and an unreachable port → **ERROR**, not CLEAN; R2 turns ERROR into a non-ALLOW decision |
| Whole database (4c)                       | Global invariants                       | 16 SQL checks, expected **0 violations**                                                                                 |

Optional (only if time allows and it passed in rehearsal): `corepack pnpm chaos`, the CLI harness with the **1,000-upload** run, ~10 s. Present the throughput as _"one local run, not a benchmark"_.

Close with the overall test summary: either `demo-3-4-tests.ps1 -Full` (≈90 s, run while you answer a question) or the rehearsal screenshot, labelled with its date.

---

## D. Fallbacks

| Problem                                                 | Do this                                                                                                                                                                           |
| ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ClamAV not healthy yet (it can take ~1 min after start) | Wait for `docker compose ps` to show _healthy_, then re-run. Otherwise show `screenshots\07-laptop-vitest-partial.png` (EICAR detected on 5 Nov) and say it is captured evidence. |
| Port 3000 busy                                          | The script picks a free port automatically.                                                                                                                                       |
| A step fails live                                       | Say what failed, then show the rehearsal screenshot of that step and label it. Never re-describe a failure as a pass.                                                             |
| Scanner container steals a job                          | The script still waits for the job and says _"processed by another worker"_. This is harmless.                                                                                    |

## E. Accuracy notes for questions

- `scan_results.engine_version` for ClamAV is a constant `'1.4.6'` written by the worker (`services/scanner/src/worker.ts`). The live daemon version is what Demo 0 prints from clamd `VERSION`.
- In `chaos.ts` (the CLI harness, not the vitest suite), Scenario 2 inserts columns that don't exist (`user_token_sub`, `filename`, `declared_mime`), so the transaction fails at its first INSERT and rolls back. It still passes, but it doesn't really exercise the interruption. The vitest `chaos.test.ts` Scenario 2 does it correctly. Show the vitest version, and flag the CLI one as a known test defect if asked.
- The demo creates small demo tenants and files in your local database (like the tests do). It also marks any stale queued scan jobs left by earlier test runs as finished (the same drain `lifecycle.test.ts` performs), and it says so on screen.

**Likely questions**

- _Why re-hash at promotion if you hashed at upload?_ Storage can change between scan and promotion. We trust only bytes that we re-fetch by version and re-hash.
- _Can the scanner publish a file?_ No. Its database role has no grants on decisions, files or clean objects (migration 014). Only the promotion role writes clean storage.
- _Does ClamAV catch everything?_ No, it's signature-based. That's why decisions are layered and fail closed, and why unknown threats are listed as a limitation.
- _Is this on AWS?_ Not yet. It runs on LocalStack locally. Real S3 and IAM are P24–P25.
