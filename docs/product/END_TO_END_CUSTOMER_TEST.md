# End-to-end customer and owner test (browser)

- **Tool:** `scripts/e2e-customer-journey.mjs` (Playwright, Chromium), run against the running Next.js
  dashboard and the API.
- **Where:** the sandbox (Linux), at `http://localhost:3000`, on 2026-11-30. It has **not** been run on the
  laptop yet.
- **Result:** **20 / 20 steps passed** (`screenshots/journey-results.json`).

The browser did all account, project, policy, key, team and file-inspection steps. The uploads themselves
went through the public HTTP API, using the key created in the browser, because that is how a customer's
server integrates. API keys are masked before each screenshot.

| Step  | What happened                                                                                                            | Result | Screenshot             |
| ----- | ------------------------------------------------------------------------------------------------------------------------ | ------ | ---------------------- |
| J1    | Visitor opens `/` and is sent to the public product page                                                                 | PASS   | 01-landing             |
| J2    | Signs up (name, e-mail, organization, password) and lands in the console with the onboarding checklist                   | PASS   | 02-console-onboarding  |
| J3    | Creates project "Invoice intake" with the Documents policy preset; reads quick start and policy                          | PASS   | 03, 04                 |
| J4–J5 | Creates an API key; it is shown once, and the list shows only the prefix                                                 | PASS   | 05 (masked)            |
| J6    | Clean PDF and the EICAR test file are accepted into quarantine (HTTP 202)                                                | PASS   | —                      |
| J7    | `setup.exe` is refused before any byte is sent: `Extension '.exe' is explicitly blocked by policy`                       | PASS   | —                      |
| J8    | Clean PDF → **PROMOTED**                                                                                                 | PASS   | 06-files-list          |
| J9    | EICAR → **BLOCKED** (`MALWARE_DETECTED`, ClamAV)                                                                         | PASS   | 07-file-detail-blocked |
| J10   | Harmless text renamed `statement.pdf` and declared `application/pdf` → **IN_REVIEW**, not promoted (magic-byte mismatch) | PASS   | —                      |
| J11   | File detail explains the block and lists all checks                                                                      | PASS   | 07                     |
| J12   | Approved file downloads byte-identical (decrypted by SUG)                                                                | PASS   | —                      |
| J13   | Blocked file download refused (HTTP 400)                                                                                 | PASS   | —                      |
| T1    | Customer B opens A's project URL → "Project not found"                                                                   | PASS   | 09-cross-tenant-denied |
| T2    | Customer B opens A's file URL → "File not found"                                                                         | PASS   | —                      |
| J14   | A adds B to the organisation as a developer                                                                              | PASS   | 10-team                |
| J15   | After sign-out, `/console` sends the user back to sign-in                                                                | PASS   | —                      |
| O1    | Owner (staff admin) opens `/admin`; live metrics, workers, queues, block reasons                                         | PASS   | 11-owner-overview      |
| O2    | Owner opens A's organisation (the view is recorded in the audit log)                                                     | PASS   | 12                     |
| O3    | Owner lists all customer accounts                                                                                        | PASS   | 13                     |

## Notes and limits of this evidence

- **ClamAV:** the sandbox ClamAV had only the EICAR test signature, not the full ClamAV database. On the
  laptop the scanner container uses the full database.
- **Scan results are the real ones.** Scanner, decision and promotion workers ran unchanged. YARA-X used
  the project rules.
- **Wrong test file at first.** An earlier run used `notes.txt` as the "harmless" disguised file. That file
  deliberately contains a project YARA test pattern, so it was (correctly) blocked as malware. The journey
  now uses a genuinely harmless text file.
- **Re-running:** with the stack running, run
  `SUG_WEB=http://localhost:3000 SUG_OWNER_EMAIL=... SUG_OWNER_PASSWORD_FILE=... SUG_SAMPLES=... node scripts/e2e-customer-journey.mjs`.
  Use `localhost`, not `127.0.0.1`: Next.js development mode blocks its dev resources for other origins.
