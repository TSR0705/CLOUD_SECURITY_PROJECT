# Live smoke test — 30 Nov 2026

Run with `infrastructure/deploy/smoke-test.sh` on the Azure VM (via `az vm run-command`), against the
public frontend `https://sug-dashboard.vercel.app`, so every request went browser-side URL → Vercel
proxy → Caddy (Let's Encrypt) → API on Azure. Two new customer accounts were created with random
passwords generated on the VM and never displayed: `priya.sharma.46d9c7@example.com` (Sharma Health
Clinic) and `arjun.mehta.46d9c7@example.com` (Mehta Logistics). Both organisations are marked "smoke
test" and can be suspended from the owner console.

| #   | Check                                                   | Observed result                                                                                         |
| --- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| 1   | Customer registration through Vercel                    | OK (access token issued)                                                                                |
| 2   | `GET /console/me`                                       | name "Priya Sharma", 1 organisation                                                                     |
| 3   | Create project "Patient Documents" (preset `documents`) | OK                                                                                                      |
| 4   | Create API key (scopes upload, read)                    | OK, format `sug_<8 hex>_<64 hex>`, `Cache-Control: no-store`                                            |
| 5a  | Upload clean PDF                                        | PROMOTED in ~10 s; decision ALLOW / ALL_CHECKS_PASSED; stored clean, AES-256-GCM                        |
| 5b  | Download it with the API key                            | HTTP 200, byte-identical (SHA-256 match), `Content-Disposition: attachment`, `nosniff`                  |
| 5c  | Upload EICAR test string as `.txt`                      | BLOCKED in ~10 s; decision BLOCK / MALWARE_DETECTED; finding `clamav:MALWARE_DETECTED`; not stored      |
| 5d  | Download the blocked file                               | HTTP 400 (refused)                                                                                      |
| 5e  | Plain text named `invoice.pdf`                          | IN_REVIEW; decision QUARANTINE / MAGIC_EXTENSION_MISMATCH (+ `qpdf-fallback:PDF_MALFORMED`); not stored |
| 5f  | `setup.exe`                                             | Session refused, HTTP 400 "Extension '.exe' is explicitly blocked by policy"                            |
| 6   | Second organisation reads Priya's file / project        | 404 / 404 (tenant isolation)                                                                            |
| 7   | Usage endpoint                                          | files by status: PROMOTED 1, BLOCKED 1, IN_REVIEW 1                                                     |
| 8   | Upload session with no key / with an invalid key        | 401 / 401                                                                                               |

Also checked from a browser on the same day: backend `/readyz` `{"status":"ready"}` and `/healthz` 200
over a valid Let's Encrypt certificate with HSTS; frontend `/api/health` 200; unauthenticated console,
operator and dashboard routes 401.

Not covered by this run: the operator/owner console (no platform-owner account has been created on the
VM yet), the idle auto-stop actually firing, and files larger than 4.5 MB through the Vercel proxy
(Vercel Hobby request-body limit).
