# Authentication and access control

## Four kinds of caller

| Caller                       | Credential                                                              | Verification                                                                                               | Lifetime                                                                                                                                                                              |
| ---------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Client application           | API key `sug_<8-hex prefix>_<64-hex secret>` in `Authorization: Bearer` | Lookup by prefix, then constant-time comparison of HMAC-SHA-256(secret, pepper) (`services/api/src/auth/`) | Until revoked or expired; rotation supported in the console                                                                                                                           |
| Upload request               | Upload token returned with the session                                  | EdDSA JWT, `iss sug-api`, `aud sug-upload`, bound to the session ID, unique `jti`, single use              | 10 minutes                                                                                                                                                                            |
| Customer (developer console) | E-mail and password                                                     | Argon2id (64 MiB, t=3, p=4); temporary lock after repeated failures                                        | Access JWT 15 minutes (`aud sug-console`); refresh cookie `sug_console_refresh` (httpOnly, SameSite=Strict, path `/api/v1/console`), 7 days, rotated on use, reuse revokes the family |
| Operator (staff dashboard)   | E-mail and password                                                     | Argon2id; 5 failures lock the account for 15 minutes                                                       | EdDSA JWT, `aud sug-dashboard`                                                                                                                                                        |

JWT verification accepts only `EdDSA`. Audiences are distinct, so a console token cannot be used on
operator routes or as an upload token. API key secrets are shown once at creation and the response
carries `Cache-Control: no-store`.

## Roles

| Domain                | Roles                                      | Enforced in                                                                                     |
| --------------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------- |
| Staff                 | `admin`, `analyst`, `auditor`              | route guards in `services/api/src/auth/`                                                        |
| Customer organisation | `owner` > `admin` > `developer` > `viewer` | API **and** PostgreSQL `SECURITY DEFINER` functions (`migrations/017_p40_customer_tenancy.sql`) |
| API key               | scopes `upload`, `read`, `files:delete`    | API key middleware                                                                              |

## Tenant isolation

Every customer query is scoped to an organisation the caller belongs to. IDs from another tenant
return **404**, not 403, so existence is not revealed. Evidence: `docs/evidence/p23/tenant-isolation-matrix.md`,
`cross-tenant-attack-results.md`; on the live deployment a second test organisation got 404 for the
first one's file and project ([LIVE_SMOKE_TEST.md](../deployment/LIVE_SMOKE_TEST.md)).

## Least privilege between services

Six PostgreSQL roles (`sug_api`, `sug_scanner`, `sug_promoter`, `sug_replicator`, `sug_auditor`,
`sug_admin`) with grants per table, plus row-level security (`migrations/009`, `014`). On AWS each
service assumes its own IAM role; 19 allow/deny checks passed on real AWS
(`docs/track4/p25-verify.txt`).

## Abuse limits

Global rate limit 100 requests per minute per IP (600 for signed-in operators), 10 per minute on the
console sign-in and sign-up routes; health probes are exempt. Upload bodies are limited to 50 MB.

## Not implemented

E-mail verification, password reset, e-mail invitations and multi-factor authentication do not exist
yet. Console sign-up accepts any e-mail address.
