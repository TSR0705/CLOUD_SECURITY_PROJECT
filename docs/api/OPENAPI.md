# OpenAPI document

`docs/openapi.json` is generated from the Fastify route schemas:

```bash
corepack pnpm openapi:generate   # rewrite docs/openapi.json
corepack pnpm openapi:check      # fail if the file is out of date (runs in CI)
```

It is OpenAPI 3 and declares two security schemes: `ApiKeyAuth` and `UserAuth` (both bearer).

## Known gaps (2026-11-30)

| Gap            | Detail                                                                                                                                               | Effect                                         |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| Version        | `info.version` is `0.1.0`; the release candidate is `1.0.0-rc.1`                                                                                     | Clients see the wrong version                  |
| Summaries      | 84 of 113 operations have no `summary` (all console, dashboard, admin and most operator routes)                                                      | Generated docs show bare paths                 |
| Security       | 101 of 113 operations declare no `security`, although nearly all require a credential                                                                | Generated clients do not send auth             |
| Hidden aliases | `PUT /api/v1/upload/{id}` and `GET /api/v1/upload/{id}/status` are registered with `hide: true`; only the unprefixed `/upload/{id}` forms are listed | The SDK uses routes the document does not show |

Fixing these means editing route schemas in `services/api/src` and regenerating; it is tracked in
[REPOSITORY_AUDIT.md](../repository-audit/REPOSITORY_AUDIT.md) (M-03). Until then,
[API_REFERENCE.md](API_REFERENCE.md) is the reference for the integration routes.

## Viewing it

Any OpenAPI viewer works, for example `npx @redocly/cli preview-docs docs/openapi.json`, or paste the
file into an online Swagger editor (it contains no secrets).
