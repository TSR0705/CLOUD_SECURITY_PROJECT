# ==============================================================================
# Secure Upload Gateway (SUG) — One-Shot Database Migration Runner
# ==============================================================================

FROM node:24-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV NODE_ENV=production

WORKDIR /app

RUN corepack enable && corepack prepare pnpm@12.5.1 --activate

COPY pnpm-lock.yaml pnpm-workspace.yaml package.json ./
RUN pnpm install --frozen-lockfile --filter .

COPY migrations/ ./migrations/
COPY scripts/migrate.mjs ./scripts/migrate.mjs

USER node

CMD ["node", "scripts/migrate.mjs", "up"]
