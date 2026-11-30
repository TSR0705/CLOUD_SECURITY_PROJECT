# ==============================================================================
# Secure Upload Gateway (SUG) — Decision & Promotion Worker Service
# Multi-stage production build running as unprivileged user `node`
# ==============================================================================

FROM node:24-bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive

WORKDIR /app

RUN corepack enable && corepack prepare pnpm@12.5.1 --activate

COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.json tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/crypto/package.json ./packages/crypto/
COPY packages/storage/package.json ./packages/storage/
COPY packages/decision-engine/package.json ./packages/decision-engine/
COPY services/promotion/package.json ./services/promotion/

RUN pnpm install --frozen-lockfile --filter @sug/service-promotion...

COPY packages/shared/ ./packages/shared/
COPY packages/crypto/ ./packages/crypto/
COPY packages/storage/ ./packages/storage/
COPY packages/decision-engine/ ./packages/decision-engine/
COPY services/promotion/ ./services/promotion/

RUN pnpm exec tsc -b services/promotion/tsconfig.json

FROM node:24-bookworm-slim AS runner

ENV NODE_ENV=production
ENV SERVICE_NAME=sug-promoter

WORKDIR /app

COPY --from=builder /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/shared ./packages/shared
COPY --from=builder /app/packages/crypto ./packages/crypto
COPY --from=builder /app/packages/storage ./packages/storage
COPY --from=builder /app/packages/decision-engine ./packages/decision-engine
COPY --from=builder /app/services/promotion ./services/promotion

USER node

CMD ["node", "services/promotion/dist/main.js"]
