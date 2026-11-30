# ==============================================================================
# Secure Upload Gateway (SUG) — Edge API Gateway Service
# Multi-stage production build running as unprivileged user `node`
# ==============================================================================

FROM node:24-bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive

WORKDIR /app

RUN corepack enable && corepack prepare pnpm@12.5.1 --activate

COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.json tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/storage/package.json ./packages/storage/
COPY packages/policy-engine/package.json ./packages/policy-engine/
COPY packages/decision-engine/package.json ./packages/decision-engine/
COPY packages/crypto/package.json ./packages/crypto/
COPY packages/audit/package.json ./packages/audit/
COPY services/api/package.json ./services/api/

RUN pnpm install --frozen-lockfile --filter @sug/api...

COPY packages/shared/ ./packages/shared/
COPY packages/storage/ ./packages/storage/
COPY packages/policy-engine/ ./packages/policy-engine/
COPY packages/decision-engine/ ./packages/decision-engine/
COPY packages/crypto/ ./packages/crypto/
COPY packages/audit/ ./packages/audit/
COPY services/api/ ./services/api/
COPY scripts/bootstrap-dashboard.mjs ./scripts/bootstrap-dashboard.mjs

RUN pnpm exec tsc -b services/api/tsconfig.json

FROM node:24-bookworm-slim AS runner

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3001
ENV SERVICE_NAME=sug-api

WORKDIR /app

COPY --from=builder /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/shared ./packages/shared
COPY --from=builder /app/packages/storage ./packages/storage
COPY --from=builder /app/packages/policy-engine ./packages/policy-engine
COPY --from=builder /app/packages/decision-engine ./packages/decision-engine
COPY --from=builder /app/packages/crypto ./packages/crypto
COPY --from=builder /app/packages/audit ./packages/audit
COPY --from=builder /app/services/api ./services/api
COPY --from=builder /app/scripts/bootstrap-dashboard.mjs ./scripts/bootstrap-dashboard.mjs

USER node

EXPOSE 3001

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3001) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "services/api/dist/server.js"]
