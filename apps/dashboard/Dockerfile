# ==============================================================================
# Secure Upload Gateway (SUG) — Operator Dashboard (Next.js Standalone)
# Multi-stage production build running as unprivileged user `node`
# ==============================================================================

FROM node:24-bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive
ENV NEXT_TELEMETRY_DISABLED=1
ENV NEXT_OUTPUT=standalone

WORKDIR /app

RUN corepack enable && corepack prepare pnpm@12.5.1 --activate

COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.json tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/sdk/package.json ./packages/sdk/
COPY apps/dashboard/package.json ./apps/dashboard/

RUN pnpm install --frozen-lockfile --filter @sug/dashboard...

COPY packages/shared/ ./packages/shared/
COPY packages/sdk/ ./packages/sdk/
COPY apps/dashboard/ ./apps/dashboard/

RUN mkdir -p /app/apps/dashboard/public \
    && pnpm exec tsc -b packages/shared packages/sdk \
    && pnpm --filter @sug/dashboard build

FROM node:24-bookworm-slim AS runner

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3000
ENV HOSTNAME=0.0.0.0

WORKDIR /app

COPY --from=builder --chown=node:node /app/apps/dashboard/.next/standalone ./
COPY --from=builder --chown=node:node /app/apps/dashboard/.next/static ./apps/dashboard/.next/static
COPY --from=builder --chown=node:node /app/apps/dashboard/public ./apps/dashboard/public

USER node

EXPOSE 3000

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "apps/dashboard/server.js"]
