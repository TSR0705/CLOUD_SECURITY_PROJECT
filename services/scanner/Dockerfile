# ==============================================================================
# Secure Upload Gateway (SUG) — Scanner Worker Service
# Includes Node.js runtime and pinned YARA-X 1.20.0 CLI (`yr`)
# ==============================================================================

FROM node:24-bookworm-slim AS base

ENV DEBIAN_FRONTEND=noninteractive
ENV YARA_VERSION=1.20.0
# SHA-256 of the official release archives (x86_64 and aarch64 Linux GNU builds).
ENV YARA_SHA256_AMD64=cabb8df46492fff59c51261302c71ed9cb2cef393d3f0ca560801a34a8e24cbe
ENV YARA_SHA256_ARM64=c1d6f63a6fe55c17b5ddbfcb89d34599b737226a683ee492b12d92d1d541f304
ENV YARA_RULES_PATH=/app/packages/scanner/rules

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    tar \
    qpdf \
    && rm -rf /var/lib/apt/lists/*

# Download and verify the official YARA-X release binary for the build architecture
# (amd64 for laptops and CI, arm64 for ARM servers such as Oracle Ampere).
ARG TARGETARCH
RUN case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) YARA_TRIPLE=x86_64-unknown-linux-gnu; YARA_SHA256="$YARA_SHA256_AMD64" ;; \
      arm64) YARA_TRIPLE=aarch64-unknown-linux-gnu; YARA_SHA256="$YARA_SHA256_ARM64" ;; \
      *) echo "Unsupported architecture for YARA-X: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/VirusTotal/yara-x/releases/download/v${YARA_VERSION}/yara-x-v${YARA_VERSION}-${YARA_TRIPLE}.tar.gz" -o /tmp/yara-x.tar.gz \
    && echo "${YARA_SHA256}  /tmp/yara-x.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/yara-x.tar.gz -C /usr/local/bin yr \
    && chmod +x /usr/local/bin/yr \
    && rm -f /tmp/yara-x.tar.gz \
    && yr --version

WORKDIR /app

# Enable pnpm
RUN corepack enable && corepack prepare pnpm@12.5.1 --activate

# Copy monorepo configuration and lockfile
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json tsconfig.json tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/storage/package.json ./packages/storage/
COPY packages/security-engine/package.json ./packages/security-engine/
COPY packages/scanner/package.json ./packages/scanner/
COPY services/scanner/package.json ./services/scanner/

# Install workspace dependencies
RUN pnpm install --frozen-lockfile

# Copy source trees, scripts, and rules (cache bust P17)
COPY scripts/ ./scripts/
COPY packages/shared/ ./packages/shared/
COPY packages/storage/ ./packages/storage/
COPY packages/security-engine/ ./packages/security-engine/
COPY packages/scanner/ ./packages/scanner/
COPY services/scanner/ ./services/scanner/

# Build TypeScript packages via project references
RUN pnpm exec tsc -b services/scanner/tsconfig.json

# Validate rules at container build time
RUN node scripts/validate-yara-rules.mjs packages/scanner/rules

USER node

CMD ["node", "services/scanner/dist/index.js"]
