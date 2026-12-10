# Base images are pinned by digest (multi-arch index) so a rebuild uses the
# same bytes. To update, resolve the tag again, e.g.
#   docker buildx imagetools inspect golang:1.27.5-bookworm
# and replace both the tag and the digest.

# Build stage: Debian-based golang image (pg_query_go needs cgo and glibc).
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS builder

WORKDIR /src

# Copy only what is needed to build — avoids baking secrets, certs, or docs into
# the image build context. CA bundles required at runtime should be mounted via
# PG_BACKEND_CA_PATH rather than baked in (IPT-015).
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/

# -trimpath drops local paths from the binary; -s -w drop the symbol table and
# DWARF data. cgo stays on: pg_query_go is C, linked against glibc.
RUN go build -trimpath -ldflags="-s -w" -o pgproxy ./cmd/pgproxy

# Runtime stage: distroless Debian 12 with glibc, libgcc and CA certificates.
# No shell, package manager or curl; the healthcheck is the binary itself.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

LABEL maintainer="pgproxy"
LABEL description="PostgreSQL Proxy"

# Relative paths in the configuration (MASKING_CONFIG_PATH,
# PORTKEY_CA_CERT_PATH, a mounted .env) resolve against /app, and the AWS SDK
# looks for ~/.aws under HOME, as in the previous image.
ENV HOME=/app
WORKDIR /app

# /app and the binary belong to root and are read-only to the app user, so a
# compromised process cannot replace its own code or configuration files.
COPY --from=builder --chown=0:0 --chmod=0555 /src/pgproxy /app/pgproxy

# Same uid/gid as the previous image (1001), so mounted files keep working.
USER 1001:1001

# Expose PostgreSQL wire protocol port
EXPOSE 5432

# Expose health check HTTP port
EXPOSE 8080

# GET /ready on HEALTH_CHECK_ADDR (default :8080); healthy only when the
# backend database answers.
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/pgproxy", "healthcheck"]

CMD ["/app/pgproxy"]
