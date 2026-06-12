# Build stage: Use Debian-based golang image to avoid Alpine SSL issues
FROM golang:1.26-bookworm AS builder

WORKDIR /app

# Copy only what is needed to build — avoids baking secrets, certs, or docs into
# the image build context. CA bundles required at runtime should be mounted via
# PG_BACKEND_CA_PATH rather than baked in (IPT-015).
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/

# Build the binary (static binary for portability)
RUN go build -o pgproxy ./cmd/pgproxy

# Runtime stage: Use Debian slim for compatibility with corporate network
FROM debian:bookworm

# Metadata labels
LABEL maintainer="pgproxy"
LABEL description="PostgreSQL Proxy"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt update && apt install --assume-yes ca-certificates curl \
    && apt clean \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /tmp/* /var/tmp/*

# Set working directory
WORKDIR /app

# Create a non-root user for security
RUN groupadd -r -g 1001 app && \
    useradd -r -g app -u 1001 -d /app -s /bin/bash app

# Copy binary from builder
COPY --from=builder /app/pgproxy .

# Set proper ownership
RUN chown -R app:app /app

# Switch to non-root user
USER app

# Expose PostgreSQL wire protocol port
EXPOSE 5432

# Expose health check HTTP port
EXPOSE 8080

# Run the proxy
CMD ["./pgproxy"]
