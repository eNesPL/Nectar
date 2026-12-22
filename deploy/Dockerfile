# syntax=docker/dockerfile:1.7
# Multi-stage build for Nectar (static Go binaries on distroless:nonroot).
#
# Default build produces nectar-core (final stage `core`):
#   docker build -f deploy/Dockerfile .
# Optional sidecar build produces nectar-egress:
#   docker build --target egress -f deploy/Dockerfile .

ARG GO_VERSION=1.27
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev

ENV GOTOOLCHAIN=auto
WORKDIR /src

# Download dependencies first for better layer caching.
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build nectar-core as a fully static binary without CGO.
COPY . .
RUN mkdir -p /out/data/quarantine && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /out/nectar ./cmd/nectar

# Optional builder stage for the nectar-egress sidecar (only compiled for --target egress).
FROM builder AS builder-egress
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /out/nectar-egress ./cmd/nectar-egress

# Optional sidecar image: nectar-egress (controlled outbound webhook/STIX forwarder).
FROM gcr.io/distroless/static-debian12:nonroot AS egress

LABEL org.opencontainers.image.title="nectar-egress" \
      org.opencontainers.image.description="Nectar — Isolated Egress Sidecar (Alerts & Threat Intel)" \
      org.opencontainers.image.source="https://github.com/nectar-honeypot/nectar" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder-egress /out/nectar-egress /nectar-egress
COPY --from=builder-egress --chown=65532:65532 /src/deploy/config.container.yaml /etc/nectar/config.yaml

USER 65532:65532
VOLUME ["/data"]

ENTRYPOINT ["/nectar-egress"]
CMD ["--config", "/etc/nectar/config.yaml"]

# Default final minimal image: nectar-core (no shell, no curl, no package manager, non-root UID 65532).
FROM gcr.io/distroless/static-debian12:nonroot AS core

LABEL org.opencontainers.image.title="nectar-core" \
      org.opencontainers.image.description="Nectar — Anti-AI Multi-Protocol Honeypot (T-Pot Lite)" \
      org.opencontainers.image.source="https://github.com/nectar-honeypot/nectar" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/nectar /nectar
COPY --from=builder --chown=65532:65532 /src/deploy/config.container.yaml /etc/nectar/config.yaml
COPY --from=builder --chown=65532:65532 /src/pricing.yaml /etc/nectar/pricing.yaml
COPY --from=builder --chown=65532:65532 /out/data /data

USER 65532:65532
VOLUME ["/data"]

# Unprivileged listener ports mapped on host (e.g. 22:2222, 80:8080, 443:8443).
EXPOSE 2222 8080 8443 8081 11434 8000 6379 9090

# Note: distroless has no /bin/sh, curl, or wget. Monitor http://127.0.0.1:9090/healthz externally.
ENTRYPOINT ["/nectar"]
CMD ["serve", "--config", "/etc/nectar/config.yaml"]
