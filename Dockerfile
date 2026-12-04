# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /web
RUN npm install -g pnpm@11
COPY web/portal/package.json web/portal/pnpm-lock.yaml web/portal/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/portal/ ./
RUN pnpm build

FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS go-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X dst-wg-relay/internal/pkg/buildinfo.Version=${VERSION}" \
    -o /out/control-server ./cmd/control-server

FROM alpine:3.21
LABEL org.opencontainers.image.source="https://github.com/HUGHHUXIAOJUN/dst-wg-relay" \
      org.opencontainers.image.description="DST-WG-Relay Control Plane Server and Web Portal" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=go-builder /out/control-server /app/control-server
COPY --from=web-builder /web/dist /app/web/portal/dist
RUN mkdir -p /data

ENV DWR_LISTEN=":8080" \
    DWR_DATA="/data/control.db" \
    DWR_WEB_DIR="/app/web/portal/dist" \
    DWR_ADMIN_TOKEN="dev-admin-secret"

VOLUME ["/data"]
EXPOSE 8080 9090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD sh -c 'port="${DWR_LISTEN##*:}"; wget -qO- "http://127.0.0.1:${port:-8080}/healthz" >/dev/null 2>&1 || exit 1'

ENTRYPOINT ["/app/control-server"]
