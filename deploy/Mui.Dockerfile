FROM golang:1.26.10-bookworm AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=1 go build -trimpath -o /out/mui-server ./cmd/server

# Debian slim has no x.y.z patch tag; its tags are date-based
# (bookworm-YYYYMMDD-slim). Pin the digest at build time if reproducibility
# must survive a base-image rebuild, e.g. --build-arg BASE_DIGEST=...
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --system --home /app mui
WORKDIR /app
COPY --from=go-builder /out/mui-server ./mui-server
# Keep image version+digest identical to mui-trivy in deploy/compose.yaml.
COPY --from=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 /usr/local/bin/trivy /usr/local/bin/trivy
RUN mkdir -p /app/data /app/scan-tmp /trivy-cache && chown mui:mui /app/data /app/scan-tmp /trivy-cache
USER mui
ENV MUI_LISTEN=:8087
EXPOSE 8087
CMD ["./mui-server"]
