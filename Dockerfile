# The digests fix the exact images. To update one: docker buildx imagetools inspect node:22-alpine
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS ui
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run build

FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/cmd/lockdown/web ./cmd/lockdown/web
COPY --from=ui /src/internal/phone/web ./internal/phone/web
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X github.com/adamdekan/lockdown/internal/mesh.Version=$VERSION" -o /out/lockdown ./cmd/lockdown
RUN mkdir -p /out/data

# Nothing but the binary: no shell, no package manager.
FROM scratch
LABEL org.opencontainers.image.licenses="Apache-2.0" org.opencontainers.image.source="https://github.com/adamdekan/lockdown"
COPY --from=build /out/lockdown /lockdown
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENTRYPOINT ["/lockdown"]
