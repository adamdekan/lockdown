FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X github.com/adamdekan/lockdown/internal/mesh.Version=$VERSION" -o /out/lockdown ./cmd/lockdown
RUN mkdir -p /out/data

# Nothing but the binary: no shell, no package manager.
FROM scratch
COPY --from=build /out/lockdown /lockdown
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENTRYPOINT ["/lockdown"]
