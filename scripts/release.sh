#!/bin/sh
# Builds static binaries for all platforms and their checksums into dist/.
# The same source and Go version give the same bytes.
set -eu
cd "$(dirname "$0")/.."
v=${1:-$(git describe --tags --always)}
mkdir -p dist
export LOCKDOWN_VERSION="$v" # otherwise each build of the pages gets a random name
(cd ui && npm ci --no-audit --no-fund && npm run build)
python3 scripts/notices.py --check
for t in linux/amd64 linux/arm64 linux/arm darwin/arm64 darwin/amd64 windows/amd64 freebsd/amd64; do
  o=dist/lockdown-$(echo "$t" | tr / -)
  [ "${t%/*}" != windows ] || o=$o.exe
  CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X github.com/adamdekan/lockdown/internal/mesh.Version=$v" -o "$o" ./cmd/lockdown
done
python3 scripts/notices.py --sbom "$v" "dist/lockdown-$v.cdx.json"
cd dist && sha256sum lockdown-* > SHA256SUMS && cat SHA256SUMS
