#!/bin/sh
# Makes installers from dist/ (run scripts/release.sh first): deb and rpm for
# Linux, MSI for Windows, an app for macOS. Runs on Linux and needs nfpm
# (go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2), wixl and zip.
# None of them is signed. See packaging/README.md.
set -eu
cd "$(dirname "$0")/.."
raw=${1:-$(git describe --tags --always)}
case "$raw" in
  v[0-9]* | [0-9]*.*) v=${raw#v} ;;
  *) v=0.0.0 ;; # a build without a tag
esac
num=$(echo "$v" | sed 's/[^0-9.].*//')
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
for u in lockdown lockdown-control; do sed 's#/usr/local/bin/#/usr/bin/#' deploy/$u.service > "$W/$u.service"; done
rm -f dist/*.deb dist/*.rpm dist/*.msi dist/Lockdown-*.zip

for a in amd64 arm64; do
  for f in deb rpm; do
    ARCH=$a VERSION=$v BIN=dist/lockdown-linux-$a WORK=$W nfpm package -f packaging/linux/nfpm.yaml -p $f -t dist/ > /dev/null
  done
done

# The same program without a console window, for the icon in the start menu.
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-H windowsgui -s -w -buildid= -X github.com/adamdekan/lockdown/internal/mesh.Version=$raw" -o "$W/lockdown-app.exe" ./cmd/lockdown
wixl -a x64 -D Version="$num" -D Cli=dist/lockdown-windows-amd64.exe -D App="$W/lockdown-app.exe" -D Icon=packaging/windows/lockdown.ico -o "dist/lockdown-$v-x64.msi" packaging/windows/lockdown.wxs

for a in amd64 arm64; do
  c=$W/$a/Lockdown.app/Contents
  mkdir -p "$c/MacOS" "$c/Resources"
  cp dist/lockdown-darwin-$a "$c/MacOS/lockdown-app"
  chmod 755 "$c/MacOS/lockdown-app"
  cp packaging/macos/lockdown.icns LICENSE NOTICE THIRD_PARTY_NOTICES.txt "$c/Resources/"
  sed "s/@VERSION@/$num/" packaging/macos/Info.plist > "$c/Info.plist"
  find "$W/$a" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
  (cd "$W/$a" && find Lockdown.app | LC_ALL=C sort | TZ=UTC zip -qX "$OLDPWD/dist/Lockdown-$v-$a.zip" -@)
done
cd dist && rm -f SHA256SUMS && sha256sum -- * > SHA256SUMS && cat SHA256SUMS
