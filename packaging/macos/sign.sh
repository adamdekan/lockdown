#!/bin/sh
# Signs and notarizes the app on a Mac, so that Gatekeeper lets it start.
# Needs a "Developer ID Application" certificate in your keychain, and once:
#   xcrun notarytool store-credentials lockdown
# Usage: packaging/macos/sign.sh dist/Lockdown-VERSION-arm64.zip "Developer ID Application: NAME (TEAM)" BUNDLE_ID
set -eu
zip=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ditto -x -k "$zip" "$tmp"
app=$tmp/Lockdown.app
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $3" "$app/Contents/Info.plist"
codesign --force --options runtime --timestamp --sign "$2" "$app"
codesign --verify --strict --verbose=2 "$app"
ditto -c -k --keepParent "$app" "$tmp/send.zip"
xcrun notarytool submit "$tmp/send.zip" --keychain-profile lockdown --wait
xcrun stapler staple "$app"
rm "$zip"
ditto -c -k --keepParent "$app" "$zip"
spctl --assess --type execute --verbose "$app"
shasum -a 256 "$zip"
