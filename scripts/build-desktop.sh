#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
cd "$(dirname "$0")/.."

export GOOS=${1:-} GOARCH=${2:-} GOWORK=off GOTOOLCHAIN=local
build_id=${3:-dev}
case "$GOOS/$GOARCH" in
  linux/amd64|linux/arm64|windows/amd64|windows/arm64|darwin/arm64) ;;
  *) echo "Usage: $0 {linux|windows|darwin} {amd64|arm64} [build-id]" >&2; exit 2 ;;
esac
if [[ ! $build_id =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
  echo "Invalid build ID: $build_id" >&2
  exit 2
fi

name="hust-connect-$build_id-$GOOS-$GOARCH"
build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
bundle="$build_dir/$name"
mkdir -p "$bundle" dist
cp README.md LICENSE "$bundle"

cli="$bundle/hust-connect"
gui="$bundle/hust-connect-gui"
cli_cgo=0
gui_linker_flags="-s -w"
case "$GOOS" in
  windows)
    cli+=.exe
    gui+=.exe
    gui_linker_flags+=" -H=windowsgui"
    ;;
  darwin)
    cli_cgo=1
    app="$bundle/HUST Connect.app"
    gui="$app/Contents/MacOS/hust-connect-gui"
    mkdir -p "$(dirname "$gui")" "$app/Contents/Resources"
    ;;
esac

CGO_ENABLED="$cli_cgo" go build -mod=readonly -trimpath -buildvcs=true \
  -ldflags "-s -w -X main.version=$build_id" -o "$cli" ./cmd/hust-connect
CGO_ENABLED=1 go build -mod=readonly -trimpath -buildvcs=true -tags no_emoji \
  -ldflags "$gui_linker_flags" -o "$gui" ./cmd/hust-connect-gui
binaries=("$cli" "$gui")

if [[ $GOOS == linux ]]; then
  helper="$bundle/hust-connect-tun"
  CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=true \
    -ldflags '-s -w' -o "$helper" ./cmd/hust-connect-tun
  binaries+=("$helper")
fi

commit=$(git rev-parse HEAD)
for binary in "${binaries[@]}"; do
  metadata=$(go version -m "$binary")
  for setting in "GOOS=$GOOS" "GOARCH=$GOARCH" "vcs.revision=$commit"; do
    if ! grep -Fq "$setting" <<< "$metadata"; then
      printf 'Missing %s in build metadata:\n%s\n' "$setting" "$metadata" >&2
      exit 1
    fi
  done
  if [[ ${GITHUB_REF_TYPE:-} == tag ]] && ! grep -Fq 'vcs.modified=false' <<< "$metadata"; then
    echo "Release binaries must come from a clean checkout." >&2
    exit 1
  fi
done

if [[ $GOOS/$GOARCH == "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" ]]; then
  test "$("$cli" --version)" = "hust-connect $build_id"
fi

if [[ $GOOS == darwin ]]; then
  app_version=0.0.0
  if [[ $build_id =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    app_version=${build_id#v}
  fi
  cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>hust-connect-gui</string>
  <key>CFBundleIdentifier</key><string>io.github.uniquelab.hust-connect</string>
  <key>CFBundleName</key><string>HUST Connect</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$app_version</string>
  <key>CFBundleVersion</key><string>${GITHUB_RUN_NUMBER:-1}</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
  plutil -lint "$app/Contents/Info.plist" >&2
  codesign --force --sign - "$app" >&2
  codesign --verify --strict "$app"
fi

if [[ $GOOS == windows ]]; then
  archive="$name.zip"
  (cd "$build_dir" && zip -qr "$archive" "$name")
else
  archive="$name.tar.gz"
  COPYFILE_DISABLE=1 tar -C "$build_dir" -czf "$build_dir/$archive" "$name"
fi
mv "$build_dir/$archive" "dist/$archive"
printf 'dist/%s\n' "$archive"
