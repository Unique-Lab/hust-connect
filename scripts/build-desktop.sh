#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
cd "$(dirname "$0")/.."

export GOOS=${1:-} GOARCH=${2:-} GOWORK=off GOTOOLCHAIN=local
version=$(bash scripts/version.sh)
build_id=${3:-$version}
case "$GOOS/$GOARCH" in
  linux/amd64|linux/arm64|windows/amd64|windows/arm64|darwin/arm64) ;;
  *) echo "Usage: $0 {linux|windows|darwin} {amd64|arm64} [build-id]" >&2; exit 2 ;;
esac
if [[ ! $build_id =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
  echo "Invalid build ID: $build_id" >&2
  exit 2
fi

# Source archives have no revision metadata. Never silently drop it in a checkout.
commit=
buildvcs=false
if [[ -e .git ]]; then
  commit=$(git rev-parse HEAD)
  buildvcs=true
elif [[ ${GITHUB_REF_TYPE:-} == tag ]]; then
  echo "Release binaries require a Git checkout." >&2
  exit 1
fi

name="hust-connect-$build_id-$GOOS-$GOARCH"
build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
bundle="$build_dir/$name"
mkdir -p "$bundle" dist
cp README.md LICENSE "$bundle"
cp -R LICENSES "$bundle/"
cp internal/gui/fonts/OFL.txt "$bundle/LICENSES/"

cli="$bundle/hust-connect"
gui="$bundle/hust-connect-gui"
desktop_cgo=0
linker_flags="-s -w -X github.com/Unique-Lab/hust-connect/internal/version.override=$version"
gui_linker_flags="$linker_flags"
case "$GOOS" in
  windows)
    cli+=.exe
    gui+=.exe
    gui_linker_flags+=" -H=windowsgui"
    ;;
  darwin)
    desktop_cgo=1
    app="$bundle/HUST Connect.app"
    gui="$app/Contents/MacOS/hust-connect-gui"
    mkdir -p "$(dirname "$gui")" "$app/Contents/Resources"
    ;;
esac

CGO_ENABLED="$desktop_cgo" go build -mod=readonly -trimpath -buildvcs="$buildvcs" \
  -ldflags "$linker_flags" -o "$cli" ./cmd/hust-connect
CGO_ENABLED="$desktop_cgo" go build -mod=readonly -trimpath -buildvcs="$buildvcs" \
  -tags mygo_nowebview -ldflags "$gui_linker_flags" -o "$gui" ./cmd/hust-connect-gui
binaries=("$cli" "$gui")

if [[ $GOOS == windows ]]; then
  helper="$bundle/hust-connect-tun.exe"
  CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs="$buildvcs" \
    -ldflags '-s -w -H=windowsgui' -o "$helper" ./cmd/hust-connect-tun
  binaries+=("$helper")
  curl -fsSL --retry 3 https://www.wintun.net/builds/wintun-0.14.1.zip -o "$build_dir/wintun.zip"
  echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  $build_dir/wintun.zip" | sha256sum -c - >&2
  unzip -p "$build_dir/wintun.zip" "wintun/bin/$GOARCH/wintun.dll" > "$bundle/wintun.dll"
  unzip -p "$build_dir/wintun.zip" wintun/LICENSE.txt > "$bundle/LICENSES/Wintun.txt"
fi

if [[ $GOOS == linux ]]; then
  helper="$bundle/hust-connect-tun"
  CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs="$buildvcs" \
    -ldflags '-s -w' -o "$helper" ./cmd/hust-connect-tun
  binaries+=("$helper")
fi

settings=("GOOS=$GOOS" "GOARCH=$GOARCH")
if [[ -n $commit ]]; then
  settings+=("vcs.revision=$commit")
fi
for binary in "${binaries[@]}"; do
  metadata=$(go version -m "$binary")
  awk '$1=="dep" {print $2}' <<< "$metadata" >> "$build_dir/modules"
  for setting in "${settings[@]}"; do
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

# Only include modules linked into the packaged binaries. Keep module cache
# paths out of the resulting notice, including when the cache path has spaces.
LC_ALL=C sort -u "$build_dir/modules" | xargs go list -mod=readonly -m \
  -f '{{.Path}} {{.Version}} {{.Dir}}' > "$build_dir/licensed-modules"
{
  printf 'Go standard library (%s)\n' "$(go env GOVERSION)"
  go_license="$(go env GOROOT)/LICENSE"
  if [[ ! -s $go_license ]]; then
    # Debian packages the toolchain notices separately.
    go_license="/usr/share/doc/golang-$(go env GOVERSION | cut -c3- | cut -d. -f1-2)-go/copyright"
  fi
  if [[ ! -s $go_license ]]; then
    # Fedora packages the license separately.
    go_license=/usr/share/licenses/golang/LICENSE
  fi
  cat "$go_license"
  while read -r module module_version dir; do
    [[ -n $dir && -d $dir ]]
    printf '\n\n%s %s\n' "$module" "$module_version"
    found=false
    for file in LICENSE LICENSE.txt LICENSE.md COPYING COPYING.txt NOTICE NOTICE.txt; do
      if [[ -s "$dir/$file" ]]; then
        printf '\n%s\n' "$file"
        cat "$dir/$file"
        found=true
      fi
    done
    if [[ $found == false ]]; then
      echo "Missing third-party notice for $module" >&2
      exit 1
    fi
  done < "$build_dir/licensed-modules"
} > "$bundle/LICENSES/Go-dependencies.txt"

if [[ $GOOS/$GOARCH == "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" ]]; then
  test "$("$cli" --version)" = "hust-connect $version"
fi

if [[ $GOOS == darwin ]]; then
  if [[ $version =~ ^v?([0-9]+\.[0-9]+\.[0-9]+) ]]; then
    app_version=${BASH_REMATCH[1]}
  else
    app_version=0.0.0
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
# Check the files in the extracted archive.
verify="$build_dir/verify"
mkdir "$verify"
if [[ $GOOS == windows ]]; then
  unzip -q "$build_dir/$archive" -d "$verify"
  test -s "$verify/$name/wintun.dll"
  test -s "$verify/$name/LICENSES/Wintun.txt"
else
  tar -xzf "$build_dir/$archive" -C "$verify"
fi
for path in README.md LICENSE LICENSES/node-probe-MIT.txt LICENSES/OFL.txt LICENSES/Go-dependencies.txt; do
  test -s "$verify/$name/$path"
done
for binary in "${binaries[@]}"; do
  cmp "$binary" "$verify/${binary#"$build_dir/"}"
done
mv "$build_dir/$archive" "dist/$archive"
printf 'dist/%s\n' "$archive"
