#!/bin/sh
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -eu
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

magick -background none -density 384 internal/gui/icons/app.svg -resize 256x256 -strip "PNG32:$tmp/app.png"
magick "$tmp/app.png" -define icon:auto-resize=256,64,48,32,24,16 "$tmp/app.ico"

# GLFW looks up this resource name before Fyne sets the runtime window icon.
(
    cd "$tmp"
    printf '%s\n' 'GLFW_ICON ICON "app.ico"' > app.rc
    "${LLVM_RC:-llvm-rc}" /FO app.res app.rc
    "${LLVM_CVTRES:-llvm-cvtres}" /MACHINE:X64 /TIMESTAMP:0 /OUT:app_windows_amd64.syso app.res
    "${LLVM_CVTRES:-llvm-cvtres}" /MACHINE:ARM64 /TIMESTAMP:0 /OUT:app_windows_arm64.syso app.res
)

cp "$tmp/app.png" internal/gui/icons/app.png
cp "$tmp"/app_windows_*.syso cmd/hust-connect-gui/
