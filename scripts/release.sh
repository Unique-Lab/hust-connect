#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail

cd "$(dirname "$0")/.."
tag=${1:-}
if [[ ! $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "Usage: $0 vMAJOR.MINOR.PATCH" >&2
  exit 2
fi

commit=$(git rev-parse "refs/tags/$tag^{commit}")
if [[ $commit != "$(git rev-parse HEAD)" || -n $(git status --porcelain) ]]; then
  echo "Build from a clean checkout of $tag." >&2
  exit 1
fi

export GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0
target="hust-connect-$tag-linux-amd64"
source="hust-connect-$tag-source.tar.gz"
build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
bundle="$build_dir/$target"
mkdir -p "$bundle" dist

go build -mod=readonly -trimpath -buildvcs=true \
  -ldflags "-s -w -X main.version=$tag" -o "$bundle/hust-connect" ./cmd/hust-connect
go version -m "$bundle/hust-connect" | grep -F "vcs.revision=$commit"
go version -m "$bundle/hust-connect" | grep -F 'vcs.modified=false'
tar -C "$build_dir" -czf "dist/$target.tar.gz" "$target"
git archive --format=tar.gz --prefix="hust-connect-$tag/" --output="dist/$source" "$commit"
(
  cd dist
  sha256sum "$target.tar.gz" "$source" > SHA256SUMS
)
