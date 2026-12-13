#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
cd "$(dirname "$0")/../.."
archive=dist/hust-connect-$BUILD_ID-linux-amd64.tar.gz
report=dist/e2e-report/summary.json
digest=$(sha256sum "$archive" | cut -d' ' -f1)
binary=$(tar -xOzf "$archive" "hust-connect-$BUILD_ID-linux-amd64/hust-connect" | sha256sum | cut -d' ' -f1)
jq -es 'length == 1' "$report"
jq -L scripts/e2e -e -f scripts/e2e/check-report.jq "$report"
jq -e --arg commit "$GITHUB_SHA" --arg build "$BUILD_ID" \
  --arg archive "$digest" --arg binary "$binary" '
    .commit == $commit and .build_id == $build and
    .platform == "linux" and .arch == "amd64" and
    .archive_sha256 == $archive and .binary_sha256 == $binary
  ' "$report"
jq -es -L scripts/e2e 'include "manifest";
  (map(.case_id) | unique) == (required | map(.id) | sort)
  and all(.[]; .case_id and .component and .event and .outcome
  and (.elapsed_ms | type == "number") and (.seq | type == "number"))' dist/e2e-report/events.jsonl
