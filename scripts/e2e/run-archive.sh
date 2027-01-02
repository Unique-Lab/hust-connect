#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $BUILD_ID =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]
name=hust-connect-$BUILD_ID-linux-amd64
archive=dist/$name.tar.gz
hash=$(sha256sum "$archive" | cut -d' ' -f1)
[[ $hash == "$(cat dist/e2e.sha256)" ]]
entries=$(tar -tzf "$archive")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
extract_binary() {
  local path="$name/$1"
  # Require exactly one matching name at the expected location.
  [[ $(grep -E "(^|/)$1$" <<< "$entries") == "$path" ]]
  tar -xzf "$archive" -C "$tmp" -- "$path"
  [[ -f $tmp/$path && ! -L $tmp/$path && -x $tmp/$path ]]
}

extract_binary hust-connect
cli=$tmp/$name/hust-connect
if [[ ${HUST_CONNECT_E2E_TUN:-0} == 1 ]]; then
  [[ $# == 0 ]]
  extract_binary hust-connect-tun
  report=${HUST_CONNECT_E2E_REPORT:-$(mktemp -d dist/e2e-tun.XXXXXXXX)}
  mkdir -p "$report"
  [[ ! -e $report/summary.json ]]
  echo '{"status":"ERROR","failure_stage":"vm"}' > "$report/summary.json"
  commit=$(git rev-parse HEAD)
  [[ -z ${GITHUB_SHA:-} || $commit == "$GITHUB_SHA" ]]
  version=$(bash scripts/version.sh)
  scripts/e2e/tun-vm.sh "$tmp/$name" | tee "$tmp/console"
  grep -Fx "hust-connect $version" "$tmp/console"
  grep '^--- PASS:' "$tmp/console" > "$report/results.log"
  sed -n 's/^.*EVENT {/{/p' "$tmp/console" | jq -c '{case_id,seq,elapsed_ms,component,event,flow_id,outcome}' > "$report/events.jsonl"
  test -s "$report/events.jsonl"
  elapsed=$(awk '/^--- PASS: TestCLITUN / {gsub(/[^0-9.]/,"",$4); print int($4*1000+0.5)}' "$report/results.log")
  jq -n -L scripts/e2e --argjson elapsed "$elapsed" --arg commit "$commit" --arg build "$BUILD_ID" --arg archive "$hash" \
    --arg cli "$(sha256sum "$cli" | cut -d' ' -f1)" --arg helper "$(sha256sum "$tmp/$name/hust-connect-tun" | cut -d' ' -f1)" \
    'include "manifest";
    {status:"PASS",suite:suite_version,seed:null,full:false,platform:"linux",arch:"amd64",isolation:"qemu-no-nic",commit:$commit,
      build_id:$build,archive_sha256:$archive,binary_sha256:$cli,helper_sha256:$helper,
      cases:[{id:"S02",name:"TestCLITUN",round:1,elapsed_ms:$elapsed,result:"PASS",cleanup:"PASS",
        expected:"TUN routing, DNS and cleanup in an isolated VM",actual:"pass",failure_stage:null,
        rerun:"HUST_CONNECT_E2E_TUN=1 bash scripts/e2e/run-archive.sh"}]}' > "$report/summary.json"
  exit 0
fi
if [[ ${HUST_CONNECT_E2E_GUI:-0} == 1 ]]; then
  [[ $# == 0 ]]
  extract_binary hust-connect-gui
  set -- -test.run '^TestGUI$'
fi
export HUST_CONNECT_E2E_ARCHIVE="$archive"
scripts/test-e2e.sh "$cli" "$@"
