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
# Extract only the requested release binaries.
entries=$(tar -tzf "$archive" | grep -E '(^|/)hust-connect$')
[[ $entries == "$name/hust-connect" ]]
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
tar -xzf "$archive" -C "$tmp" -- "$entries"
[[ -f $tmp/$entries && ! -L $tmp/$entries && -x $tmp/$entries ]]
if [[ ${HUST_CONNECT_E2E_TUN:-0} == 1 ]]; then
  [[ $# == 0 ]]
  helper=$name/hust-connect-tun
  [[ $(tar -tzf "$archive" | grep -E '(^|/)hust-connect-tun$') == "$helper" ]]
  tar -xzf "$archive" -C "$tmp" -- "$helper"
  [[ -f $tmp/$helper && ! -L $tmp/$helper && -x $tmp/$helper ]]
  report=${HUST_CONNECT_E2E_REPORT:-$(mktemp -d dist/e2e-tun.XXXXXXXX)}
  mkdir -p "$report"
  [[ ! -e $report/summary.json ]]
  echo '{"status":"ERROR","failure_stage":"vm"}' > "$report/summary.json"
  scripts/e2e/tun-vm.sh "$tmp/$name" | tee "$tmp/console"
  grep -Fx "hust-connect $BUILD_ID" "$tmp/console"
  grep '^--- PASS:' "$tmp/console" > "$report/results.log"
  sed -n 's/^.*EVENT {/{/p' "$tmp/console" | jq -c '{case_id,seq,elapsed_ms,component,event,flow_id,outcome}' > "$report/events.jsonl"
  test -s "$report/events.jsonl"
  elapsed=$(awk '/^--- PASS: TestCLITUN / {gsub(/[^0-9.]/,"",$4); print int($4*1000+0.5)}' "$report/results.log")
  jq -n -L scripts/e2e --argjson elapsed "$elapsed" --arg commit "$(git rev-parse HEAD)" --arg build "$BUILD_ID" --arg archive "$hash" \
    --arg cli "$(sha256sum "$tmp/$entries" | cut -d' ' -f1)" --arg helper "$(sha256sum "$tmp/$helper" | cut -d' ' -f1)" \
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
  gui=$name/hust-connect-gui
  [[ $(tar -tzf "$archive" | grep -E '(^|/)hust-connect-gui$') == "$gui" ]]
  tar -xzf "$archive" -C "$tmp" -- "$gui"
  set -- -test.run '^TestGUI$'
fi
export HUST_CONNECT_E2E_ARCHIVE="$archive"
scripts/test-e2e.sh "$tmp/$entries" "$@"
