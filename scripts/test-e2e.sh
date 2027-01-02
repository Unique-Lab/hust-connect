#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
if [[ ${1:-} != /* || ! -f $1 || ! -x $1 ]]; then
  echo "Usage: $0 /absolute/path/to/hust-connect [-test.run ...]" >&2
  exit 2
fi
cli=$1
shift
cd "$(dirname "$0")/.."
umask 077
[[ $(uname -sm) == "Linux x86_64" ]]
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p dist
report=${HUST_CONNECT_E2E_REPORT:-$(mktemp -d dist/e2e.XXXXXXXX)}
mkdir -p "$report"
echo "Report: $report"
[[ ! -e $report/summary.json ]]
printf '{"status":"ERROR","failure_stage":"setup","cases":[]}\n' > "$report/summary.json"
full=false
run=
count=1
if [[ $# == 0 ]]; then full=true; fi
args=("$@")
while (( $# )); do
  case "$1" in
    -test.run) run=$2; shift ;;
    -test.run=*) run=${1#*=} ;;
    -test.count) count=$2; shift ;;
    -test.count=*) count=${1#*=} ;;
  esac
  shift
done
[[ $count =~ ^[1-9][0-9]*$ ]]
set -- "${args[@]}"
seed=${HUST_CONNECT_E2E_SEED:-$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')}
nightly=${HUST_CONNECT_E2E_NIGHTLY:-0}
[[ $seed =~ ^[0-9]+$ && $nightly =~ ^[01]$ ]]
echo "Seed: $seed"
desktop=${HUST_CONNECT_E2E_DESKTOP:-0}
race=${HUST_CONNECT_E2E_RACE:-0}
[[ $desktop =~ ^[01]$ && $race =~ ^[01]$ ]]
skip=()
if [[ $nightly == 0 ]]; then skip+=('^TestNightly'); else full=false; fi
if [[ $desktop == 0 ]]; then skip+=('^TestCLISystemProxy$'); else full=false; fi
if (( ${#skip[@]} )); then set -- -test.skip "$(IFS='|'; echo "${skip[*]}")" "$@"; fi
cp "$cli" "$tmp/cli"
binary=$(sha256sum "$tmp/cli" | cut -d' ' -f1)
archive=
if [[ -n ${HUST_CONNECT_E2E_ARCHIVE:-} ]]; then
  archive=$(sha256sum "$HUST_CONNECT_E2E_ARCHIVE" | cut -d' ' -f1)
fi
commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)
expected_version=
if [[ -n ${BUILD_ID:-} ]]; then
  expected_version=$(bash scripts/version.sh)
fi
metadata=$(go version -m "$tmp/cli")
grep -Fq GOARCH=amd64 <<<"$metadata"
grep -Fq GOOS=linux <<<"$metadata"
if [[ -n ${GITHUB_SHA:-} ]]; then
  [[ $commit == "$GITHUB_SHA" ]]
  grep -Fq "vcs.revision=$commit" <<<"$metadata"
fi
go_flags=()
if [[ $race == 1 ]]; then go_flags+=(-race); fi
tags=e2e
gui_args=()
gui_hash=
if [[ ${HUST_CONNECT_E2E_GUI:-0} == 1 ]]; then
  full=false
  tags=e2e,x11lab
  gui="$(dirname "$cli")/hust-connect-gui"
  [[ -x $gui && ! -L $gui ]]
  gui_hash=$(sha256sum "$gui" | cut -d' ' -f1)
  xdo=$(command -v xdotool)
  xdo_lib=$(ldd "$xdo" | awk '$1=="libxdo.so.3" {print $3}')
  [[ -f $xdo_lib ]]
  gui_args=(--ro-bind "$(readlink -f "$(command -v import)")" /tools/import --ro-bind "$gui" /gui --ro-bind "$(command -v Xvfb)" /Xvfb
    --ro-bind "$xdo" /tools/xdotool --ro-bind "$xdo_lib" /tools/libxdo.so.3)
fi
go test -c -tags="$tags" "${go_flags[@]}" -o "$tmp/driver" ./tests/e2e
if [[ $desktop == 1 ]]; then
  go test -c "${go_flags[@]}" -o "$tmp/systemproxy" ./internal/systemproxy
fi
tr -d '-' < /proc/sys/kernel/random/uuid > "$tmp/machine-id"
echo 'tester:x:1000:1000:Test:/tmp/home:/bin/bash' > "$tmp/passwd"
echo 'tester:x:1000:' > "$tmp/group"
printf 'nameserver 127.0.0.1\n' > "$tmp/resolv.conf"

# Only change the low-port threshold after creating the private network.
# The nested user namespace maps its owner back to an unprivileged uid.
offline() {
  local tools=${HUST_CONNECT_E2E_TOOLS:-/usr/bin}
  echo "PREFLIGHT unshare"
  # Expand the verification commands inside the namespace.
  # shellcheck disable=SC2016
  env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$tools/unshare" -Urn bash --noprofile --norc -ec '
    echo "PREFLIGHT loopback"
    ip link set lo up
    echo "PREFLIGHT low-ports"
    echo 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
    echo "PREFLIGHT bubblewrap"
    exec "$0" --unshare-all --share-net --uid 1000 --gid 1000 --die-with-parent --new-session "$@"
  ' "$tools/bwrap" \
    --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
    --ro-bind-try /opt/google/chrome /opt/google/chrome \
    --symlink /opt/google/chrome/google-chrome /etc/alternatives/google-chrome \
    --ro-bind-try /etc/fonts /etc/fonts --ro-bind /etc/ld.so.cache /etc/ld.so.cache \
    --ro-bind "$tmp/machine-id" /etc/machine-id --ro-bind "$tmp/passwd" /etc/passwd --ro-bind "$tmp/group" /etc/group \
    --dir /etc/dbus-1/session.d --setenv HUST_CONNECT_E2E_DESKTOP "$desktop" \
    --proc /proc --dev /dev --tmpfs /dev/shm --tmpfs /tmp --dir /tmp/home --chdir /tmp \
    "${gui_args[@]}" \
    --ro-bind-try "$tmp/systemproxy" /systemproxy \
    --ro-bind "$tmp/cli" /cli --ro-bind "$tmp/driver" /driver \
    --ro-bind "$tmp/resolv.conf" /etc/resolv.conf --setenv HOME /tmp/home \
    --setenv HUST_CONNECT_E2E_BINARY /cli --setenv HUST_CONNECT_E2E_SEED "$seed" \
    --setenv HUST_CONNECT_E2E_NIGHTLY "$nightly" \
    --setenv EXPECTED_VERSION "$expected_version" \
    -- bash --noprofile --norc -ec '
      echo "PREFLIGHT identity"
      [[ $EUID != 0 && ! -e /run && ! -e /var/run ]]
      echo "PREFLIGHT interfaces"
      [[ $(ip -o link show | cut -d: -f2) == " lo" ]]
      echo "PREFLIGHT routes"
      [[ -z $(ip route show default) && -z $(ip -6 route show default) ]]
      echo "PREFLIGHT dns"
      [[ $(cat /etc/resolv.conf) == "nameserver 127.0.0.1" ]]
      echo "PREFLIGHT egress"
      ! ip route get 192.0.2.10 2>/dev/null || exit 1
      echo "PREFLIGHT version"
      version=$(/cli --version)
      [[ $version =~ ^hust-connect[[:space:]][a-zA-Z0-9._-]+$ ]]
      echo "PREFLIGHT display-version"
      [[ -z $EXPECTED_VERSION || $version == "hust-connect $EXPECTED_VERSION" ]]
      echo "$version"
      if [[ $HUST_CONNECT_E2E_DESKTOP == 1 ]]; then
        echo "PREFLIGHT desktop-tools"
        for tool in kreadconfig6 kwriteconfig6 gdbus gsettings python3 dbus-run-session google-chrome; do
          command -v "$tool" >/dev/null
        done
        echo "PREFLIGHT kde"
        XDG_RUNTIME_DIR=/tmp/home HUST_CONNECT_TEST_SYSTEM_PROXY=1 dbus-run-session -- \
          /systemproxy -test.run "^TestKDEBrowserSystemProxy$" -test.v -test.timeout=60s > /tmp/kde.log 2>&1 ||
          { cat /tmp/kde.log; exit 1; }
        grep -q "^--- PASS: TestKDEBrowserSystemProxy " /tmp/kde.log
      fi
      echo "Offline preflight passed"
      exec /driver -test.v=test2json -test.shuffle="$HUST_CONNECT_E2E_SEED" -test.timeout=20m "$@"
    ' -- "$@"
}
status=0
offline "$@" 2>&1 | go tool test2json -t > "$tmp/raw.jsonl" || status=$?
# Keep only protocol events and test results. Never upload raw driver output.
build=$(jq -sr 'first(.[] | .Output // "" | capture("^hust-connect (?<id>[a-zA-Z0-9._-]+)\\n$").id) // ""' "$tmp/raw.jsonl")
jq -c -L scripts/e2e '
  include "manifest";
  select(.Output and (.Output | contains("EVENT {")))
  | .Output | split("EVENT ")[1] | fromjson
  | {case_id,seq,elapsed_ms,component,event,flow_id,outcome}
  | .case_id as $name
  | .case_id = (((scenarios + desktop_cases + gui_cases)[] | select(.name == ($name | split("/")[0])) | .id) // $name)
' "$tmp/raw.jsonl" > "$report/events.jsonl"
jq -s -L scripts/e2e --arg build "${BUILD_ID:-$build}" --arg commit "$commit" --arg binary "$binary" \
  --arg archive "$archive" --arg seed "$seed" --arg nightly "$nightly" --arg run "$run" \
  --arg gui_hash "$gui_hash" --arg desktop "$desktop" --argjson exit "$status" --argjson full "$full" --argjson count "$count" \
  -f scripts/e2e/report.jq "$tmp/raw.jsonl" > "$tmp/summary.json"
if ! jq -se 'any(.[]; .Output == "Offline preflight passed\n")' "$tmp/raw.jsonl" >/dev/null; then
  # Only emit fixed stage names. Raw test and browser output stays private.
  stage=$(jq -sr '[.[] | .Output // "" | capture("^PREFLIGHT (?<stage>[a-z-]+)\\n$").stage] | last // "launcher"' "$tmp/raw.jsonl")
  echo "Offline preflight failed at $stage (exit $status)" >&2
  jq --arg stage "$stage" '.status="ERROR" | .failure_stage="preflight" | .preflight_step=$stage' "$tmp/summary.json" > "$report/summary.json"
else
  mv "$tmp/summary.json" "$report/summary.json"
fi
jq -r 'select(.Action == "fail" or .Action == "skip" or .Action == "pass")
  | [.Action, .Test, .Elapsed] | @tsv' "$tmp/raw.jsonl" > "$report/results.log"
jq -r '.cases[] | "\(.id) #\(.round) \(.result) \(.elapsed_ms)ms"' "$report/summary.json"
if ! jq -e '.status == "PASS"' "$report/summary.json" >/dev/null; then
  if [[ -n ${CI:-} && ( $desktop == 1 || -n $gui_hash ) ]]; then
    # Only fixture assertions and D-Bus startup errors, never the raw driver log.
    jq -jr 'select(.Output and (.Output | test("^([[:space:]]*(kde_integration_linux_test|desktop_test|gui_test)\\.go:[0-9]+: |dbus-(daemon|run-session))"))) | .Output' "$tmp/raw.jsonl" >&2
  elif [[ -z ${CI:-} ]]; then
    jq -jr 'select(.Output and (.Output | contains("EVENT {") | not)) | .Output' "$tmp/raw.jsonl" >&2
  fi
  echo "Offline suite failed or incomplete (driver status $status)" >&2
  exit 1
fi
