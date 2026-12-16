#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
export GOWORK=off
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="$(mktemp -d)"
trap 'rm -rf -- "$build_dir"' EXIT

case "${1:-debug}" in
    test) tasks=() ;;
    debug) tasks=(:app:assembleDebug) ;;
    release) tasks=(:app:assembleRelease) ;;
    all) tasks=(:app:assembleDebug :app:assembleRelease) ;;
    ci) tasks=(:app:assembleDebug :app:assembleRelease :app:lintRelease) ;;
    *) echo "Usage: $0 [test|debug|release|all|ci]" >&2
       exit 2 ;;
esac

if [[ ${1:-debug} == ci || ${1:-debug} == test ]]; then
    package=io/github/uniquelab/hustconnect
    javac -d "$build_dir" "$repo/android/app/src/main/java/$package/ConnectionPlan.java" \
        "$repo/android/app/src/test/java/$package/ConnectionPlanTest.java"
    java -ea -cp "$build_dir" io.github.uniquelab.hustconnect.ConnectionPlanTest
    if [[ ${1:-debug} == test ]]; then
        cd "$repo/mobile"
        go test -race -vet=all ./...
        exit
    fi
fi

cd "$repo/mobile"
mobile_version="$(go list -m -f '{{.Version}}' golang.org/x/mobile)"
for tool in gomobile gobind; do
    tool_path="$(command -v "$tool" || true)"
    if [[ -z "$tool_path" ]] || ! go version -m "$tool_path" |
        awk -v version="$mobile_version" '$1 == "mod" && $2 == "golang.org/x/mobile" && $3 == version { found = 1 } END { exit !found }'; then
        echo "Install $tool with: go install golang.org/x/mobile/cmd/$tool@$mobile_version" >&2
        exit 1
    fi
done

start=$SECONDS
gomobile bind -trimpath -target=android/arm64 -androidapi 26 -o "$build_dir/hustcore.aar" .
bind_seconds=$((SECONDS - start))
mkdir -p "$repo/android/app/libs"
mv -- "$build_dir/hustcore.aar" "$repo/android/app/libs/hustcore.aar"

cd "$repo/android"
start=$SECONDS
./gradlew "${tasks[@]}"
if [[ ${1:-} == ci && -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    printf 'gomobile bind took %ds, Gradle assembly and lint took %ds.\n' \
        "$bind_seconds" "$((SECONDS - start))" >> "$GITHUB_STEP_SUMMARY"
fi
