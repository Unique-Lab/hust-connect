#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail

# Load only an explicitly selected shell environment, before changing directories.
if [[ -n ${ANDROID_ENV:-} ]]; then
    if [[ ! -f "$ANDROID_ENV" || ! -r "$ANDROID_ENV" ]]; then
        echo "Cannot read ANDROID_ENV: $ANDROID_ENV" >&2
        exit 1
    fi
    [[ "$ANDROID_ENV" == /* ]] || ANDROID_ENV="$PWD/$ANDROID_ENV"
    # shellcheck source=/dev/null
    source "$ANDROID_ENV"
fi
if [[ -n ${JAVA_HOME:-} ]]; then
    export PATH="$JAVA_HOME/bin:$PATH"
fi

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
        echo "Building gomobile and gobind from mobile/go.mod ($mobile_version)"
        go build -mod=readonly -o "$build_dir/" golang.org/x/mobile/cmd/{gomobile,gobind}
        export PATH="$build_dir:$PATH"
        break
    fi
done

start=$SECONDS
VERSION=$(bash "$repo/scripts/version.sh")
export VERSION
gomobile bind -ldflags "-X github.com/Unique-Lab/hust-connect/internal/version.override=$VERSION" -trimpath -target=android/arm64 -androidapi 26 -o "$build_dir/hustcore.aar" .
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
