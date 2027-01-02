#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
cd "$(dirname "$0")/.."

release=${VERSION:-}
if [[ -z $release ]]; then
  if [[ ${GITHUB_REF_TYPE:-} == tag ]]; then
    if [[ $GITHUB_REF_NAME =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      release=$GITHUB_REF_NAME
    fi
  elif [[ -z ${GITHUB_REF_TYPE:-} && -e .git ]]; then
    release=$(git tag --points-at HEAD --sort=-version:refname | grep -Em1 '^v[0-9]+\.[0-9]+\.[0-9]+$' || true)
    if [[ -n $release && -n $(git status --porcelain) ]]; then
      release=
    fi
  fi
fi
if [[ -n $release ]]; then
  echo "${release#v}"
elif [[ -e .git ]]; then
  git rev-parse HEAD | cut -c1-8
else
  sha=${GITHUB_SHA:-dev}
  echo "${sha:0:8}"
fi
