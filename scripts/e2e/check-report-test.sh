#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

set -euo pipefail
cd "$(dirname "$0")"
verify() { jq -L . -e -f check-report.jq >/dev/null; }
report=$(jq -n 'include "manifest"; {cases: [required[] | {id, result:"PASS", cleanup:"PASS", name,round:1,actual:"pass",failure_stage:null,elapsed_ms:1000,expected,rerun:"test"}], status:"PASS", full:true, suite:suite_version}' -L .)
verify <<<"$report"
for damage in '.cases[0].round=2' '.cases[0].actual="skip"' 'del(.cases[0].elapsed_ms)' '.cases=[]' 'del(.cases[0])' '.cases+=[.cases[0]]' '.cases[0].result="SKIP"' \
  '.cases[1].cleanup="FAIL"' '.status="ERROR"' '.full=false' '.suite="old"' '.cases[0].name="other"'; do
  if jq "$damage" <<<"$report" | verify; then
    echo "accepted damaged report: $damage" >&2
    exit 1
  fi
done

# The converter must reject a typo, partial repeat, skip or broken pipe even
# when go tool test2json itself returned zero.
convert() {
  jq -s -L . --arg build test --arg commit HEAD --arg binary abc --arg archive def \
    --arg seed 42 --arg desktop 0 --arg nightly 0 --arg run TestCLIProxyCampus --argjson exit "$1" \
    --argjson full false --argjson count "$2" -f report.jq
}
pass='{"Action":"pass","Test":"TestCLIProxyCampus","Elapsed":1.03}'
done='{"Action":"pass"}'
convert 0 2 <<<"$pass $pass $done" | jq -e '.status == "PASS" and .cases[1].elapsed_ms == 1030' >/dev/null
convert 0 2 <<<"$pass $done" | jq -e '.status == "ERROR"' >/dev/null
convert 0 1 <<<"$done" | jq -e '.status == "ERROR"' >/dev/null
convert 1 1 <<<"$pass $done" | jq -e '.status == "ERROR"' >/dev/null
convert 0 1 <<<"${pass/pass/skip} $done" | jq -e '.status == "ERROR"' >/dev/null
convert 0 1 <<<"$pass $pass $done" | jq -e '.status == "ERROR"' >/dev/null
convert 1 1 <<<"${pass/pass/fail} $done" | jq -e '.status == "FAIL"' >/dev/null
