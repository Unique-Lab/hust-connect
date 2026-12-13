# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

include "manifest";

# test2json repeats top-level tests once per -test.count iteration.
def completed:
  select(.Test and (.Test | contains("/") | not))
  | select(.Action == "pass" or .Action == "fail" or .Action == "skip");
def case_result($spec; $iteration; $record):
  $spec + {
    round:$iteration, elapsed_ms:((($record.Elapsed // 0) * 1000) | round),
    result:({"pass":"PASS","fail":"FAIL","skip":"SKIP"}[$record.Action // ""] // "ERROR"),
    actual:($record.Action // "missing"),
    failure_stage:(if $record.Action == "pass" then null elif $record then "test" else "driver" end),
    cleanup:(if $record.Action == "pass" then "PASS" else "unconfirmed" end),
    rerun:("HUST_CONNECT_E2E_SEED=\($seed) HUST_CONNECT_E2E_GUI=\(if $spec.id=="S03" then 1 else 0 end) HUST_CONNECT_E2E_NIGHTLY=\($nightly) HUST_CONNECT_E2E_DESKTOP=\($ARGS.named.desktop // "0") ./scripts/test-e2e.sh \"$CLI\" -test.run '^\($spec.name)$'")
  };

. as $raw
| [.[] | completed] as $done
| ((if $nightly == "1" then scenarios else required end) + (if $ARGS.named.desktop == "1" then desktop_cases else [] end)) as $base
| ($base + (if ($ARGS.named.gui_hash // "") != "" then gui_cases else [] end)) as $suite
| (if $run == "" then $suite else
    [$done[].Test] | unique | map(. as $n | ($suite[] | select(.name == $n)) // {name:$n,id:$n,expected:"contract assertions"})
  end) as $selected
| ($done | group_by(.Test) | map({key:.[0].Test,value:.}) | from_entries) as $by_name
| [range(1; $count+1) as $i | $selected[] | case_result(.; $i; $by_name[.name][$i-1])] as $cases
| {
    gui_sha256:($ARGS.named.gui_hash // ""),commit:$commit, build_id:$build, archive_sha256:$archive, binary_sha256:$binary,
    platform:"linux", arch:"amd64", suite:suite_version, seed:$seed,
    isolation:"unshare-net+bubblewrap", full:$full, cases:$cases,
    status:(
      if any($raw[]; .Action == "fail" and .Test != null) then "FAIL"
      elif $exit != 0 or .[-1].Action != "pass" or ($cases | length) == 0
        or any($raw[]; .Action == "skip" or (.Output // "" | contains("warning: no tests to run")))
        or any($cases[]; .result != "PASS")
        or any($by_name[]; length != $count)
      then "ERROR"
      else "PASS" end)
  }
