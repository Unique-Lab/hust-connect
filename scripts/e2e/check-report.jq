# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

include "manifest";

.status == "PASS" and .full == true and .suite == suite_version and
([.cases[] | {id,name,expected}] | sort) == ([required[] | {id,name,expected}] | sort) and
all(.cases[];
  .round == 1 and .result == "PASS" and .actual == "pass" and .cleanup == "PASS"
  and .failure_stage == null and (.elapsed_ms | type == "number" and . >= 0)
  and (.rerun | type == "string" and length > 0))
