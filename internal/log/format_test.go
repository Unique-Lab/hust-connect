// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package log

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestOneRecordPerEvent(t *testing.T) {
	var out bytes.Buffer
	New(&out, Warn, "proxy").Printf("message=%s", "a\r\nb\x1b[31m\u2028c")
	line := out.String()
	stamp, body, ok := strings.Cut(strings.TrimPrefix(line, "WARN "), " [")
	if !ok || !strings.HasPrefix(line, "WARN ") || body != "proxy] message=a\\r\\nb\\x1b[31m\\u2028c\n" {
		t.Fatalf("unsafe record %q", line)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000Z", stamp); err != nil {
		t.Fatal(err)
	}
}

func TestTimestampAlwaysUTCWithMilliseconds(t *testing.T) {
	at := time.Date(2026, 12, 13, 1, 2, 3, 7891234, time.FixedZone("test", 8*3600))
	if got := Timestamp(at); got != "2026-12-12T17:02:03.007Z" {
		t.Fatal(got)
	}
}
