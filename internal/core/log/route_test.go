// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package log

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRouteTracePreservesFlowAndPolicyAcrossRetries(t *testing.T) {
	events := make(chan string, 3)
	SetRouteDebugSink(func(line string) { events <- line })
	t.Cleanup(func() { SetRouteDebugSink(nil) })

	const host = "private.example"
	tag := RouteTag(host)
	if tag != RouteTag(host) || tag == RouteTag("other.example") || strings.Contains(tag, host) {
		t.Fatalf("unexpected route tag %q", tag)
	}

	ctx, cancel := context.WithCancel(StartRouteTrace(t.Context(), "tun", 42))
	defer cancel()
	RouteTracef(ctx, "stage=choose target=%s", tag)
	RouteTracef(StartRouteTrace(ctx, "proxy", 99), "stage=fallback")
	RouteTracef(StartRouteTrace(t.Context(), "proxy", 77), "stage=choose")

	readEvent := func() string {
		select {
		case event := <-events:
			_, body, ok := strings.Cut(event, " [route] ")
			if !ok || !strings.HasPrefix(event, "DEBUG ") {
				t.Fatalf("unformatted route event: %q", event)
			}
			return body
		case <-time.After(time.Second):
			t.Fatal("missing route trace event")
			return ""
		}
	}

	first, retry, next := readEvent(), readEvent(), readEvent()
	prefix, _, _ := strings.Cut(first, "stage=")
	if !strings.Contains(first, "policy=42 source=tun stage=choose target="+tag) ||
		!strings.HasPrefix(retry, prefix+"stage=fallback") ||
		strings.HasPrefix(next, prefix) ||
		!strings.Contains(next, "policy=77 source=proxy") {
		t.Fatalf("unexpected route trace events: %q, %q, %q", first, retry, next)
	}
}
