// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package log

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
)

type routeTraceKey struct{}

type routeTrace struct {
	id, generation uint64
	source         string
}

var (
	routeSequence atomic.Uint64
	routeDropped  atomic.Uint64
	routeSink     atomic.Pointer[func(string)]
	routeEnv      = os.Getenv("HUST_CONNECT_ROUTE_DEBUG") == "1"
	routeKey      = sync.OnceValue(func() [32]byte {
		var key [32]byte
		rand.Read(key[:])
		return key
	})
	routeEvents = sync.OnceValue(func() chan string {
		events := make(chan string, 256)
		go func() {
			for event := range events {
				if dropped := routeDropped.Swap(0); dropped != 0 {
					writeRouteEvent(fmt.Sprintf("route dropped=%d", dropped))
				}
				writeRouteEvent(event)
			}
		}()
		return events
	})
)

// SetRouteDebugSink opts in to route diagnostics through a platform sink.
func SetRouteDebugSink(sink func(string)) {
	if sink == nil {
		routeSink.Store(nil)
		return
	}
	routeSink.Store(&sink)
}

func RouteDebugEnabled() bool { return routeEnv || routeSink.Load() != nil }

func writeRouteEvent(event string) {
	if sink := routeSink.Load(); sink != nil {
		(*sink)(Line(Debug, "route", event))
	} else if routeEnv {
		runtimeLog.Print(Line(Debug, "route", event))
	}
}

func enqueueRouteEvent(event string) {
	select {
	case routeEvents() <- event:
	default:
		routeDropped.Add(1)
	}
}

// RouteDebugf logs policy diagnostics. Arguments must already be redacted.
func RouteDebugf(format string, args ...any) {
	if RouteDebugEnabled() {
		enqueueRouteEvent("route " + fmt.Sprintf(format, args...))
	}
}

// StartRouteTrace attaches one correlation ID to a flow and its retries.
func StartRouteTrace(ctx context.Context, source string, generation uint64) context.Context {
	if !RouteDebugEnabled() || RouteTraceEnabled(ctx) {
		return ctx
	}
	trace := routeTrace{id: routeSequence.Add(1), generation: generation, source: source}
	return context.WithValue(ctx, routeTraceKey{}, trace)
}

func RouteTraceEnabled(ctx context.Context) bool {
	_, ok := ctx.Value(routeTraceKey{}).(routeTrace)
	return ok
}

// RouteTracef logs flow diagnostics. Arguments must already be redacted.
func RouteTracef(ctx context.Context, format string, args ...any) {
	if trace, ok := ctx.Value(routeTraceKey{}).(routeTrace); ok {
		prefix := fmt.Sprintf("route flow=%d policy=%d source=%s ", trace.id, trace.generation, trace.source)
		enqueueRouteEvent(prefix + fmt.Sprintf(format, args...))
	}
}

// RouteTag correlates a sensitive identifier within this process only.
func RouteTag(value string) string {
	key := routeKey()
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil)[:12])
}
