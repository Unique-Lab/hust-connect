// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
)

type failingPackets struct {
	done   chan struct{}
	cause  error
	closed int
}

func (p *failingPackets) Done() <-chan struct{}        { return p.done }
func (p *failingPackets) Err() error                   { return p.cause }
func (p *failingPackets) Close()                       { p.closed++ }
func (p *failingPackets) Stats() atrust.TransportStats { return atrust.TransportStats{TrackedFlows: 3} }

func TestPlaneTermination(t *testing.T) {
	for _, source := range []string{"control", "reader", "close"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				control := atrust.NewControl(atrust.ControlOptions{Context: parent})
				packets := &failingPackets{done: make(chan struct{}), cause: errors.New("reader")}
				c := joinPlanes(control, dataSession{stack: packets, router: &Router{}})
				if c.Health().TrackedFlows != 3 {
					t.Fatal("missing data metrics")
				}
				want := context.Canceled
				switch source {
				case "control":
					want = errors.New("session invalid")
					cancel(want)
					close(packets.done)
				case "reader":
					want = packets.cause
					close(packets.done)
				case "close":
					c.Close()
				}
				<-c.Done()
				var wg sync.WaitGroup
				for range 8 {
					wg.Go(func() { c.Health(); c.Close() })
				}
				wg.Wait()
				if !errors.Is(c.Err(), want) || packets.closed != 1 || control.Context().Err() == nil {
					t.Fatalf("cause=%v closes=%d control=%v", c.Err(), packets.closed, control.Context().Err())
				}
			})
		})
	}
}
