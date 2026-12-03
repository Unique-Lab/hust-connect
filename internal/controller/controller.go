// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"sync"
)

type Status uint8

const (
	Disconnected Status = iota
	Connecting
	Connected
	Disconnecting
)

type Snapshot struct {
	Status Status
	Mode   Mode
	Err    error
}

// Controller manages one asynchronous session. Its zero value is ready to use.
type Controller struct {
	mu      sync.Mutex
	state   Snapshot
	changed chan struct{}
	active  *attempt
}

type attempt struct {
	cancel     context.CancelFunc
	done       chan struct{}
	cleanupErr error
}

func (c *Controller) State() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Changed closes on the next transition. Obtain it before reading State.
func (c *Controller) Changed() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.changed == nil {
		c.changed = make(chan struct{})
	}
	return c.changed
}

func (c *Controller) setStateLocked(state Snapshot) {
	c.state = state
	if c.changed != nil {
		close(c.changed)
		c.changed = nil
	}
}

// Start returns when the connection attempt is accepted, before it is ready.
// In TUN mode, acceptance transfers ownership of the packet device.
func (c *Controller) Start(ctx context.Context, opts Options) error {
	if opts.Mode == "" {
		opts.Mode = ModeManual
	}
	if opts.Mode == ModeTUN && opts.TUN != nil {
		config := *opts.TUN
		opts.TUN = &config
	}
	return c.startMode(ctx, opts.Mode, func(ctx context.Context, ready func()) error {
		return run(ctx, opts, ready)
	})
}

func (c *Controller) startMode(ctx context.Context, mode Mode, run func(context.Context, func()) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil {
		return errors.New("a session is already active")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	active := &attempt{cancel: cancel, done: make(chan struct{})}
	c.active = active
	c.setStateLocked(Snapshot{Status: Connecting, Mode: mode})
	go func() {
		err := run(ctx, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.state.Status == Connecting && ctx.Err() == nil {
				c.setStateLocked(Snapshot{Status: Connected, Mode: mode})
			}
		})

		c.mu.Lock()
		defer c.mu.Unlock()
		var proxyCleanup *proxyRestoreError
		if errors.As(err, &proxyCleanup) {
			active.cleanupErr = proxyCleanup
		}
		if mode == ModeTUN {
			if err == context.Canceled {
				err = nil
			}
			if ctx.Err() != nil {
				active.cleanupErr = err
			}
		} else if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			err = nil
		}
		cancel()
		c.active = nil
		c.setStateLocked(Snapshot{Status: Disconnected, Mode: mode, Err: err})
		close(active.done)
	}()
	return nil
}

// Stop cancels the session and waits for cleanup. Its context bounds the wait.
func (c *Controller) Stop(ctx context.Context) error {
	c.mu.Lock()
	active := c.active
	if active != nil && c.state.Status != Disconnecting {
		active.cancel()
		c.setStateLocked(Snapshot{Status: Disconnecting, Mode: c.state.Mode})
	}
	c.mu.Unlock()
	if active == nil {
		return nil
	}
	select {
	case <-active.done:
		if active.cleanupErr != nil {
			return active.cleanupErr
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
