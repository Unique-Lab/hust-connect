// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"sync"

	"github.com/Unique-Lab/hust-connect/internal/core"
)

type Status uint8

const (
	Disconnected Status = iota
	Connecting
	Connected
	Disconnecting
)

type Snapshot struct {
	Diagnostics   Diagnostics
	Health        Health
	Status        Status
	Mode          Mode  // requested mode
	EffectiveMode Mode  // actual mode once connected
	ProxyIssue    error // nonfatal setup or rollback warning
	Err           error
	CleanupErr    error // retained if the session finished before Stop could join it
}

// Controller manages one asynchronous session. Its zero value is ready to use.
type Controller struct {
	mu      sync.Mutex
	state   Snapshot
	changed chan struct{}
	active  *attempt
}

type attempt struct {
	terminal   Diagnostics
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
func (c *Controller) Start(ctx context.Context, opts Options) error {
	if opts.Mode == "" {
		opts.Mode = ModeManual
	}
	if opts.Mode == ModeTUN && opts.TUN != nil {
		config := *opts.TUN
		opts.TUN = &config
	}
	return c.startMode(ctx, opts.Mode, func(ctx context.Context, publish func(Snapshot)) error {
		notify := opts.OnDiagnostics
		opts.OnDiagnostics = func(d Diagnostics) {
			c.mu.Lock()
			// Publish terminal metrics atomically with Disconnected. Running
			// travels with the ready snapshot, never with Connecting.
			if d.Stage == "stopped" {
				c.active.terminal = d
			} else if d.Stage != "running" && c.state.Status == Connecting {
				state := c.state
				state.Diagnostics = d
				c.setStateLocked(state)
			}
			c.mu.Unlock()
			if notify != nil {
				notify(d)
			}
		}
		return Run(ctx, opts, publish)
	})
}

func (c *Controller) startMode(ctx context.Context, mode Mode, run func(context.Context, func(Snapshot)) error) error {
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
		err := run(ctx, func(result Snapshot) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if ctx.Err() == nil {
				c.setStateLocked(result)
			}
		})

		c.mu.Lock()
		defer c.mu.Unlock()
		var proxyCleanup *proxyRestoreError
		var tunCleanup *core.TUNCloseError
		var connCleanup *ConnectionCloseError
		// Keep all cleanup failures for Stop, without returning the original
		// connection failure to a caller that only waited for teardown.
		if errors.As(err, &proxyCleanup) {
			active.cleanupErr = proxyCleanup
		}
		if errors.As(err, &tunCleanup) {
			active.cleanupErr = errors.Join(active.cleanupErr, tunCleanup)
		}
		if errors.As(err, &connCleanup) {
			active.cleanupErr = errors.Join(active.cleanupErr, connCleanup)
		}
		if active.cleanupErr == nil && (ctx.Err() != nil || mode == ModeTUN) && IsOnlyCanceled(err) {
			err = nil
		}
		cancel()
		c.active = nil
		c.setStateLocked(Snapshot{Diagnostics: active.terminal, Status: Disconnected, Mode: mode, Err: err, CleanupErr: active.cleanupErr})
		close(active.done)
	}()
	return nil
}

// Stop cancels the session and waits for cleanup. Its context bounds the wait.
// Until the next Start, late callers get the last cleanup result as well.
func (c *Controller) Stop(ctx context.Context) error {
	c.mu.Lock()
	active := c.active
	if active == nil {
		err := c.state.CleanupErr
		c.mu.Unlock()
		return err
	}
	if c.state.Status != Disconnecting {
		active.cancel()
		state := c.state
		state.Status = Disconnecting
		c.setStateLocked(state)
	}
	c.mu.Unlock()
	select {
	case <-active.done:
		return active.cleanupErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// IsOnlyCanceled preserves cleanup errors joined with a normal interrupt.
func IsOnlyCanceled(err error) bool {
	switch err.(type) {
	case *core.TUNCloseError, *ConnectionCloseError, *proxyRestoreError:
		return false
	}
	if err == context.Canceled {
		return true
	}
	switch err := err.(type) {
	case interface{ Unwrap() []error }:
		causes := err.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !IsOnlyCanceled(cause) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return IsOnlyCanceled(err.Unwrap())
	default:
		return errors.Is(err, context.Canceled)
	}
}
