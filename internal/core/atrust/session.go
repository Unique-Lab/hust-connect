// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type sessionTicket struct {
	sid        string
	generation uint64
}

// A snapshot is handed to transport by value. Node maps are copied on publish
// and remain immutable for readers holding older snapshots.
type gatewaySnapshot struct {
	ticket     sessionTicket
	sessionErr error
	nodes      nodeSnapshot
}

func (c *Control) snapshot() gatewaySnapshot {
	if current := c.current.Load(); current != nil {
		return *current
	}
	return gatewaySnapshot{}
}

// publish has one writer at a time. Replace any unread revision so a
// stalled or stopped transport can never hold up either refresh worker.
func (c *Control) publish(next gatewaySnapshot) {
	c.current.Store(&next)
	select {
	case <-c.updates:
	default:
	}
	c.updates <- next
}

func (s gatewaySnapshot) sessionSID() (sessionTicket, error) { return s.ticket, s.sessionErr }

// The refresh worker is the sole ticket writer after setup.
func (c *Control) setSessionSID(sid string, err error) {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	next := c.snapshot()
	next.ticket = sessionTicket{sid, next.ticket.generation + 1}
	next.sessionErr = err
	c.publish(next)
}

func (c *Control) startSessionRefresh(refresh func(context.Context) (auth.LoginResult, error), data auth.ClientAuthData, save func([]byte, bool) error, interval time.Duration) {
	c.workers.Go(func() {
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-c.lifecycleCtx.Done():
				return
			case <-timer.C:
			}
			ticket := c.snapshot().ticket
			snapshot, err := refresh(c.lifecycleCtx)
			if c.lifecycleCtx.Err() != nil {
				return
			}
			if errors.Is(err, auth.ErrSessionInvalid) {
				cause := fmt.Errorf("aTrust session maintenance: %w", err)
				c.setSessionSID("", cause)
				c.lifecycleCancel(cause)
				return
			}
			if err != nil {
				c.recordRefresh(false)
				log.Warnf("session", "aTrust session refresh failed, retrying")
				timer.Reset(min(interval, time.Minute))
				continue
			}
			c.setSessionSID(snapshot.SID, nil)
			c.recordRefresh(true)
			log.Infof("session", "aTrust session refreshed (SID changed: %t)", ticket.sid != snapshot.SID)
			data.Cookies = snapshot.Cookies
			if err := saveSession(data, save, true); err != nil {
				log.Warnf("session", "Failed to save refreshed aTrust cookies: %v", err)
			}
			timer.Reset(interval)
		}
	})
}

func saveSession(data auth.ClientAuthData, save func([]byte, bool) error, resumed bool) error {
	if save == nil {
		return nil
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return save(encoded, resumed)
}

// RefreshSnapshot describes one complete observation. A failed attempt
// preserves both the count and timestamp of the last successful publication.
type RefreshSnapshot struct {
	Count       uint64
	LastSuccess time.Time
	Failed      bool
}

// The session refresh worker is the sole writer.
func (c *Control) recordRefresh(success bool) {
	next := c.SessionRefresh()
	next.Failed = !success
	if success {
		next.Count++
		next.LastSuccess = time.Now()
	}
	c.refresh.Store(&next)
}

func (c *Control) SessionRefresh() RefreshSnapshot {
	if s := c.refresh.Load(); s != nil {
		return *s
	}
	return RefreshSnapshot{}
}

func (c *Control) GatewayCheckFailed() bool { return c.gatewayCheckFailed.Load() }
