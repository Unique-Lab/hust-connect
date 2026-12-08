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
	"log"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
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
	c.snapshotMu.RLock()
	defer c.snapshotMu.RUnlock()
	return c.current
}

// withSnapshot serializes a local transport publication with gateway changes.
// The publication gate excludes writers without holding snapshotMu over local
// VIP application. The callback may read snapshots but must not mutate Control
// or perform network I/O.
func (c *Control) withSnapshot(publish func(gatewaySnapshot) bool) bool {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	return publish(c.snapshot())
}

func (s gatewaySnapshot) sessionSID() (sessionTicket, error) { return s.ticket, s.sessionErr }

func (c *Control) setSessionSID(sid string, err error) {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.snapshotMu.Lock()
	defer c.snapshotMu.Unlock()
	c.current.ticket = sessionTicket{sid, c.current.ticket.generation + 1}
	c.current.sessionErr = err
}

func (c *Control) invalidateSession(generation uint64, err error) {
	c.updateSession(generation, "", err)
}

// A handshake failure can invalidate Control only if the target node is still
// desired. Active-tunnel auth failures do not need that check: the old node
// remains authoritative until a replacement is actually published.
func (c *Control) invalidateTunnelSession(generation uint64, group, addr string, err error) {
	c.updateSessionForNode(generation, "", group, addr, err)
}

func (c *Control) updateSession(generation uint64, sid string, err error) bool {
	return c.updateSessionForNode(generation, sid, "", "", err)
}

func (c *Control) updateSessionForNode(generation uint64, sid, group, addr string, err error) bool {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.snapshotMu.Lock()
	defer c.snapshotMu.Unlock()
	if c.current.ticket.generation != generation ||
		(addr != "" && c.current.nodes.nodeForGroup(group) != addr) {
		return false
	}
	c.current.ticket = sessionTicket{sid, generation + 1}
	c.current.sessionErr = err
	if err != nil {
		c.lifecycleCancel(err)
	}
	return true
}

func (c *Control) startSessionRefresh(refresh func(context.Context) (auth.LoginResult, error), data auth.ClientAuthData, save func([]byte) error, interval time.Duration) {
	c.refreshDone = make(chan struct{})
	go func() {
		defer close(c.refreshDone)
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
				c.invalidateSession(ticket.generation, fmt.Errorf("aTrust session maintenance: %w", err))
				timer.Reset(interval)
				continue
			}
			if err != nil {
				log.Printf("aTrust authConfig refresh failed: %v", err)
				timer.Reset(min(interval, time.Minute))
				continue
			}
			if !c.updateSession(ticket.generation, snapshot.SID, nil) {
				timer.Reset(interval)
				continue
			}
			log.Printf("aTrust session refreshed (SID changed: %t)", ticket.sid != snapshot.SID)
			data.Cookies = snapshot.Cookies
			if save != nil {
				encoded, err := json.Marshal(data)
				if err == nil {
					err = save(encoded)
				}
				if err != nil {
					log.Printf("Failed to save refreshed aTrust cookies: %v", err)
				}
			}
			timer.Reset(interval)
		}
	}()
}
