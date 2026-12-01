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

	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
	"github.com/HIkaede/hust-connect/internal/core/log"
)

type sessionTicket struct {
	sid        string
	generation uint64
}

func (c *Client) sessionSID() (sessionTicket, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.ticket, c.sessionErr
}

func (c *Client) setSessionSID(sid string, err error) {
	c.sessionMu.Lock()
	c.ticket = sessionTicket{sid, c.ticket.generation + 1}
	c.sessionErr = err
	c.sessionMu.Unlock()
}

func (c *Client) invalidateSession(generation uint64, err error) {
	c.updateSession(generation, "", err)
}

func (c *Client) updateSession(generation uint64, sid string, err error) bool {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.ticket.generation != generation {
		return false
	}
	c.ticket = sessionTicket{sid, generation + 1}
	c.sessionErr = err
	if err != nil {
		c.lifecycleCancel(err)
	}
	return true
}

func (c *Client) startSessionRefresh(refresh func(context.Context) (auth.LoginResult, error), data auth.ClientAuthData, save func([]byte) error, interval time.Duration) {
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
			ticket, _ := c.sessionSID()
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
