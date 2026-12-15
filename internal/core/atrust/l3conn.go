// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
)

type L3Conn struct {
	fragmentMu sync.Mutex
	fragments  map[fragmentKey]fragmentRoute
	flowRoutes sync.Map

	l3Tunnel      *DataPlane
	lookupL3Route func(netip.Addr, string, int) (L3Route, bool)
	closeCh       chan struct{}
	closeOnce     sync.Once
}

// ReadPacket transfers ownership of the next complete IP packet.
// The caller must release it or pass it to buffer.MakeWithView.
func (c *L3Conn) ReadPacket() (*buffer.View, error) {
	select {
	case packet := <-c.l3Tunnel.dataChan:
		return packet, nil
	case <-c.closeCh:
		return nil, net.ErrClosed
	case <-c.l3Tunnel.ctx.Done():
		if cause := context.Cause(c.l3Tunnel.ctx); cause != context.Canceled {
			return nil, cause
		}
		return nil, io.EOF
	}
}

func (c *L3Conn) Write(p []byte) (int, error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.ctx.Done():
		return 0, net.ErrClosed
	default:
	}
	return len(p), c.processIPV4(p)
}

func (c *L3Conn) Close() error {
	c.closeOnce.Do(func() { close(c.closeCh) })
	return nil
}

// AttachIPUpdates synchronizes the consumer with the active VIP and then
// registers it for future updates, serialized with gateway VIP refreshes.
func (c *L3Conn) AttachIPUpdates(handler func(net.IP) error) error {
	tunnel := c.l3Tunnel
	tunnel.vipMu.Lock()
	defer tunnel.vipMu.Unlock()
	if tunnel.ctx.Err() != nil {
		return net.ErrClosed
	}
	if tunnel.vip == nil {
		return errors.New("IP not available")
	}
	if err := handler(slices.Clone(tunnel.vip)); err != nil {
		return err
	}
	tunnel.applyVIP = handler
	return nil
}

func (t *DataPlane) NewL3Conn(lookup func(netip.Addr, string, int) (L3Route, bool)) *L3Conn {
	return &L3Conn{
		l3Tunnel:      t,
		lookupL3Route: lookup,
		closeCh:       make(chan struct{}),
	}
}
