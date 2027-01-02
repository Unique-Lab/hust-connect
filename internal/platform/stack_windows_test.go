// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"github.com/Unique-Lab/hust-connect/internal/tun"
	"golang.org/x/net/dns/dnsmessage"
)

type testPipeDevice struct{ *pipeDevice }

func (d testPipeDevice) ReadPacket(p []byte) (int, error)  { return d.Read(p) }
func (d testPipeDevice) WritePacket(p []byte) (int, error) { return d.Write(p) }
func (d testPipeDevice) MTU() uint32                       { return deviceMTU }
func (d testPipeDevice) Close() error                      { return d.conn.Close() }

func startTestPipe(t testing.TB, local netip.Addr) *pipeDevice {
	t.Helper()
	a, c := framePipe(t)
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- tun.Run(ctx, testPipeDevice{a}, tun.Options{LocalAddr: local, DNS: dnsAddr, DomainPrefix: domainPrefix}, func() { close(ready) }, 0,
			func(context.Context, string) ([]netip.Addr, bool, time.Duration, error) {
				return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, false, time.Minute, nil
			}, nil, nil)
	}()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("startup timeout")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("shutdown timeout")
		}
	})
	c.conn.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

func BenchmarkWindowsPipeDNS(b *testing.B) {
	local := linkPrefix.Addr()
	c := startTestPipe(b, local)
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 17, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("test.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := m.Pack()
	if err != nil {
		b.Fatal(err)
	}
	p := dnsutil.EncodeUDPIPv4(local, dnsAddr, 45678, 53, wire)
	var buf [deviceMTU]byte
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.Write(p); err != nil {
			b.Fatal(err)
		}
		n, err := c.Read(buf[:])
		if err != nil {
			b.Fatal(err)
		}
		_, _, sp, dp, data, ok := dnsutil.DecodeUDPIPv4(buf[:n])
		if !ok || sp != 53 || dp != 45678 || len(data) < 12 || binary.BigEndian.Uint16(data) != 17 || binary.BigEndian.Uint16(data[6:]) != 1 {
			b.Fatal("invalid DNS reply", n)
		}
	}
}
