// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// RunWindowsHelper owns all elevated resources. Closing the parent pipe also
// ends the session if the desktop crashes without explicitly disconnecting.
func RunWindowsHelper(args []string) error {
	if len(args) == 1 && args[0] == "--recover-dns" {
		if !windows.GetCurrentProcessToken().IsElevated() {
			return windows.ERROR_ACCESS_DENIED
		}
		return withDNS(func(*dnsSession) error { return nil })
	}
	if len(args) != 2 || !strings.HasPrefix(args[0], pipePrefix) || strings.ContainsAny(strings.TrimPrefix(args[0], pipePrefix), "\\/") {
		return ErrTUNHelperProtocol
	}
	parent, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := winio.DialPipeContext(ctx, args[0])
	if err != nil {
		return err
	}
	defer c.Close()
	var pid uint32
	if windows.GetNamedPipeServerProcessId(pipeHandle(c), &pid) != nil || uint64(pid) != parent {
		return ErrTUNHelperProtocol
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	cfg, err := readConfig(c)
	if err != nil {
		return err
	}
	c.SetDeadline(time.Time{})
	ready := false
	err = withDNS(func(dns *dnsSession) error { return serveWindows(c, cfg, &ready, dns) })
	if !ready {
		status := byte(3)
		if errors.Is(err, ErrTUNCleanup) {
			status = 6
		} else if errors.Is(err, ErrTUNDNSConflict) {
			status = 4
		} else if errors.Is(err, ErrTUNActive) {
			status = 5
		} else if errors.Is(err, ErrTUNRouteConflict) {
			status = 1
		} else if errors.Is(err, ErrTUNDNS) {
			status = 2
		}
		c.Write([]byte{status})
	}
	return err
}

func withDNS(run func(*dnsSession) error) (result error) {
	// Serialize cleanup and installation, including recovery of stale NRPT rules.
	name, _ := windows.UTF16PtrFromString("Global\\HustConnect-TUN-v1")
	guard, err := windows.CreateMutex(nil, false, name)
	if guard != 0 {
		defer windows.CloseHandle(guard)
	}
	if err != nil {
		return errors.Join(ErrTUNActive, err)
	}
	dns, err := startDNS(nrptScript, guard)
	if err != nil {
		return err
	}
	defer func() {
		if err := dns.close(); err != nil {
			// If the DNS process itself died, retry cleanup under the same guard.
			recovery, e := startDNS(nrptScript, guard)
			if e == nil {
				e = recovery.close()
			}
			if e != nil {
				result = errors.Join(result, err, e)
			}
		}
	}()
	return run(dns)
}

func serveWindows(c net.Conn, cfg tunnelConfig, ready *bool, dns *dnsSession) (result error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return err
	}
	wanted := map[netip.Prefix]bool{domainPrefix: true}
	for _, p := range cfg.Prefixes {
		wanted[p] = true
	}
	for _, r := range routes {
		p := r.DestinationPrefix.Prefix()
		if routeConflict(p, wanted) {
			return ErrTUNRouteConflict
		}
	}
	if err := verifyWintun(); err != nil {
		return err
	}
	if err = dns.check(cfg.Domains); err != nil {
		return err
	}
	guid, err := windows.GUIDFromString("{7457AD58-A2BD-4ADC-9650-CEB49A0044C6}")
	if err != nil {
		return err
	}
	adapter, err := wintun.CreateAdapter("HUST Connect", "HUST Connect", &guid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, adapter.Close()) }()
	session, err := adapter.StartSession(4 << 20)
	if err != nil {
		return err
	}
	defer session.End()
	luid := winipcfg.LUID(adapter.LUID())
	row, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	row.NLMTU = deviceMTU
	row.DadTransmits = 0
	if err = row.Set(); err != nil {
		return err
	}
	if err = luid.AddIPAddress(linkPrefix); err != nil {
		return err
	}
	for p := range wanted {
		if err = luid.AddRoute(p, netip.IPv4Unspecified(), 0); err != nil {
			return errors.Join(ErrTUNRouteConflict, err)
		}
	}
	if err = dns.install(); err != nil {
		return err
	}
	if _, err = c.Write([]byte{0}); err != nil {
		return err
	}
	*ready = true
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-dns.done:
			c.Close()
		case <-stop:
		}
	}()
	return pump(c, session)
}

func routeConflict(existing netip.Prefix, wanted map[netip.Prefix]bool) bool {
	if existing.Bits() <= 0 {
		return false
	}
	if existing.Overlaps(linkPrefix.Masked()) {
		return true
	}
	for p := range wanted {
		if existing.Overlaps(p) {
			return true
		}
	}
	return false
}

type adapterSession interface {
	packetReceiver
	AllocateSendPacket(int) ([]byte, error)
	SendPacket([]byte)
}

func pump(c net.Conn, s adapterSession) error {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(stop)
	done := make(chan error, 1)
	go func() {
		err := fromAdapter(c, s, stop)
		c.Close()
		done <- err
	}()
	var reader frameReader
	for {
		b, e := reader.peek(c)
		if e != nil {
			if !pipeClosed(e) {
				err = e
			}
			break
		}
		if len(b) < 20 || b[0]>>4 != 4 {
			reader.discard(len(b))
			continue
		}
		packet, e := s.AllocateSendPacket(len(b))
		if errors.Is(e, windows.ERROR_BUFFER_OVERFLOW) {
			reader.discard(len(b))
			continue
		}
		if e != nil {
			err = e
			break
		}
		copy(packet, b)
		reader.discard(len(b))
		s.SendPacket(packet)
	}
	windows.SetEvent(stop)
	c.Close()
	return errors.Join(err, <-done)
}

func pipeClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, os.ErrClosed) || errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)
}

type packetReceiver interface {
	ReadWaitEvent() windows.Handle
	ReceivePacket() ([]byte, error)
	ReleaseReceivePacket([]byte)
}

func fromAdapter(w io.Writer, s packetReceiver, stop windows.Handle) error {
	// Drain only packets already queued. Never wait for another packet to fill a batch.
	const batchSize = pipeBatchSize
	var buf [batchSize * (deviceMTU + 2)]byte
	events := []windows.Handle{stop, s.ReadWaitEvent()}
	for {
		frames := buf[:0]
		for i := 0; i < batchSize; i++ {
			packet, err := s.ReceivePacket()
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				if len(frames) > 0 {
					break
				}
				index, e := windows.WaitForMultipleObjects(events, false, windows.INFINITE)
				if e != nil || index == windows.WAIT_OBJECT_0 {
					return e
				}
				break
			}
			if err != nil {
				return err
			}
			if len(packet) > 0 && packet[0]>>4 == 4 {
				frames, err = appendFrame(frames, packet)
			}
			// Return the Wintun ring slot before a potentially blocking pipe write.
			s.ReleaseReceivePacket(packet)
			if err != nil {
				return err
			}
		}
		if len(frames) == 0 {
			continue
		}
		if _, err := writeFrames(w, frames); err != nil {
			if pipeClosed(err) {
				return nil
			}
			return err
		}
	}
}
