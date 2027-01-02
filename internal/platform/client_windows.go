// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const Supported = true

// Pin the DLL loaded from beside the elevated executable to the release bundle.
func verifyWintun() error {
	expected := map[string]string{
		"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
		"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
	}
	data, err := os.ReadFile(helperFile("wintun.dll"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != expected[runtime.GOARCH] {
		return fmt.Errorf("%w: expected Wintun 0.14.1 for %s", ErrTUNHelperProtocol, runtime.GOARCH)
	}
	return nil
}

const pipePrefix = "\\\\.\\pipe\\hust-connect-"

func helperFile(name string) string {
	exe, _ := os.Executable()
	return filepath.Join(filepath.Dir(exe), name)
}

type uplink struct {
	index uint32
	dns   netip.AddrPort
}

func defaultLink() (uplink, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return uplink{}, err
	}
	var best uint64 = 1 << 63
	var link uplink
	found := false
	for _, r := range routes {
		if r.DestinationPrefix.Prefix().Bits() != 0 {
			continue
		}
		row, e := r.InterfaceLUID.IPInterface(windows.AF_INET)
		if e != nil || !row.Connected {
			continue
		}
		cost := uint64(row.Metric) + uint64(r.Metric)
		// Prefer a physical uplink over a competing VPN's default route.
		// Retain virtual Ethernet as a fallback for guests and Hyper-V.
		iface, e := r.InterfaceLUID.Interface()
		if e != nil || iface.Type == winipcfg.IfTypeTunnel {
			continue
		}
		if iface.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface == 0 {
			cost += 1 << 40
		}
		if cost >= best {
			continue
		}
		found = true
		servers, e := r.InterfaceLUID.DNS()
		if e != nil {
			return uplink{}, e
		}
		for _, ip := range servers {
			ip = ip.Unmap()
			if ip.Is4() && ip.IsGlobalUnicast() && !linkPrefix.Contains(ip) && !domainPrefix.Contains(ip) {
				best = cost
				link = uplink{index: r.InterfaceIndex, dns: netip.AddrPortFrom(ip, 53)}
				break
			}
		}
	}
	if !found {
		return link, ErrTUNUplink
	}
	if !link.dns.IsValid() {
		return link, ErrTUNDNS
	}
	return link, nil
}

func Prepare(ctx context.Context) (Platform, error) {
	if err := ctx.Err(); err != nil {
		return Platform{}, err
	}
	for _, name := range []string{"hust-connect-tun.exe", "wintun.dll"} {
		if _, err := os.Stat(helperFile(name)); err != nil {
			return Platform{}, fmt.Errorf("%w: %s", ErrTUNHelperMissing, name)
		}
	}
	if err := verifyWintun(); err != nil {
		return Platform{}, err
	}
	link, err := defaultLink()
	if err != nil {
		return Platform{}, err
	}
	d := &net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
		var bind error
		err := c.Control(func(fd uintptr) {
			level, index := windows.IPPROTO_IP, bits.ReverseBytes32(link.index)
			if network == "tcp6" || network == "udp6" {
				level, index = windows.IPPROTO_IPV6, link.index
			}
			// IP_UNICAST_IF expects network byte order, IPV6_UNICAST_IF host order.
			bind = windows.SetsockoptInt(windows.Handle(fd), level, 31, int(index))
		})
		return errors.Join(err, bind)
	}}
	d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, link.dns.String())
	}}
	return Platform{Dialer: d, PublicDNS: link.dns, check: func(ctx context.Context) error {
		current, e := defaultLink()
		if e != nil || current != link {
			return errors.Join(ErrTUNUplink, e)
		}
		return ctx.Err()
	}}, nil
}

// SHELLEXECUTEINFOW with SEE_MASK_NOCLOSEPROCESS for peer verification and cleanup.
type shellInfo struct {
	size, mask                        uint32
	hwnd                              uintptr
	verb, file, parameters, directory *uint16
	show                              int32
	instance, idList, class, classKey uintptr
	hotkey                            uint32
	icon                              uintptr
	process                           windows.Handle
}

func elevate(name string) (windows.Handle, error) {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(helperFile("hust-connect-tun.exe"))
	args, _ := windows.UTF16PtrFromString(name + " " + strconv.Itoa(os.Getpid()))
	info := shellInfo{mask: 0x40 | 0x100 | 0x400, verb: verb, file: file, parameters: args}
	info.size = uint32(unsafe.Sizeof(info))
	ok, _, err := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return 0, ErrTUNAuthorizationCanceled
		}
		return 0, err
	}
	return info.process, nil
}

func (p Platform) Open(ctx context.Context, prefixes []netip.Prefix, domains []string) (Attachment, error) {
	cfg := tunnelConfig{Prefixes: prefixes, Domains: splitDNSSuffixes(domains)}
	if err := cfg.validate(); err != nil {
		return Attachment{}, errors.Join(ErrTUNPolicy, err)
	}
	data, err := cfg.encode()
	if err != nil {
		return Attachment{}, err
	}
	if err = p.Check(ctx); err != nil {
		return Attachment{}, err
	}
	name := pipePrefix + rand.Text()
	listener, err := listenHelper(name)
	if err != nil {
		return Attachment{}, err
	}
	defer listener.Close()
	h, err := elevate(name)
	if err != nil {
		return Attachment{}, err
	}
	success := false
	defer func() {
		if !success {
			windows.CloseHandle(h)
		}
	}()
	pid, err := windows.GetProcessId(h)
	if err != nil {
		return Attachment{}, err
	}
	startup, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	stop := context.AfterFunc(startup, func() { listener.Close() })
	defer stop()
	c, err := listener.Accept()
	if err != nil {
		return Attachment{}, err
	}
	defer func() {
		if !success {
			c.Close()
		}
	}()
	var peer uint32
	if err = windows.GetNamedPipeClientProcessId(pipeHandle(c), &peer); err != nil || peer != pid {
		return Attachment{}, ErrTUNHelperProtocol
	}
	deadline, _ := startup.Deadline()
	c.SetDeadline(deadline)
	abort := context.AfterFunc(startup, func() { c.Close() })
	defer abort()
	if _, err = c.Write(data); err != nil {
		return Attachment{}, err
	}
	var status [1]byte
	if _, err = io.ReadFull(c, status[:]); err != nil {
		return Attachment{}, err
	}
	switch status[0] {
	case 0:
	case 1:
		return Attachment{}, fmt.Errorf("%w: disconnect the other TUN or VPN, or use manual proxy mode", ErrTUNRouteConflict)
	case 4:
		return Attachment{}, ErrTUNDNSConflict
	case 5:
		return Attachment{}, ErrTUNActive
	case 6:
		return Attachment{}, ErrTUNCleanup
	case 2:
		return Attachment{}, ErrTUNDNS
	default:
		return Attachment{}, ErrDesktopTUN
	}
	if !abort() {
		return Attachment{}, startup.Err()
	}
	c.SetDeadline(time.Time{})
	success = true
	return Attachment{Packets: &pipeDevice{conn: c, process: h}, MTU: deviceMTU, DNS: dnsAddr, DomainPrefix: domainPrefix}, nil
}

func listenHelper(name string) (net.Listener, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;" + user.User.Sid.String() + ")(A;;GA;;;BA)", InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
}

func pipeHandle(c net.Conn) windows.Handle { return windows.Handle(c.(interface{ Fd() uintptr }).Fd()) }

// Bound a full batch below the pipe quota. Larger pipe queues inflated
// latency for small packets behind bulk transfers.
const pipeBatchSize = 32

type pipeDevice struct {
	reader  frameReader
	writeMu sync.Mutex
	frame   [pipeBatchSize * (deviceMTU + 2)]byte
	conn    net.Conn
	process windows.Handle
	once    sync.Once
	err     error
}

func (d *pipeDevice) Read(b []byte) (int, error) { return d.reader.read(d.conn, b) }

func (d *pipeDevice) Write(b []byte) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	frame, err := appendFrame(d.frame[:0], b)
	if err != nil {
		return 0, err
	}
	n, err := writeFrames(d.conn, frame)
	return max(0, n-2), err
}

func (*pipeDevice) BatchSize() int { return pipeBatchSize }

// WritePackets preserves the wire format. A failed write ends the session;
// retrying a partial batch would duplicate packets.
func (d *pipeDevice) WritePackets(packets [][]byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	frames := d.frame[:0]
	for _, p := range packets {
		if len(p) > cap(frames)-len(frames)-2 {
			return ErrTUNHelperProtocol
		}
		var err error
		frames, err = appendFrame(frames, p)
		if err != nil {
			return err
		}
	}
	if len(frames) == 0 {
		return nil
	}
	_, err := writeFrames(d.conn, frames)
	return err
}

func (d *pipeDevice) Close() error {
	d.once.Do(func() {
		d.conn.Close()
		defer windows.CloseHandle(d.process)
		res, err := windows.WaitForSingleObject(d.process, 30000)
		var code uint32
		if err != nil || res != windows.WAIT_OBJECT_0 || windows.GetExitCodeProcess(d.process, &code) != nil || code != 0 {
			d.err = ErrTUNCleanup
		}
	})
	return d.err
}

type frameReader struct{ input *bufio.Reader }

// peek borrows a complete payload until discard. Never reserve a Wintun
// send slot while waiting for the rest of a fragmented frame.
func (f *frameReader) peek(r io.Reader) ([]byte, error) {
	if f.input == nil {
		f.input = bufio.NewReaderSize(r, 64<<10)
	}
	h, err := f.input.Peek(2)
	if err != nil {
		if err == io.EOF && len(h) > 0 {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h))
	if n == 0 || n > deviceMTU {
		return nil, ErrTUNHelperProtocol
	}
	frame, err := f.input.Peek(n + 2)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, err
	}
	return frame[2:], nil
}

func (f *frameReader) discard(n int) { f.input.Discard(n + 2) }

func (f *frameReader) read(r io.Reader, b []byte) (int, error) {
	p, err := f.peek(r)
	if err != nil {
		return 0, err
	}
	if len(p) > len(b) {
		return 0, ErrTUNHelperProtocol
	}
	n := copy(b, p)
	f.discard(n)
	return n, nil
}

func appendFrame(dst, b []byte) ([]byte, error) {
	if len(b) == 0 || len(b) > deviceMTU {
		return dst, ErrTUNHelperProtocol
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b)))
	return append(dst, b...), nil
}

func writeFrames(w io.Writer, frame []byte) (int, error) {
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	return n, err
}
