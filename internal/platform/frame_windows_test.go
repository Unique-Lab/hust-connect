// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sort"
	"strconv"
	"testing"
	"testing/iotest"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

type frameConn struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (c frameConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c frameConn) Write(p []byte) (int, error) { return c.w.Write(p) }

type shortFrameWriter struct{}

func (shortFrameWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestFrameBoundaries(t *testing.T) {
	d := pipeDevice{conn: frameConn{r: iotest.OneByteReader(bytes.NewReader([]byte{0, 1, 7, 0, 2, 8, 9, 0})), w: shortFrameWriter{}}}
	var buf [deviceMTU]byte
	for _, want := range [][]byte{{7}, {8, 9}} {
		n, err := d.Read(buf[:])
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatal(n, err)
		}
	}
	if _, err := d.Read(buf[:]); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	for _, p := range [][]byte{nil, make([]byte, deviceMTU+1)} {
		if _, err := d.Write(p); !errors.Is(err, ErrTUNHelperProtocol) {
			t.Fatal(err)
		}
	}
	if n, err := d.Write(buf[:]); n != deviceMTU-1 || err != io.ErrShortWrite {
		t.Fatal(n, err)
	}
}

func framePipe(t testing.TB) (*pipeDevice, *pipeDevice) {
	t.Helper()
	name := pipePrefix + rand.Text()
	l, err := listenHelper(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	timeout := 5 * time.Second
	timer := time.AfterFunc(timeout, func() { l.Close() })
	defer timer.Stop()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := winio.DialPipe(name, &timeout); ch <- c }()
	a, err := l.Accept()
	b := <-ch
	if err != nil || b == nil {
		t.Fatal("pipe setup", err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return &pipeDevice{conn: a}, &pipeDevice{conn: b}
}

func TestFrameClose(t *testing.T) {
	for _, write := range []bool{false, true} {
		a, _ := framePipe(t)
		done := make(chan error, 1)
		started := make(chan struct{})
		go func() {
			var p [deviceMTU]byte
			close(started)
			for {
				var err error
				if write {
					_, err = a.Write(p[:])
				} else {
					_, err = a.Read(p[:])
				}
				if err != nil {
					done <- err
					return
				}
			}
		}()
		<-started
		select {
		case err := <-done:
			t.Fatal(err)
		case <-time.After(30 * time.Millisecond):
		}
		go a.conn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("blocked after close")
		}
	}
}

func BenchmarkWriteFrame(b *testing.B) {
	for _, size := range []int{64, 512, deviceMTU} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			d := pipeDevice{conn: frameConn{w: io.Discard}}
			p := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if n, err := d.Write(p); err != nil || n != size {
					b.Fatal(n, err)
				}
			}
		})
	}
}
func BenchmarkReadFrame(b *testing.B) {
	for _, size := range []int{64, 512, deviceMTU} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			p := make([]byte, size)
			var wire bytes.Buffer
			d := pipeDevice{conn: frameConn{w: &wire}}
			if _, err := d.Write(p); err != nil {
				b.Fatal(err)
			}
			r := bytes.NewReader(wire.Bytes())
			reader := pipeDevice{conn: frameConn{r: r}}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				r.Reset(wire.Bytes())
				if n, err := reader.Read(p); err != nil || n != size {
					b.Fatal(n, err)
				}
			}
		})
	}
}

func BenchmarkFramePipe(b *testing.B) {
	for _, size := range []int{64, 512, deviceMTU} {
		b.Run("stream/"+strconv.Itoa(size), func(b *testing.B) {
			a, c := framePipe(b)
			p := make([]byte, size)
			done := make(chan error, 1)
			go func() {
				q := make([]byte, size)
				for i := 0; i < b.N; i++ {
					if _, err := c.Write(q); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if n, err := a.Read(p); err != nil || n != size {
					b.Fatal(n, err)
				}
			}
			if err := <-done; err != nil {
				b.Fatal(err)
			}
		})
	}
	b.Run("roundtrip64", func(b *testing.B) {
		a, c := framePipe(b)
		p := make([]byte, 64)
		// time.Now can have coarser resolution than a local pipe round trip on Windows.
		kernel := windows.NewLazySystemDLL("kernel32.dll")
		counter := kernel.NewProc("QueryPerformanceCounter")
		var freq, start, end int64
		kernel.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&freq)))
		samples := make([]int64, 0, b.N)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			counter.Call(uintptr(unsafe.Pointer(&start)))
			if _, err := a.Write(p); err != nil {
				b.Fatal(err)
			}
			if _, err := c.Read(p); err != nil {
				b.Fatal(err)
			}
			if _, err := c.Write(p); err != nil {
				b.Fatal(err)
			}
			if _, err := a.Read(p); err != nil {
				b.Fatal(err)
			}
			counter.Call(uintptr(unsafe.Pointer(&end)))
			samples = append(samples, (end-start)*1e9/freq)
		}
		b.StopTimer()
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		b.ReportMetric(float64(samples[len(samples)*99/100]), "ns/p99")
	})
}

type queuedPackets struct {
	packet              []byte
	remaining, released int
	event               windows.Handle
}

func (s *queuedPackets) ReadWaitEvent() windows.Handle { return s.event }
func (s *queuedPackets) ReceivePacket() ([]byte, error) {
	if s.remaining == 0 {
		return nil, windows.ERROR_NO_MORE_ITEMS
	}
	s.remaining--
	return s.packet, nil
}
func (s *queuedPackets) ReleaseReceivePacket([]byte) { s.released++ }

func newQueue(t testing.TB, n, size int) (*queuedPackets, windows.Handle) {
	t.Helper()
	stop, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(stop) })
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(event) })
	p := make([]byte, size)
	p[0] = 0x45
	return &queuedPackets{packet: p, remaining: n, event: event}, stop
}

type checkRelease struct {
	t   *testing.T
	s   *queuedPackets
	err error
}

func (w checkRelease) Write(p []byte) (int, error) {
	if w.s.released != 1 {
		w.t.Fatal("packet retained during write")
	}
	clear(w.s.packet)
	if !bytes.Equal(p, []byte{0, 2, 0x45, 0}) {
		w.t.Fatal(p)
	}
	return 0, w.err
}

func TestAdapterRelease(t *testing.T) {
	for _, err := range []error{io.ErrShortWrite, net.ErrClosed, windows.ERROR_NO_DATA} {
		s, stop := newQueue(t, 1, 2)
		got := fromAdapter(checkRelease{t, s, err}, s, stop)
		if err == io.ErrShortWrite && got != err || err != io.ErrShortWrite && got != nil {
			t.Fatal(err, got)
		}
	}
	s, stop := newQueue(t, 1, deviceMTU+1)
	if err := fromAdapter(io.Discard, s, stop); err != ErrTUNHelperProtocol || s.released != 1 {
		t.Fatal(err, s.released)
	}
}

func BenchmarkAdapterPipe(b *testing.B) {
	for _, size := range []int{64, 512, deviceMTU} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			a, c := framePipe(b)
			s, stop := newQueue(b, b.N, size)
			p := make([]byte, size)
			done := make(chan error, 1)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			go func() { err := fromAdapter(c.conn, s, stop); c.conn.Close(); done <- err }()
			for i := 0; i < b.N; i++ {
				if n, err := a.Read(p); err != nil || n != size || p[0] != 0x45 {
					b.Fatal(n, err)
				}
			}
			if err := <-done; err != nil || s.released != b.N {
				b.Fatal(err, s.released)
			}
		})
	}
}

type batchRecorder struct {
	sizes []int
	bytes.Buffer
}

func (w *batchRecorder) Write(p []byte) (int, error) {
	w.sizes = append(w.sizes, len(p))
	return w.Buffer.Write(p)
}

func TestAdapterBatch(t *testing.T) {
	const total = 2*pipeBatchSize + 1
	s, stop := newQueue(t, total, deviceMTU)
	var w batchRecorder
	if err := fromAdapter(&w, s, stop); err != nil {
		t.Fatal(err)
	}
	if len(w.sizes) != 3 || w.sizes[0] != pipeBatchSize*(deviceMTU+2) || w.sizes[1] != w.sizes[0] || w.sizes[2] != deviceMTU+2 || s.released != total {
		t.Fatal(w.sizes, s.released)
	}
	var r frameReader
	var p [deviceMTU]byte
	for i := 0; i < total; i++ {
		n, err := r.read(&w, p[:])
		if err != nil || !bytes.Equal(p[:n], s.packet) {
			t.Fatal(i, n, err)
		}
	}
	if _, err := r.read(&w, p[:]); err != io.EOF {
		t.Fatal(err)
	}
}

type congestedAdapter struct {
	*queuedPackets
	attempts, overflows int
	sent                []byte
}

func (s *congestedAdapter) AllocateSendPacket(n int) ([]byte, error) {
	s.attempts++
	if s.attempts == 2 {
		s.overflows++
		return nil, windows.ERROR_BUFFER_OVERFLOW
	}
	return make([]byte, n), nil
}
func (s *congestedAdapter) SendPacket(p []byte) { s.sent = append(s.sent, p[1]) }

func TestPumpOverflow(t *testing.T) {
	a, c := framePipe(t)
	q, _ := newQueue(t, 0, 20)
	s := &congestedAdapter{queuedPackets: q}
	done := make(chan error, 1)
	go func() { done <- pump(c.conn, s) }()
	p := make([]byte, 20)
	p[0] = 0x45
	for i := byte(1); i <= 3; i++ {
		p[1] = i
		if _, err := a.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	a.conn.Close()
	select {
	case err := <-done:
		if err != nil || s.attempts != 3 || s.overflows != 1 || !bytes.Equal(s.sent, []byte{1, 3}) {
			t.Fatal(err, s.attempts, s.overflows, s.sent)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pump failed to stop")
	}
}

func TestConcurrentFrameWrites(t *testing.T) {
	a, c := framePipe(t)
	done := make(chan error, 2)
	for _, id := range []byte{1, 2} {
		go func() {
			p := bytes.Repeat([]byte{id}, deviceMTU)
			for range 256 {
				if _, err := a.Write(p); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	var counts [3]int
	var p [deviceMTU]byte
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for range 512 {
		n, err := c.Read(p[:])
		if err != nil || n != len(p) || p[0] < 1 || p[0] > 2 || !bytes.Equal(p[:], bytes.Repeat(p[:1], len(p))) {
			t.Fatal("corrupt frame", n, err)
		}
		counts[p[0]]++
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if counts[1] != 256 || counts[2] != 256 {
		t.Fatal(counts)
	}
}

func TestWritePackets(t *testing.T) {
	var w batchRecorder
	d := pipeDevice{conn: frameConn{w: &w}}
	if err := d.WritePackets([][]byte{{1}, nil}); err != ErrTUNHelperProtocol || w.Len() != 0 {
		t.Fatal(err, w.Len())
	}
	if err := d.WritePackets([][]byte{{1}, {2, 3}}); err != nil || len(w.sizes) != 1 || !bytes.Equal(w.Bytes(), []byte{0, 1, 1, 0, 2, 2, 3}) {
		t.Fatal(err, w.sizes, w.Bytes())
	}
	d.conn = frameConn{w: shortFrameWriter{}}
	if err := d.WritePackets([][]byte{{1}, {2}}); err != io.ErrShortWrite {
		t.Fatal(err)
	}
}

func TestFrameRefill(t *testing.T) {
	var wire bytes.Buffer
	for i := 0; i < 100; i++ {
		p := bytes.Repeat([]byte{byte(i)}, deviceMTU-i)
		frame, err := appendFrame(nil, p)
		if err != nil {
			t.Fatal(err)
		}
		wire.Write(frame)
	}
	wire.Write([]byte{0, 1})
	var r frameReader
	for i := 0; i < 100; i++ {
		p, err := r.peek(&wire)
		if err != nil || !bytes.Equal(p, bytes.Repeat([]byte{byte(i)}, deviceMTU-i)) {
			t.Fatal(i, len(p), err)
		}
		r.discard(len(p))
	}
	if _, err := r.peek(&wire); err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
}
