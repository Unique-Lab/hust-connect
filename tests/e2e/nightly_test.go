// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func nightly(t *testing.T) {
	if os.Getenv("HUST_CONNECT_E2E_NIGHTLY") != "1" {
		t.Skip("nightly only")
	}
}

func TestNightlyRestart(t *testing.T) {
	nightly(t)
	l := newLab(t)
	s := setup(t, l, false, campusHandler(l))
	for i := range 100 {
		runCycle(t, s, i)
	}
}

func TestNightlyConcurrent(t *testing.T) { nightly(t); runPayloads(t, 32, 1000) }

func TestNightlyStream(t *testing.T) { nightly(t); streamFor(t, time.Minute) }

func TestNightlyFaults(t *testing.T) {
	nightly(t)
	for i := range 20 {
		t.Run(string(rune('A'+i)), TestCLITunnelDenied)
	}
}

func runCycle(t *testing.T, s *scenario, i int) {
	t.Helper()
	p := s.connect(t)
	s.fetch(t, fmt.Sprintf("/cycle-%d", i), 200)
	s.stop(t, p)
}

type streamOrigin struct {
	http.Handler
	duration time.Duration
}

func (o streamOrigin) ServeTunnel(c net.Conn) {
	c.SetDeadline(time.Now().Add(o.duration + 30*time.Second))
	r, err := http.ReadRequest(bufio.NewReader(io.LimitReader(c, 8192)))
	if err != nil || r.URL.Path != "/stream" {
		return
	}
	io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
	chunk := bytes.Repeat([]byte("s"), 32<<10)
	end := time.Now().Add(o.duration)
	for time.Now().Before(end) {
		if _, err := c.Write(chunk); err != nil {
			return
		}
	}
	io.WriteString(c, "done")
}

func streamFor(t *testing.T, duration time.Duration) {
	l := newLab(t)
	s := setup(t, l, false, streamOrigin{campusHandler(l), duration})
	p := s.connect(t)
	c := proxyClient(l.http)
	c.Timeout = duration + 20*time.Second
	defer c.CloseIdleConnections()
	start := time.Now()
	resp, err := c.Get(portal + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var received int64
	next := time.Second
	path := fmt.Sprintf("/proc/%d", p.cmd.Process.Pid)
	chunk := make([]byte, 32<<10)
	expected := bytes.Repeat([]byte("s"), len(chunk))
	for {
		n, err := io.ReadFull(resp.Body, chunk)
		if err == io.ErrUnexpectedEOF && string(chunk[:n]) == "done" {
			break
		}
		if err != nil || !bytes.Equal(expected, chunk) {
			t.Fatalf("invalid stream at %s: %v", time.Since(start), err)
		}
		received += int64(n)
		if time.Since(start) >= next {
			fds, err := os.ReadDir(path + "/fd")
			if err != nil {
				t.Fatal(err)
			}
			status, err := os.ReadFile(path + "/status")
			if err != nil {
				t.Fatal(err)
			}
			for line := range strings.SplitSeq(string(status), "\n") {
				if strings.HasPrefix(line, "VmRSS:") {
					s.events.add("stream", "sample", "", fmt.Sprintf("%s fd=%d active=%d", line, len(fds), s.n.Active.Load()))
				}
			}
			next += 5 * time.Second
		}
	}
	if time.Since(start) < duration {
		t.Fatal("stream ended early")
	}
	if received == 0 {
		t.Fatal("empty stream")
	}
	s.events.add("stream", "complete", "", fmt.Sprintf("%d bytes", received))
	s.stop(t, p)
}
