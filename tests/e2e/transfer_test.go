// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
)

type secureOrigin struct {
	http.Handler
	cert tls.Certificate
}

func (o *secureOrigin) ServeTunnel(c net.Conn) {
	inner := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{o.cert}})
	defer inner.Close()
	if inner.Handshake() == nil {
		serveOrigin(inner, o.Handler)
	}
}

func checkBody(t *testing.T, c *http.Client, base, path string) {
	t.Helper()
	r, err := c.Get(base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil || r.StatusCode != 200 || string(b) != "campus:"+path {
		t.Fatalf("invalid response %d: %v", r.StatusCode, err)
	}
}

func blockingOrigin(l *lab, mode string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode != "idle" {
			w.Header().Set("Content-Length", "1073741824")
		}
		io.WriteString(w, "begin")
		if mode == "idle" {
			return
		}
		w.(http.Flusher).Flush()
		if mode == "download" {
			w.Write(make([]byte, 64<<10))
		}
		if mode == "slow-reader" {
			chunk := make([]byte, 65536)
			for range 16383 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}
		select {
		case <-r.Context().Done():
		case <-l.events.t.Context().Done():
		}
	})
}

func runPayloads(t *testing.T, workers, total int) {
	l := newLab(t)
	var seen sync.Map
	s := setup(t, l, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		path := r.URL.Path
		if _, dup := seen.LoadOrStore(path, true); dup || err != nil || r.Method != "POST" || int64(len(b)) != r.ContentLength || r.Header.Get("X-Checksum") != fmt.Sprintf("%x", sha256.Sum256(b)) || !bytes.HasPrefix(b, []byte(path+"|")) {
			t.Error("duplicate or corrupt POST")
			w.WriteHeader(400)
			return
		}
		l.events.add("service", "hit", path, "ok")
		for len(b) > 0 {
			n := min(8192, len(b))
			if _, err := w.Write(b[:n]); err != nil {
				t.Errorf("write %s: %v", path, err)
				return
			}
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("flush %s: %v", path, err)
				return
			}
			b = b[n:]
		}
	}))
	p := s.connect(t)
	c := proxyClient(l.http)
	defer c.CloseIdleConnections()
	send := func(i int) {
		path := fmt.Sprintf("/post-%d", i)
		payload := bytes.Repeat([]byte(path+"|"), 4096+i%256)
		req, err := http.NewRequest("POST", portal+path, bytes.NewReader(payload))
		if err != nil {
			t.Error(err)
			return
		}
		req.Header.Set("X-Checksum", fmt.Sprintf("%x", sha256.Sum256(payload)))
		resp, err := c.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil || resp.StatusCode != 200 || !bytes.Equal(b, payload) {
			t.Errorf("payload mismatch for %s: status=%d bytes=%d want=%d err=%v", path, resp.StatusCode, len(b), len(payload), err)
		}
	}
	send(0)
	send(1)
	if l.events.count("node", "tcp") != 1 {
		t.Fatal("expected upstream keep-alive reuse")
	}
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			for i := worker + 2; i < total; i += workers {
				send(i)
			}
		})
	}
	wg.Wait()
	c.CloseIdleConnections()
	s.stop(t, p)
	if l.events.count("service", "hit") != total {
		t.Fatal("incorrect POST count")
	}
}
