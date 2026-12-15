// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestCDPClient(t *testing.T) (*cdpClient, io.ReadCloser, io.WriteCloser) {
	t.Helper()
	clientReader, browserWriter := io.Pipe()
	browserReader, clientWriter := io.Pipe()
	client := newCDPClient(clientReader, clientWriter)
	t.Cleanup(func() {
		client.Close()
		_ = browserWriter.Close()
	})
	return client, browserReader, browserWriter
}

func TestCDPClientCallAndEvent(t *testing.T) {
	client, browserReader, browserWriter := newTestCDPClient(t)
	done := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(browserReader)
		raw, err := reader.ReadBytes(0)
		if err != nil {
			done <- err
			return
		}
		var request struct {
			ID        int64  `json:"id"`
			Method    string `json:"method"`
			SessionID string `json:"sessionId"`
			Params    struct {
				X int `json:"x"`
			} `json:"params"`
		}
		if err := json.Unmarshal(bytes.TrimSuffix(raw, []byte{0}), &request); err != nil {
			done <- err
			return
		}
		if request.Method != "Page.getFrameTree" || request.SessionID != "session-1" || request.Params.X != 7 {
			done <- fmt.Errorf("unexpected request: %+v", request)
			return
		}
		if _, err := fmt.Fprintf(browserWriter, "{\"id\":%d,\"result\":{\"frame\":{\"id\":\"main\"}}}\x00", request.ID); err != nil {
			done <- err
			return
		}
		_, err = browserWriter.Write([]byte("{\"method\":\"Fetch.requestPaused\",\"sessionId\":\"session-1\",\"params\":{\"requestId\":\"r1\"}}\x00"))
		done <- err
	}()

	var result struct {
		Frame struct {
			ID string `json:"id"`
		} `json:"frame"`
	}
	if err := client.call(t.Context(), "session-1", "Page.getFrameTree", map[string]any{"x": 7}, &result); err != nil {
		t.Fatal(err)
	}
	if result.Frame.ID != "main" {
		t.Fatalf("frame id = %q", result.Frame.ID)
	}
	select {
	case event := <-client.Events():
		if event.Method != "Fetch.requestPaused" || event.SessionID != "session-1" {
			t.Fatalf("unexpected event: %+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("event was not delivered")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCDPClientConcurrentOutOfOrder(t *testing.T) {
	client, browserReader, browserWriter := newTestCDPClient(t)
	serverDone := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(browserReader)
		var requests []struct {
			ID     int64 `json:"id"`
			Params struct {
				Value int `json:"value"`
			} `json:"params"`
		}
		for range 2 {
			raw, err := reader.ReadBytes(0)
			if err != nil {
				serverDone <- err
				return
			}
			var request struct {
				ID     int64 `json:"id"`
				Params struct {
					Value int `json:"value"`
				} `json:"params"`
			}
			if err := json.Unmarshal(bytes.TrimSuffix(raw, []byte{0}), &request); err != nil {
				serverDone <- err
				return
			}
			requests = append(requests, request)
		}
		for i := len(requests) - 1; i >= 0; i-- {
			request := requests[i]
			if _, err := fmt.Fprintf(browserWriter, "{\"id\":%d,\"result\":{\"value\":%d}}\x00", request.ID, request.Params.Value); err != nil {
				serverDone <- err
				return
			}
		}
		serverDone <- nil
	}()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := range 2 {
		wg.Go(func() {
			var result struct {
				Value int `json:"value"`
			}
			if err := client.call(t.Context(), "", "Test.echo", map[string]any{"value": i}, &result); err != nil {
				errs <- err
				return
			}
			if result.Value != i {
				errs <- fmt.Errorf("result %d, want %d", result.Value, i)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestCDPClientCancelBlockedWrite(t *testing.T) {
	client, browserReader, _ := newTestCDPClient(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.call(ctx, "", "Test.echo", nil, nil) }()
	// Reading one byte ensures Write has started but cannot finish.
	if _, err := io.ReadFull(browserReader, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("call error = %v", err)
		}
	case <-time.After(time.Second):
		client.Close()
		<-done
		t.Fatal("call remained blocked after cancellation")
	}
}

func TestCDPClientFailures(t *testing.T) {
	t.Run("canceled context", func(t *testing.T) {
		client, _, _ := newTestCDPClient(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := client.call(ctx, "", "Test.echo", nil, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("call error = %v", err)
		}
	})

	t.Run("cancel pending request", func(t *testing.T) {
		client, browserReader, _ := newTestCDPClient(t)
		received := make(chan struct{})
		go func() {
			if _, err := bufio.NewReader(browserReader).ReadBytes(0); err == nil {
				close(received)
			}
			_, _ = io.Copy(io.Discard, browserReader)
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		go func() {
			<-received
			cancel()
		}()
		if err := client.call(ctx, "", "Test.echo", nil, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("call error = %v", err)
		}
		client.mu.Lock()
		pending := len(client.pending)
		client.mu.Unlock()
		if pending != 0 {
			t.Fatalf("pending requests after cancellation: %d", pending)
		}
	})

	t.Run("CDP error response", func(t *testing.T) {
		client, browserReader, browserWriter := newTestCDPClient(t)
		go func() {
			raw, err := bufio.NewReader(browserReader).ReadBytes(0)
			if err != nil {
				return
			}
			var request cdpRequest
			if json.Unmarshal(bytes.TrimSuffix(raw, []byte{0}), &request) != nil {
				return
			}
			_, _ = fmt.Fprintf(browserWriter, "{\"id\":%d,\"error\":{\"code\":-32000,\"message\":\"boom\",\"data\":\"detail\"}}\x00", request.ID)
		}()
		err := client.call(t.Context(), "", "Test.echo", nil, nil)
		var cdpErr *cdpError
		if !errors.As(err, &cdpErr) || cdpErr.Code != -32000 || cdpErr.Error() != "CDP error -32000: boom: detail" {
			t.Fatalf("call error = %v", err)
		}
	})

	t.Run("malformed message", func(t *testing.T) {
		client, _, browserWriter := newTestCDPClient(t)
		if _, err := io.WriteString(browserWriter, "not json\x00"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-client.Done():
		case <-time.After(time.Second):
			t.Fatal("client did not stop on malformed message")
		}
		if err := client.Err(); err == nil || !strings.Contains(err.Error(), "decode CDP message") {
			t.Fatalf("client error = %v", err)
		}
		if err := client.call(t.Context(), "", "Test.echo", nil, nil); err == nil {
			t.Fatal("call succeeded after malformed message")
		}
	})

	t.Run("pipe closed", func(t *testing.T) {
		client, _, browserWriter := newTestCDPClient(t)
		if err := browserWriter.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-client.Done():
		case <-time.After(time.Second):
			t.Fatal("client did not stop on pipe close")
		}
		if err := client.call(t.Context(), "", "Test.echo", nil, nil); !errors.Is(err, io.EOF) {
			t.Fatalf("call error = %v", err)
		}
	})
}

func TestStartBrowserErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := startBrowser(ctx, os.Args[0], nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled start error = %v", err)
	}
	if _, err := startBrowser(t.Context(), filepath.Join(t.TempDir(), "missing-browser"), nil); err == nil {
		t.Fatal("missing executable did not fail")
	}
}
