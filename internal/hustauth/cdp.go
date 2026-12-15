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
	"sync"
)

var errTooManyBrowserRequests = errors.New("too many browser authorization requests")

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

func (e *cdpError) Error() string {
	if e.Data != "" {
		return fmt.Sprintf("CDP error %d: %s: %s", e.Code, e.Message, e.Data)
	}
	return fmt.Sprintf("CDP error %d: %s", e.Code, e.Message)
}

type cdpMessage struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpError       `json:"error,omitempty"`
}

type cdpRequest struct {
	ID        int64  `json:"id"`
	Method    string `json:"method"`
	Params    any    `json:"params,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
}

// cdpClient is a minimal Chrome DevTools Protocol client over a pair of pipes.
type cdpClient struct {
	reader io.ReadCloser
	writer io.WriteCloser

	writeMu sync.Mutex
	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan cdpMessage
	events  chan cdpMessage
	err     error
	once    sync.Once
	done    chan struct{}
}

func newCDPClient(reader io.ReadCloser, writer io.WriteCloser) *cdpClient {
	c := &cdpClient{
		reader:  reader,
		writer:  writer,
		pending: make(map[int64]chan cdpMessage),
		events:  make(chan cdpMessage, 16),
		done:    make(chan struct{}),
	}
	go c.readLoop()
	return c
}

func (c *cdpClient) readLoop() {
	br := bufio.NewReaderSize(c.reader, 64<<10)
	for {
		raw, err := br.ReadBytes(0)
		if err != nil {
			if err == io.EOF && len(raw) > 0 {
				err = io.ErrUnexpectedEOF
			}
			c.fail(err)
			return
		}
		raw = bytes.TrimSuffix(raw, []byte{0})
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var msg cdpMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			c.fail(fmt.Errorf("decode CDP message: %w", err))
			return
		}
		if msg.ID != 0 {
			c.mu.Lock()
			ch := c.pending[msg.ID]
			delete(c.pending, msg.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- msg
			}
			continue
		}
		select {
		case c.events <- msg:
		default:
			c.fail(errTooManyBrowserRequests)
			return
		}
	}
}

func (c *cdpClient) call(ctx context.Context, sessionID, method string, params, result any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ch := make(chan cdpMessage, 1)
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	c.nextID++
	id := c.nextID
	c.pending[id] = ch
	c.mu.Unlock()

	payload, err := json.Marshal(cdpRequest{ID: id, Method: method, Params: params, SessionID: sessionID})
	if err != nil {
		c.forget(id)
		return err
	}
	payload = append(payload, 0)
	// Canceling a partial write must terminate the pipe to preserve message framing.
	stop := context.AfterFunc(ctx, func() {
		c.fail(ctx.Err())
		c.Close()
	})
	err = c.write(payload)
	stop()
	if ctx.Err() != nil {
		c.forget(id)
		return ctx.Err()
	}
	if err != nil {
		c.forget(id)
		c.fail(err)
		return err
	}
	select {
	case msg := <-ch:
		if msg.Error != nil {
			return msg.Error
		}
		if result != nil && len(msg.Result) != 0 {
			if err := json.Unmarshal(msg.Result, result); err != nil {
				return fmt.Errorf("decode %s result: %w", method, err)
			}
		}
		return nil
	case <-c.done:
		return c.failure()
	case <-ctx.Done():
		c.forget(id)
		return ctx.Err()
	}
}

func (c *cdpClient) forget(id int64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

func (c *cdpClient) write(payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	for len(payload) > 0 {
		n, err := c.writer.Write(payload)
		if err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}

func (c *cdpClient) fail(err error) {
	if err == nil {
		err = io.EOF
	}
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.pending = nil
	c.mu.Unlock()
	c.once.Do(func() { close(c.done) })
}

func (c *cdpClient) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		return io.EOF
	}
	return c.err
}

func (c *cdpClient) Done() <-chan struct{} { return c.done }

func (c *cdpClient) Err() error { return c.failure() }

func (c *cdpClient) Events() <-chan cdpMessage { return c.events }

func (c *cdpClient) Close() {
	c.fail(io.EOF)
	_ = c.reader.Close()
	_ = c.writer.Close()
}
