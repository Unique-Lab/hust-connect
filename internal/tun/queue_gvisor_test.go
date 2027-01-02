//go:build !linux

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type queueSink struct {
	PacketDevice
	cancel     context.CancelFunc
	ids, sizes []byte
	short      bool
}

func (d *queueSink) WritePacket(p []byte) (int, error) {
	if d.short {
		return 0, nil
	}
	d.record([][]byte{p})
	return len(p), nil
}
func (d *queueSink) record(packets [][]byte) {
	d.sizes = append(d.sizes, byte(len(packets)))
	for _, p := range packets {
		d.ids = append(d.ids, p[0])
	}
	if len(d.ids) == 5 {
		d.cancel()
	}
}

type batchSink struct {
	*queueSink
	fail bool
}

func (*batchSink) BatchSize() int { return 2 }
func (d *batchSink) WritePackets(p [][]byte) error {
	d.record(p)
	if d.fail {
		return io.ErrClosedPipe
	}
	return nil
}

func TestWriteQueued(t *testing.T) {
	for _, tc := range []struct {
		name        string
		batch, fail bool
		sizes, ids  []byte
		err         error
	}{
		{"single", false, false, []byte{1, 1, 1, 1, 1}, []byte{1, 2, 3, 4, 5}, nil},
		{"batch", true, false, []byte{2, 2, 1}, []byte{1, 2, 3, 4, 5}, nil},
		{"short", false, true, nil, nil, io.ErrShortWrite},
		{"failed batch", true, true, []byte{2}, []byte{1, 2}, io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			link := channel.New(8, 1400, "")
			defer link.Close()
			var list stack.PacketBufferList
			defer list.DecRef()
			for i := byte(1); i <= 5; i++ {
				list.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{i})}))
			}
			if n, err := link.WritePackets(list); n != 5 || err != nil {
				t.Fatal(n, err)
			}
			sink := &queueSink{cancel: cancel, short: tc.fail}
			var dev PacketDevice = sink
			if tc.batch {
				dev = &batchSink{sink, tc.fail}
			}
			err := writeQueued(ctx, link, dev)
			if err != tc.err || !bytes.Equal(sink.ids, tc.ids) || !bytes.Equal(sink.sizes, tc.sizes) {
				t.Fatal(err, sink.ids, sink.sizes)
			}
		})
	}
}
