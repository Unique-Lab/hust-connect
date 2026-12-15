// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

// Both transports write a complete frame in one TLS write. Only the
// synchronous writer borrows this storage. Frame lengths are 16-bit.
type dataFrame struct{ payload []byte }

var framePool = sync.Pool{New: func() any { return new(dataFrame) }}

func getFrame(size int) *dataFrame {
	f := framePool.Get().(*dataFrame)
	if cap(f.payload) < size {
		f.payload = make([]byte, size)
	}
	f.payload = f.payload[:size]
	return f
}

func writeFull(writer io.Writer, data []byte) error {
	n, err := writer.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func readSizedPayload(reader io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func appendSizedPayload(prefix, payload []byte) ([]byte, error) {
	if len(payload) > 0xFFFF {
		return nil, fmt.Errorf("tunnel payload too large: %d bytes", len(payload))
	}
	return append(binary.BigEndian.AppendUint16(prefix, uint16(len(payload))), payload...), nil
}

// appendRequestSignature replaces the empty trailing signature field without
// re-encoding the signed JSON. Callers fall back to json.Marshal if the field
// order changes.
func appendRequestSignature(unsigned []byte, signature string) ([]byte, bool) {
	const emptySignatureTail = `"xRequestSig":""}`
	if !bytes.HasSuffix(unsigned, []byte(emptySignatureTail)) {
		return nil, false
	}
	prefix := unsigned[:len(unsigned)-len(emptySignatureTail)+len(`"xRequestSig":`)]
	signed := append(prefix, '"')
	signed = append(signed, signature...)
	return append(signed, '"', '}'), true
}

func parseTunnelAuthResponse(transport string, payload []byte) error {
	var response struct {
		Code    int64  `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(payload, &response); err != nil {
		return fmt.Errorf("failed to parse %s tunnel auth response: %w", strings.ToLower(transport), err)
	}
	if auth.IsSessionInvalidCode(response.Code) {
		return fmt.Errorf("%s tunnel authentication (code %d): %w", transport, response.Code, auth.ErrSessionInvalid)
	}
	if response.Code != 0 {
		return fmt.Errorf("%s tunnel authentication failed (code %d): %s", strings.ToLower(transport), response.Code, response.Message)
	}
	return nil
}
