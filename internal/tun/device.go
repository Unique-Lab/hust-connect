// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

// PacketDevice transfers one complete raw IP packet per call. It supports one
// reader and one writer concurrently. Close unblocks both. WritePacket
// follows io.Writer ownership rules.
type PacketDevice interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) (int, error)
	MTU() uint32
	Close() error
}

// PacketBatchWriter optionally writes up to BatchSize queued packets in order.
// It must not retain the slices after returning.
type PacketBatchWriter interface {
	BatchSize() int
	WritePackets([][]byte) error
}

// TUNCloseError separates platform cleanup from the event that stopped I/O.
type TUNCloseError struct{ Err error }

func (e *TUNCloseError) Error() string { return "close TUN device: " + e.Err.Error() }
func (e *TUNCloseError) Unwrap() error { return e.Err }

func CloseTUNDevice(device PacketDevice) error {
	if err := device.Close(); err != nil {
		return &TUNCloseError{Err: err}
	}
	return nil
}
