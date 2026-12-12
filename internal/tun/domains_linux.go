//go:build linux && !android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Each record permanently reserves prefix base + record number (one-based).
// Only digests survive reconnect. A current, successful DNS lookup is still
// required to activate reverse routing for the same hostname.
const recordSize = sha256.Size + 4
const domainHeader = "HCTUN1\n"

var errInvalidStore = errors.New("invalid TUN address reservations")

type domainStore struct {
	file     *os.File
	slots    map[[sha256.Size]byte]netip.Addr
	next     netip.Addr
	limit    int
	writeErr error
}

func (dns *tunDNS) configureDomains(opts Options) (func(), error) {
	dir := opts.DomainStateDir
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, fmt.Sprintf("domains-%s-%d.bin", dns.prefix.Addr(), dns.prefix.Bits()))
	flags := os.O_RDWR | os.O_APPEND | unix.O_NOFOLLOW | unix.O_NONBLOCK
	f, err := os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0600)
	created := err == nil
	if errors.Is(err, os.ErrExist) {
		f, err = os.OpenFile(path, flags, 0)
	}
	if err != nil {
		return nil, err
	}
	closeStore := func() { _ = f.Close() }
	store := &domainStore{
		file:  f,
		slots: make(map[[sha256.Size]byte]netip.Addr),
		next:  dns.prefix.Addr().Next(),
		limit: min(4096, (1<<(32-dns.prefix.Bits()))-2),
	}
	if err := store.load(created, dir); err != nil {
		closeStore()
		return nil, fmt.Errorf("open TUN address reservations: %w", err)
	}
	dns.reserve = store.reserve
	dns.onDomainError = opts.OnDomainError
	return closeStore, nil
}

func (s *domainStore) load(created bool, dir string) error {
	if err := unix.Flock(int(s.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	info, err := s.file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errInvalidStore
	}
	if created {
		if _, err := s.file.WriteString(domainHeader); err != nil {
			return err
		}
	}
	// An earlier process may have died between append and sync. Reconfirm
	// durability before activating any of the reservations it left behind.
	if err := s.file.Sync(); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return err
	}
	if created {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(s.file, int64(len(domainHeader)+s.limit*recordSize+1)))
	if err != nil {
		return err
	}
	if len(data) < len(domainHeader) || string(data[:len(domainHeader)]) != domainHeader {
		return errInvalidStore
	}
	data = data[len(domainHeader):]
	if len(data)%recordSize != 0 {
		return errInvalidStore
	}
	for len(data) > 0 {
		key := [sha256.Size]byte(data)
		if s.slots[key].IsValid() || binary.BigEndian.Uint32(data[sha256.Size:]) != slotChecksum(len(s.slots), key) {
			return errInvalidStore
		}
		s.slots[key] = s.next
		s.next = s.next.Next()
		data = data[recordSize:]
	}
	return nil
}

func slotChecksum(index int, key [sha256.Size]byte) uint32 {
	return crc32.Update(uint32(index), crc32.IEEETable, key[:])
}

func (s *domainStore) reserve(host string) (netip.Addr, error) {
	key := sha256.Sum256([]byte(host))
	if ip := s.slots[key]; ip.IsValid() {
		return ip, nil
	}
	if len(s.slots) >= s.limit {
		return netip.Addr{}, ErrDomainCapacity
	}
	// A short write or failed sync leaves the tail uncertain. Never append
	// another record or publish that slot in this attachment after an error.
	if s.writeErr == nil {
		record := binary.BigEndian.AppendUint32(key[:], slotChecksum(len(s.slots), key))
		if _, s.writeErr = s.file.Write(record); s.writeErr == nil {
			s.writeErr = s.file.Sync()
		}
	}
	if s.writeErr != nil {
		return netip.Addr{}, s.writeErr
	}
	ip := s.next
	s.slots[key] = ip
	s.next = ip.Next()
	return ip, nil
}
