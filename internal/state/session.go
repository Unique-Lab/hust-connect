// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// LoadSession snapshots both the login and its owner under the same lock.
// Only a fresh interactive login may supersede another writer.
func LoadSession(ctx context.Context, path string) ([]byte, func(data []byte, resumed bool) error, error) {
	f, owner, err := openSessionLock(ctx, path+".session.lock")
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	data, err := Load(path)
	if err != nil {
		return nil, nil, err
	}
	return data, sessionSaver(ctx, path, owner, sha256.Sum256(data)), nil
}

func sessionSaver(ctx context.Context, path, owner string, last [sha256.Size]byte) func([]byte, bool) error {
	var mu sync.Mutex
	var retired bool
	first := true
	return func(data []byte, resumed bool) error {
		mu.Lock()
		defer mu.Unlock()
		if retired {
			return nil
		}
		// A failed initial save must never retry as a fresh login.
		retired = first
		f, current, err := openSessionLock(ctx, path+".session.lock")
		if err != nil {
			return err
		}
		defer f.Close()
		if !first || resumed {
			if current != owner {
				retired = true
				return nil
			}
			stored, err := Load(path)
			if err != nil {
				return err
			}
			if stored == nil || sha256.Sum256(stored) != last {
				retired = true
				return nil
			}
		}
		if first {
			// Publish ownership before replacing even byte-identical cookies.
			owner = ownerPrefix + rand.Text()
			if _, err := f.WriteAt([]byte(owner), 0); err != nil {
				return err
			}
			if len(current) > len(owner) {
				if err := f.Truncate(int64(len(owner))); err != nil {
					return err
				}
			}
		}
		if err := Save(path, data); err != nil {
			return err
		}
		first, retired = false, false
		last = sha256.Sum256(data)
		return nil
	}
}

const ownerPrefix = "hust-connect session "

// Save replaces the session inode. Keep the lock and owner on a separate,
// stable inode and never unlink it on release.
func openSessionLock(ctx context.Context, path string) (*os.File, string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, "", err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, "", err
	}
	current, err := readSessionOwner(ctx, f)
	if err != nil {
		f.Close()
		return nil, "", err
	}
	return f, current, nil
}

var ErrLockBusy = errors.New("state file is busy")

func readSessionOwner(ctx context.Context, f *os.File) (string, error) {
	// A suspended process holding the lock must not prevent Stop from
	// joining login or session refresh. Never replace a contended file.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		err := TryLock(f)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrLockBusy) || time.Now().After(deadline) {
			return "", err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	info, err := os.Lstat(f.Name())
	if err != nil {
		return "", err
	}
	opened, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() > 256 {
		return "", errors.New("invalid session lock file")
	}
	if opened.Size() == 0 {
		return "", nil
	}
	data := make([]byte, opened.Size())
	if _, err := f.ReadAt(data, 0); err != nil {
		return "", err
	}
	owner := string(data)
	if !strings.HasPrefix(owner, ownerPrefix) {
		return "", errors.New("unrecognized session lock file")
	}
	return owner, nil
}

// ClearSession serializes removal with session refreshes. Leave the lock
// inode in place so existing writers can observe that the session is gone.
func ClearSession(ctx context.Context, path string) error {
	f, _, err := openSessionLock(ctx, path+".session.lock")
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("invalid session file")
	}
	return os.Remove(path)
}
