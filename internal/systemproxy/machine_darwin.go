// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
)

func proxyConfigDir() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return filepath.Join(u.HomeDir, "Library", "Application Support"), nil
}

// SCPreferences is machine-wide. Keep snapshots private, but reserve the
// machine across user switches with an empty directory in the sticky shared
// directory. Only the originating user can recover after an interrupted apply.
const machineClaim = "/Users/Shared/.hust-connect-system-proxy"

func machineClaimPending() bool { return journalPossible(machineClaim) }

// The caller holds the user's stable lock until after the marker is removed.
func claimMachine(t *Transaction) error { return claimMachineAt(t, machineClaim) }

func claimMachineAt(t *Transaction, marker string) error {
	if err := os.Mkdir(marker, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err := os.Lstat(marker)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return ErrActive
		}
	}
	unlock := t.unlock
	t.unlock = func() {
		if !journalPossible(t.path) {
			_ = os.Remove(marker)
		}
		unlock()
	}
	return nil
}
