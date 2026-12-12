// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package state

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// DefaultPath returns the desktop platform's per-user session file location.
func DefaultPath() (string, error) {
	if runtime.GOOS == "darwin" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		return sessionPath(dir), nil
	}
	env, fallback := "XDG_STATE_HOME", ".local/state"
	if runtime.GOOS == "windows" {
		env, fallback = "LOCALAPPDATA", "AppData/Local"
	}
	dir := os.Getenv(env)
	if !filepath.IsAbs(dir) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, fallback)
	}
	return sessionPath(dir), nil
}

func sessionPath(dir string) string {
	return filepath.Join(dir, "hust-connect", "client-data.json")
}

func Load(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func Save(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".hust-connect-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	syncErr := temp.Sync()
	if err := errors.Join(syncErr, temp.Close()); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
