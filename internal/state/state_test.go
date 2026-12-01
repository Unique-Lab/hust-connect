// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package state

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "relative")
	if got, err := DefaultPath(); err != nil || got != filepath.Join(home, ".local", "state", "hust-connect", "client-data.json") {
		t.Fatalf("DefaultPath = %q, %v", got, err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	if got, err := DefaultPath(); err != nil || got != filepath.Join(home, "state", "hust-connect", "client-data.json") {
		t.Fatalf("DefaultPath = %q, %v", got, err)
	}
}

func TestSaveReplacesStateWithPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "legacy-client-data.json")
	if data, err := Load(path); err != nil || data != nil {
		t.Fatalf("Load of missing state = %q, %v", data, err)
	}
	for _, data := range [][]byte{[]byte("{}"), []byte(`{"DeviceID":"mock-device"}`)} {
		if err := Save(path, data); err != nil {
			t.Fatal(err)
		}
		got, err := Load(path)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("Load = %q, %v after saving %q", got, err, data)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("state permissions = %o", info.Mode().Perm())
		}
	}
}
