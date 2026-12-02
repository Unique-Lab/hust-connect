// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package state

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDefaultPath(t *testing.T) {
	home := t.TempDir()
	switch runtime.GOOS {
	case "darwin":
		t.Setenv("HOME", home)
		assertStatePath(t, filepath.Join(home, "Library", "Application Support"))
		return
	case "windows":
		t.Setenv("USERPROFILE", home)
		t.Setenv("LOCALAPPDATA", "relative")
		assertStatePath(t, filepath.Join(home, "AppData", "Local"))
		local := filepath.Join(home, "local data")
		t.Setenv("LOCALAPPDATA", local)
		assertStatePath(t, local)
		return
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "relative")
	assertStatePath(t, filepath.Join(home, ".local", "state"))
	stateHome := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateHome)
	assertStatePath(t, stateHome)
}

func assertStatePath(t *testing.T, dir string) {
	t.Helper()
	want := filepath.Join(dir, "hust-connect", "client-data.json")
	if got, err := DefaultPath(); err != nil || got != want {
		t.Fatalf("DefaultPath = %q, %v, want %q", got, err, want)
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
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatalf("state permissions = %o", info.Mode().Perm())
		}
	}
}
