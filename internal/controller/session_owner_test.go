// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOlderSessionCannotOverwriteNewLogin(t *testing.T) {
	for _, second := range []string{"B", "A"} {
		t.Run("second="+second, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "new", "session.json")
			// Both instances can load before either completes login.
			writer := func() func(string) {
				opts, err := connectionOptions(t.Context(), Options{StateFile: path})
				if err != nil {
					t.Fatal(err)
				}
				return func(data string) {
					t.Helper()
					if err := opts.SaveClientData([]byte(data), false); err != nil {
						t.Fatal(err)
					}
				}
			}
			check := func(want string) {
				t.Helper()
				if got, err := os.ReadFile(path); err != nil || string(got) != want {
					t.Fatalf("session = %q, %v, want %q", got, err, want)
				}
			}
			a, b := writer(), writer()
			a("A")
			b(second)
			a("A refreshed")
			check(second)
			b("B refreshed")
			a("A refreshed again")
			check("B refreshed")
		})
	}
}

func TestDelayedResumeCannotReplaceNewLogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if err := os.WriteFile(path, []byte("A"), 0600); err != nil {
		t.Fatal(err)
	}
	opts := Options{StateFile: path}
	old, err := connectionOptions(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := connectionOptions(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := latest.SaveClientData([]byte("B"), false); err != nil {
		t.Fatal(err)
	}
	if err := old.SaveClientData([]byte("A resumed"), true); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "B" {
		t.Fatalf("delayed resume replaced new login: %q, %v", got, err)
	}
}
