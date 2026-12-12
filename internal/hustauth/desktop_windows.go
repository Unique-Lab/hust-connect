// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"os"

	"golang.org/x/sys/windows"
)

func desktopAvailable() bool {
	if os.Getenv("SSH_CONNECTION") != "" {
		return false
	}
	interactive, err := windows.CreateWellKnownSid(windows.WinInteractiveSid)
	if err != nil {
		return false
	}
	// A null token checks the effective token of the calling thread.
	ok, err := windows.Token(0).IsMember(interactive)
	return err == nil && ok
}
