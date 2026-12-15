// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package hustauth

import (
	"os"
	"os/exec"
)

func securePipeEnd(*os.File) error { return nil }

func configureBrowserPipes(cmd *exec.Cmd, childR, childW *os.File) error {
	cmd.ExtraFiles = []*os.File{childR, childW}
	return nil
}
