// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"os"
	"os/exec"
	"time"
)

type browserProcess struct {
	client  *cdpClient
	cmd     *exec.Cmd
	dataDir string
}

func startBrowser(ctx context.Context, executable string, extraArgs []string) (*browserProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dataDir, err := os.MkdirTemp("", "hust-connect-browser-")
	if err != nil {
		return nil, err
	}
	childR, parentW, err := os.Pipe()
	if err != nil {
		_ = os.RemoveAll(dataDir)
		return nil, err
	}
	parentR, childW, err := os.Pipe()
	if err != nil {
		_ = childR.Close()
		_ = parentW.Close()
		_ = os.RemoveAll(dataDir)
		return nil, err
	}
	if err := securePipeEnd(parentW); err != nil {
		_ = childR.Close()
		_ = childW.Close()
		_ = parentR.Close()
		_ = parentW.Close()
		_ = os.RemoveAll(dataDir)
		return nil, err
	}
	if err := securePipeEnd(parentR); err != nil {
		_ = childR.Close()
		_ = childW.Close()
		_ = parentR.Close()
		_ = parentW.Close()
		_ = os.RemoveAll(dataDir)
		return nil, err
	}
	args := []string{
		"--remote-debugging-pipe",
		"--no-startup-window",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-breakpad",
		"--disable-crash-reporter",
		"--user-data-dir=" + dataDir,
	}
	args = append(args, extraArgs...)
	args = append(args, "about:blank")
	cmd := exec.Command(executable, args...)
	if err := configureBrowserPipes(cmd, childR, childW); err != nil {
		_ = childR.Close()
		_ = childW.Close()
		_ = parentR.Close()
		_ = parentW.Close()
		_ = os.RemoveAll(dataDir)
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = childR.Close()
		_ = childW.Close()
		_ = parentR.Close()
		_ = parentW.Close()
		_ = os.RemoveAll(dataDir)
		return nil, err
	}
	_ = childR.Close()
	_ = childW.Close()
	return &browserProcess{
		client:  newCDPClient(parentR, parentW),
		cmd:     cmd,
		dataDir: dataDir,
	}, nil
}

func (b *browserProcess) Close() {
	b.client.Close()
	if b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
	}
	_ = b.cmd.Wait()
	for range 3 {
		if err := os.RemoveAll(b.dataDir); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
}
