// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build windows

package hustauth

import (
	"os"
	"os/exec"
	"slices"
	"strconv"
	"syscall"
)

func securePipeEnd(f *os.File) error {
	return syscall.SetHandleInformation(syscall.Handle(f.Fd()), syscall.HANDLE_FLAG_INHERIT, 0)
}

func configureBrowserPipes(cmd *exec.Cmd, childR, childW *os.File) error {
	handleR := syscall.Handle(childR.Fd())
	handleW := syscall.Handle(childW.Fd())
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = new(syscall.SysProcAttr)
	}
	cmd.SysProcAttr.AdditionalInheritedHandles = append(cmd.SysProcAttr.AdditionalInheritedHandles, handleR, handleW)
	flag := "--remote-debugging-io-pipes=" + strconv.FormatUint(uint64(handleR), 10) + "," + strconv.FormatUint(uint64(handleW), 10)
	cmd.Args = slices.Insert(cmd.Args, 1, flag)
	return nil
}
