// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !android

package main

import (
	"fmt"
	"os"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"github.com/Unique-Lab/hust-connect/internal/platform"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--protocol-version" {
		fmt.Println(platform.HelperProtocolVersion)
		return
	}
	if len(os.Args) != 2 {
		log.Fatal("tun-helper", "expected one TUN control socket")
	}
	if err := platform.RunHelper(os.Args[1]); err != nil {
		log.Fatal("tun-helper", err)
	}
}
