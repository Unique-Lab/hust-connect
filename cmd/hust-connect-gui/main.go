// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"flag"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"github.com/Unique-Lab/hust-connect/internal/gui"
)

func main() {
	tunnelServerName := flag.String("tunnel-server-name", "", "enable tunnel TLS verification against this certificate name")
	flag.Parse()
	if err := gui.Run(&controller.Controller{}, *tunnelServerName); err != nil {
		log.Fatal("gui", err)
	}
}
