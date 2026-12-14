// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"flag"

	"fyne.io/fyne/v2/app"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"github.com/Unique-Lab/hust-connect/internal/gui"
)

func main() {
	tunnelServerName := flag.String("tunnel-server-name", "", "enable tunnel TLS verification against this certificate name")
	nativeFrame := flag.Bool("native-frame", false, "use system window decorations on Linux Wayland")
	flag.Parse()
	selfDrawn, err := gui.PrepareClientFrame(*nativeFrame)
	if err != nil {
		log.Fatal("gui", err)
	}
	if err := gui.Run(app.NewWithID("io.github.uniquelab.hust-connect"), &controller.Controller{}, *tunnelServerName, selfDrawn); err != nil {
		log.Fatal("gui", err)
	}
}
