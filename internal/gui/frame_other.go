//go:build !linux || ci || test_web_driver

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import "fyne.io/fyne/v2"

func PrepareClientFrame(bool) (bool, error) { return false, nil }

func frameMinimizer(fyne.Window) func() { return nil }
