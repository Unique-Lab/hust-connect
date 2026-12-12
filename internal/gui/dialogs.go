// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"image"
	"slices"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/platform"
)

func desktopModes() []controller.Mode {
	if platform.Supported {
		return []controller.Mode{controller.ModeManual, controller.ModeSystemProxy, controller.ModeTUN}
	}
	return []controller.Mode{controller.ModeManual, controller.ModeSystemProxy}
}

func (ui *sessionWindow) showSettings() {
	if ui.closeSettings != nil {
		return
	}
	const browser, qr = "Browser", "QR code"
	prefs := ui.app.Preferences()
	login := widget.NewSelect([]string{browser, qr}, nil)
	login.SetSelected(browser)
	if prefs.String(loginKey) == "qr" {
		login.SetSelected(qr)
	}
	path := widget.NewEntry()
	path.SetPlaceHolder("Optional absolute path")
	path.SetText(prefs.String(browserKey))
	modeHelp := widget.NewLabel("")
	modeHelp.Wrapping = fyne.TextWrapWord
	modes := desktopModes()
	labels := make([]string, len(modes))
	for i, mode := range modes {
		labels[i] = networkModeLabel(mode)
	}
	socksAddr, httpAddr := widget.NewLabel(""), widget.NewLabel("")
	network := widget.NewSelect(labels, func(selection string) {
		if selection == tunMode {
			socksAddr.SetText("Off")
			httpAddr.SetText("Off")
		} else {
			socksAddr.SetText(controller.DefaultSOCKSAddr)
			httpAddr.SetText(controller.DefaultHTTPAddr)
		}
		switch selection {
		case systemProxyMode:
			modeHelp.SetText("System proxy works only in apps that use the desktop's proxy settings.")
		case tunMode:
			modeHelp.SetText("Route campus traffic at the system level. Connecting may ask for administrator authorization.")
		default:
			modeHelp.SetText("Configure the proxy in each app you want to use.")
		}
	})
	session := ui.controller.State()
	network.SetSelected(networkModeLabel(ui.networkMode(session)))
	form := widget.NewForm(
		widget.NewFormItem("Login method", login),
		widget.NewFormItem("Browser", path),
		widget.NewFormItem("Network mode", network),
		widget.NewFormItem("SOCKS5 proxy", socksAddr),
		widget.NewFormItem("HTTP proxy", httpAddr),
	)
	if session.Status == controller.Connected && session.EffectiveMode != "" && session.EffectiveMode != session.Mode {
		modeHelp.SetText("Requested " + networkModeLabel(session.Mode) + ". Using " + network.Selected + " for this session.")
	}
	verification := "Not verified"
	if ui.tunnelServerName != "" {
		verification = "Required"
	}
	form.Append("Tunnel TLS", widget.NewLabel(verification))
	content := container.NewVBox(form, modeHelp)
	saveSettings := func(save bool) {
		if !save || ui.stopping || ui.quitting || ui.controller.State().Status != controller.Disconnected {
			return
		}
		mode := "browser"
		if login.Selected == qr {
			mode = "qr"
		}
		prefs.SetString(loginKey, mode)
		prefs.SetString(browserKey, strings.TrimSpace(path.Text))
		prefs.SetString(networkModeKey, string(modes[network.SelectedIndex()]))
		ui.render()
	}
	var settings dialog.Dialog
	if ui.stopping || session.Status != controller.Disconnected {
		login.Disable()
		path.Disable()
		network.Disable()
		settings = dialog.NewCustom("Settings", "Close", content, ui.window)
	} else {
		settings = dialog.NewCustomConfirm("Settings", "Save", "Cancel", content, saveSettings, ui.window)
	}
	ui.closeSettings = settings.Hide
	settings.SetOnClosed(func() { ui.closeSettings = nil })
	settings.Resize(fyne.NewSize(320, 280))
	settings.Show()
}

func (ui *sessionWindow) preferredNetworkMode() controller.Mode {
	mode := controller.Mode(ui.app.Preferences().String(networkModeKey))
	if slices.Contains(desktopModes(), mode) {
		return mode
	}
	return controller.ModeManual
}

func (ui *sessionWindow) networkMode(session controller.Snapshot) controller.Mode {
	if session.Status == controller.Disconnected {
		return ui.preferredNetworkMode()
	}
	if session.EffectiveMode != "" {
		return session.EffectiveMode
	}
	return session.Mode
}

func networkModeLabel(mode controller.Mode) string {
	switch mode {
	case controller.ModeSystemProxy:
		return systemProxyMode
	case controller.ModeTUN:
		return tunMode
	default:
		return manualMode
	}
}

func (ui *sessionWindow) showLogs() {
	if ui.logView != nil {
		return
	}
	ui.logView = widget.NewLabelWithStyle(strings.Join(ui.logs, "\n"), fyne.TextAlignLeading, fyne.TextStyle{Monospace: true})
	ui.logView.Wrapping = fyne.TextWrapWord
	ui.logView.Importance = widget.LowImportance
	ui.logView.SizeName = desktopLogSize
	scroll := container.NewVScroll(ui.logView)
	settings := ui.app.Settings()
	background := canvas.NewRectangle(settings.Theme().Color(desktopStage, settings.ThemeVariant()))
	background.CornerRadius = 6
	ui.logBackdrop = background
	copyLogs := widget.NewButton("Copy logs", func() {
		ui.app.Clipboard().SetContent(strings.Join(ui.logs, "\n"))
	})
	view := dialog.NewCustom("Logs", "Close", container.NewBorder(nil, copyLogs, nil, nil, container.NewStack(background, container.NewPadded(scroll))), ui.window)
	view.SetOnClosed(func() { ui.logView, ui.logBackdrop = nil, nil })
	view.Resize(fyne.NewSize(320, 300))
	view.Show()
	scroll.ScrollToBottom()
}

// The auth worker owns the image and dismisses it when the challenge ends.
func (ui *sessionWindow) showQR(ctx context.Context, qr image.Image) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var modal *dialog.CustomDialog
	ui.dispatch(func() {
		if ctx.Err() != nil || ui.stopping || ui.quitting {
			return
		}
		ui.window.Show()
		art := canvas.NewImageFromImage(qr)
		art.FillMode = canvas.ImageFillContain
		art.ScaleMode = canvas.ImageScalePixels
		art.SetMinSize(fyne.NewSquareSize(220))
		help := widget.NewLabelWithStyle("Scan with WeCom to sign in.", fyne.TextAlignCenter, fyne.TextStyle{})
		cancel := widget.NewButton("Cancel sign-in", ui.stop)
		modal = dialog.NewCustomWithoutButtons("Campus sign-in", container.NewVBox(help, art, cancel), ui.window)
		modal.Show()
		ui.log("Waiting for QR sign-in")
	})
	return func() {
		ui.dispatch(func() {
			if modal != nil {
				modal.Hide()
				modal = nil
			}
		})
	}, nil
}
