// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"image"
	"image/color"
	"slices"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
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

func (ui *sessionWindow) editable() bool {
	return !ui.stopping && !ui.quitting && !ui.recovering && ui.controller.State().Status == controller.Disconnected
}

func (ui *sessionWindow) sheet(title string, content fyne.CanvasObject) {
	if ui.closeSettings != nil {
		ui.closeSettings()
	}
	c := ui.window.Canvas()
	heading := widget.NewLabelWithStyle(title, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	heading.SizeName = desktopTitleSize
	closeButton := control("x", "关闭", func() { ui.closeSettings() })
	header := container.NewBorder(nil, nil, nil, closeButton, heading)
	body := container.New(layout.NewCustomPaddedLayout(16, 22, 18, 18), container.NewVBox(header, content))
	popup := widget.NewModalPopUp(body, c)
	height := fyne.Max(274, body.MinSize().Height)
	popup.Resize(fyne.NewSize(homeWidth, height))
	ui.closeSettings = func() { popup.Hide(); ui.closeSettings = nil }
	popup.ShowAtPosition(fyne.NewPos((c.Size().Width-homeWidth)/2, fyne.Max(0, c.Size().Height-height)))
}

func raised(button *widget.Button, active bool) fyne.CanvasObject {
	base := canvas.NewRectangle(color.NRGBA{A: 15})
	base.SetMinSize(fyne.NewSize(40, 42))
	base.CornerRadius = 10
	base.StrokeWidth = 1
	base.StrokeColor = color.NRGBA{A: 45}
	if active {
		button.Importance = widget.LowImportance
		base.FillColor = color.NRGBA{A: 26}
	} else {
		base.Shadow = canvas.Shadow{Color: color.NRGBA{A: 95}, Offset: fyne.NewPos(0, 2), BlurRadius: 2}
	}
	return container.NewStack(base, button)
}

func choice(text string, active bool, tap func()) *widget.Button {
	b := widget.NewButton(text, tap)
	if active {
		b.Icon = glyph("selected")
		b.IconPlacement = widget.ButtonIconTrailingText
	}
	return b
}

func (ui *sessionWindow) showModes() {
	state := ui.controller.State()
	options := container.New(layout.NewCustomPaddedVBoxLayout(10))
	if !ui.editable() {
		options.Add(widget.NewLabel("断开后可更改模式。"))
	}
	for _, mode := range desktopModes() {
		b := widget.NewButton(networkModeLabel(mode), func() {
			if !ui.editable() {
				return
			}
			ui.app.Preferences().SetString(networkModeKey, string(mode))
			ui.closeSettings()
			ui.render()
		})
		b.Alignment = widget.ButtonAlignLeading
		if !ui.editable() {
			b.Disable()
		}
		icon := glyph("manual")
		switch mode {
		case controller.ModeSystemProxy:
			icon = "system"
		case controller.ModeTUN:
			icon = "tun"
		}
		selected := mode == ui.networkMode(state)
		b.Icon = icon

		key := raised(b, selected)
		if selected {
			dot := canvas.NewImageFromResource(glyph("selected"))
			dot.SetMinSize(fyne.NewSquareSize(18))
			key = container.NewStack(key, container.NewBorder(nil, nil, nil, container.NewPadded(container.NewCenter(dot)), nil))
		}
		options.Add(key)
	}
	ui.sheet("网络模式", options)
}

func (ui *sessionWindow) showSettings() {
	prefs := ui.app.Preferences()
	mode := widget.NewButtonWithIcon("网络模式", glyph("network"), ui.showModes)
	appearance := container.NewGridWithColumns(3)
	for i, key := range []string{"light", "dark", "system"} {
		b := choice([]string{"浅色", "深色", "系统"}[i], prefs.StringWithFallback(appearanceKey, "system") == key, func() {
			prefs.SetString(appearanceKey, key)
			ui.applyAppearance()
			ui.showSettings()
		})
		appearance.Add(raised(b, b.Icon != nil))
	}
	method := "浏览器"
	if prefs.String(loginKey) == "qr" {
		method = "扫码"
	}
	login := widget.NewButton("登录设置   ·   "+method, ui.showLogin)
	tls := "未验证"
	if ui.tunnelServerName != "" {
		tls = "已启用验证"
	}
	policy := widget.NewLabel("隧道 TLS   ·   " + tls)
	policy.Importance = widget.LowImportance
	ui.sheet("设置", container.New(layout.NewCustomPaddedVBoxLayout(8), raised(mode, false), raised(login, false), widget.NewLabel("外观"), appearance, policy))
}

func (ui *sessionWindow) showLogin() {
	prefs := ui.app.Preferences()
	login := widget.NewSelect([]string{"浏览器", "企业微信扫码"}, nil)
	login.SetSelectedIndex(0)
	if prefs.String(loginKey) == "qr" {
		login.SetSelectedIndex(1)
	}
	path := widget.NewEntry()
	path.SetPlaceHolder("浏览器绝对路径（可选）")
	path.SetText(prefs.String(browserKey))
	save := widget.NewButton("保存", func() {
		if !ui.editable() {
			return
		}
		method := "browser"
		if login.SelectedIndex() == 1 {
			method = "qr"
		}
		prefs.SetString(loginKey, method)
		prefs.SetString(browserKey, strings.TrimSpace(path.Text))
		ui.closeSettings()
	})
	save.Importance = widget.HighImportance
	if !ui.editable() {
		login.Disable()
		path.Disable()
		save.Disable()
	}
	ui.sheet("登录设置", container.NewVBox(login, path, save))
}

func (ui *sessionWindow) addressRow(protocol, address string) fyne.CanvasObject {
	var copyAddress *widget.Button
	copyAddress = widget.NewButton("复制", func() {
		ui.app.Clipboard().SetContent(address)
		copyAddress.SetText("已复制")
		time.AfterFunc(1500*time.Millisecond, func() { ui.dispatch(func() { copyAddress.SetText("复制") }) })
	})
	copySlot := container.NewGridWrap(fyne.NewSize(68, 36), copyAddress)
	return container.NewBorder(nil, nil, container.NewGridWrap(fyne.NewSize(76, 36), widget.NewLabel(protocol)), copySlot, widget.NewLabel(address))
}

func (ui *sessionWindow) showDetails() {
	state := ui.controller.State()
	content := container.NewVBox()
	title := "连接详情"
	if state.Status == controller.Connected && ui.networkMode(state) == controller.ModeManual {
		title = "手动代理"
		if state.Mode == controller.ModeSystemProxy {
			title = "已切换到手动代理"
		}
		content.Add(widget.NewLabel("请在需要访问校内资源的应用中填写代理地址。"))
		content.Add(ui.addressRow("HTTP", controller.DefaultHTTPAddr))
		content.Add(ui.addressRow("SOCKS5", controller.DefaultSOCKSAddr))
	}
	if ui.issue != "" {
		message := widget.NewLabel(ui.issue)
		message.Wrapping = fyne.TextWrapWord
		scroll := container.NewVScroll(message)
		scroll.SetMinSize(fyne.NewSize(270, 92))
		content.Add(scroll)
	}
	action := widget.NewButton("知道了", func() { ui.closeSettings() })
	if ui.editable() && state.Err != nil {
		action.SetText("重新连接")
		action.OnTapped = ui.toggle
	}
	action.Importance = widget.HighImportance
	content.Add(action)
	ui.sheet(title, content)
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
	copyLogs := widget.NewButton("复制日志", func() {
		ui.app.Clipboard().SetContent(strings.Join(ui.logs, "\n"))
	})
	view := dialog.NewCustom("连接记录", "关闭", container.NewBorder(nil, copyLogs, nil, nil, container.NewStack(background, container.NewPadded(scroll))), ui.window)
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
		help := widget.NewLabelWithStyle("请使用企业微信扫码登录", fyne.TextAlignCenter, fyne.TextStyle{})
		cancel := widget.NewButton("取消登录", ui.stop)
		modal = dialog.NewCustomWithoutButtons("校园登录", container.NewVBox(help, art, cancel), ui.window)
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
