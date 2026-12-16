// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

const (
	titleHeight  = 69
	windowHeight = homeHeight + titleHeight
	frameRadius  = 25
)

func (w *sessionWindow) titleBar(dark bool) {
	line, rim := s.RGBA(41, 39, 28, .19), s.RGBA(255, 255, 255, .6)
	if dark {
		line, rim = s.RGBA(8, 8, 8, .69), s.RGBA(255, 255, 255, .14)
	}
	ui.Row().Style(s.Width(s.Fill), s.Height(titleHeight), s.Align(s.Center), s.Padding(0, 17, 0, 0)).Children(func() {
		ui.Row().DragWindow().Style(s.Grow(1), s.Height(s.Fill), s.Align(s.Center), s.Gap(8), s.Padding(0, 0, 0, 22)).Children(func() {
			ui.Icon(glyph("mark")).Style(s.Width(24), s.Height(24))
			ui.Text(appTitle).Style(s.FontSize(16), titleFont, s.LetterSpacing(-.5))
		})
		control := func(label, icon string, hover s.Attr, tap func()) {
			ui.ButtonBase().Label(label).Tooltip(label).Style(s.Width(34), s.Height(34), centered, s.Radius(9), hover).OnClick(tap).Children(func() {
				ui.Icon(glyph(icon)).Style(s.Width(18), s.Height(18))
			})
		}
		control("最小化", "mini", s.Hover(s.Background(line)), func() { w.minimize() })
		ui.Box().Style(s.Width(1))
		closeLabel := "退出"
		if w.trayItem != nil {
			closeLabel = "关闭到后台"
		}
		control(closeLabel, "x", s.Hover(s.Background(s.Hex("#d44d29")), s.TextColor(s.Hex("#ffffff"))), w.closeWindow)
		ui.Box().Style(at(17, titleHeight-1, homeWidth-34, 1), s.Background(line))
		ui.Box().Style(at(17, titleHeight, homeWidth-34, 1), s.Background(rim))
	})
}
