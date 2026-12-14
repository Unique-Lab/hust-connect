// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"embed"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

const (
	homeWidth  = 352
	homeHeight = 375
)

//go:embed fonts/*.ttf icons/*.svg icons/app.png skin/*.png skin/*.svg
var assets embed.FS

func resource(path string) []byte {
	data, err := assets.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return data
}

// Give each embedded face its own alias so titles select the actual 650
// face without relying on the platform's nearest-weight match.
const (
	bodyFamily  = "HC Connect Text"
	titleFamily = "HC Connect Title"
)

var titleFont = s.Font(titleFamily)

func registerFonts() error {
	if err := ui.RegisterFont(resource("fonts/Connect-Regular.ttf"), bodyFamily); err != nil {
		return err
	}
	return ui.RegisterFont(resource("fonts/Connect-Semibold.ttf"), titleFamily)
}

func glyph(name string) *ui.SVG {
	icon, err := ui.ParseSVG(resource("icons/" + name + ".svg"))
	if err != nil {
		panic(err)
	}
	return icon
}

func at(x, y, width, height float32) s.Attr {
	return s.Of(s.Position(s.Absolute), s.Left(x), s.Top(y), s.Width(width), s.Height(height))
}

var centered = s.Of(s.Align(s.Center), s.Justify(s.Center))

func (w *sessionWindow) view() {
	ui.Shortcut(ui.Cmd, ui.KeyQ, w.quit)
	ui.Shortcut(0, ui.KeyEscape, func() {
		if w.qr.Peek() == nil {
			w.page.Set("")
		}
	})
	ui.DynamicOn(w.dark.Get, func(dark bool) {
		skin, top, bottom, ink := "ivory", "#faf8f0", "#e6e3d9", "#252624"
		if dark {
			skin, top, bottom, ink = "graphite", "#3e4144", "#2c2f32", "#f2f1e9"
		}
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), centered, s.Font(bodyFamily), s.FontSize(14), s.TextColor(s.Hex(ink)), ui.GradientFill(ui.LinearGradient{From: s.Hex(top), To: s.Hex(bottom), Angle: 180})).Children(func() {
			w.titleBar(dark)
			ui.Box().Style(s.Width(homeWidth), s.Height(homeHeight)).Children(func() {
				ui.Show(func() bool { return w.qr.Get() != nil }, w.qrView, func() {
					w.home(skin, panelColors(dark))
					ui.DynamicOn(w.page.Get, func(page string) {
						if page != "" {
							w.sheet(page, dark)
						}
					})
				})
			})
		})
	})
}

func (w *sessionWindow) home(skin string, c sheetColors) {
	part := func(name string, box s.Attr) {
		src, err := ui.DecodeImage(resource("skin/" + skin + "-" + name))
		if err != nil {
			panic(err)
		}
		ui.Image(func() ui.ImageSource { return src }).Style(box)
	}
	part("screw.png", at(26, 44, 17, 17))
	part("screw.png", at(309, 44, 17, 17))
	ui.Row().Style(at(48, 30, 256, 44), centered, s.Gap(8)).Children(func() {
		ui.Box().Style(s.Width(12), s.Height(12), s.Radius(6), s.BorderWidth(1), s.BorderColor(s.RGBA(0, 0, 0, .35)), s.Dynamic(func() s.Attr {
			c := w.face.Get().lamp
			return s.Background(s.RGB(uint8(c>>16), uint8(c>>8), uint8(c)))
		}))
		ui.Text(func() string { return w.face.Get().status }).Style(s.FontSize(24), titleFont)
	})
	ui.ButtonBase().Group().Style(at(32, 72, 288, 30), centered).Disabled(func() bool { return !w.face.Get().interactive }).OnClick(func() { w.page.Set("连接详情") }).Children(func() {
		ui.Text(func() string {
			f := w.face.Get()
			if f.interactive {
				return f.detail + "  ›"
			}
			return f.detail
		}).Style(s.FontSize(13), s.Dynamic(func() s.Attr {
			if w.face.Get().interactive {
				return s.Of(s.TextColor(c.alert), s.GroupHover(s.Underline(true)))
			}
			return s.TextColor(c.dim)
		}))
	})
	part("track.png", at(23, 118, 306, 92))
	travel := ui.AnimateTo(func() float32 { return w.face.Get().travel }, ui.Animation{Duration: 180 * time.Millisecond})
	part("thumb.png", s.Dynamic(func() s.Attr { return at(93+travel.Get(), 123, 82, 80) }))
	ui.ButtonBase().Group().Style(at(90, 121, 172, 86), s.Radius(43)).
		Label(func() string { return w.face.Get().action }).
		Disabled(func() bool { return w.face.Get().disabled }).OnClick(w.toggle).Children(func() {
		ui.Box().Style(s.Dynamic(func() s.Attr { return at(9+travel.Get(), 8, 70, 70) }), s.Radius(35), s.GroupHover(s.Background(s.Hex("#ffcc8826"))))
	})
	part("mode.png", at(22, 250, 308, 58))
	ui.ButtonBase().Label("网络模式").Style(
		at(24, 252, 304, 54), s.Radius(12), s.Hover(s.Background(c.modeHover)),
		s.Direction(s.Horizontal), s.Padding(0, 16), s.Align(s.Center), s.Gap(6),
	).OnClick(func() { w.page.Set("网络模式") }).Children(func() {
		ui.Icon(glyph("network"))
		ui.Text("网络模式")
		ui.Spacer()
		ui.Text(func() string { return w.face.Get().mode })
		ui.Icon(glyph("next"))
	})
	part("vents.svg", at(117, 328, 118, 24))
	key := func(x float32, name, label string, tap func()) {
		part("key.png", at(x, 318, 44, 44))
		ui.ButtonBase().Label(label).Style(
			at(x+4, 322, 36, 36), centered, s.Radius(12),
			s.Hover(s.Background(c.keyHover)), s.Pressed(s.Y(1), s.Background(c.recess)),
		).OnClick(tap).Children(func() {
			ui.Icon(glyph(name)).Style(s.Width(20), s.Height(20))
		})
	}
	key(21, "logs", "连接记录", w.showLogs)
	key(287, "settings", "设置", func() { w.page.Set("设置") })
}
