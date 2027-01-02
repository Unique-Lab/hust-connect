// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"embed"
	"sync"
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
	monoFamily  = "HC Connect Mono"
	bodyFamily  = "HC Connect Text"
	titleFamily = "HC Connect Title"
)

var titleFont = s.Font(titleFamily)

func registerFonts() error {
	if err := ui.RegisterFont(resource("fonts/Connect-Regular.ttf"), bodyFamily); err != nil {
		return err
	}
	if err := ui.RegisterFont(resource("fonts/Connect-Semibold.ttf"), titleFamily); err != nil {
		return err
	}
	return ui.RegisterFont(resource("fonts/Connect-Mono.ttf"), monoFamily)
}

var (
	assetCacheMu sync.Mutex
	svgCache     = map[string]*ui.SVG{}
	imageCache   = map[string]ui.ImageSource{}
)

func glyph(name string) *ui.SVG {
	assetCacheMu.Lock()
	if icon, ok := svgCache[name]; ok {
		assetCacheMu.Unlock()
		return icon
	}
	assetCacheMu.Unlock()
	icon, err := ui.ParseSVG(resource("icons/" + name + ".svg"))
	if err != nil {
		panic(err)
	}
	assetCacheMu.Lock()
	svgCache[name] = icon
	assetCacheMu.Unlock()
	return icon
}

func skinImage(skin, name string) ui.ImageSource {
	key := skin + "-" + name
	assetCacheMu.Lock()
	if src, ok := imageCache[key]; ok {
		assetCacheMu.Unlock()
		return src
	}
	assetCacheMu.Unlock()
	src, err := ui.DecodeImage(resource("skin/" + key))
	if err != nil {
		panic(err)
	}
	assetCacheMu.Lock()
	imageCache[key] = src
	assetCacheMu.Unlock()
	return src
}

func at(x, y, width, height float32) s.Attr {
	return s.Of(s.Position(s.Absolute), s.Left(x), s.Top(y), s.Width(width), s.Height(height))
}

var centered = s.Of(s.Align(s.Center), s.Justify(s.Center))

func (w *sessionWindow) view() {
	ui.Shortcut(ui.Cmd, ui.KeyQ, w.quit)
	ui.DynamicOn(w.dark.Get, func(dark bool) {
		skin, top, bottom, ink := "ivory", "#faf8f0", "#e6e3d9", "#252624"
		if dark {
			skin, top, bottom, ink = "graphite", "#3e4144", "#2c2f32", "#f2f1e9"
		}
		ui.ToastViewport(func(v ui.Element) {
			v.Style(s.Top(14), s.Bottom(s.Auto))
		})
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), centered, s.Font(bodyFamily), s.FontSize(14), s.TextColor(s.Hex(ink)), ui.GradientFill(ui.LinearGradient{From: s.Hex(top), To: s.Hex(bottom), Angle: 180})).Children(func() {
			w.titleBar(dark)
			ui.Box().Style(s.Width(homeWidth), s.Height(homeHeight)).Children(func() {
				ui.Show(func() bool { return w.qr.Get() != nil || w.qrExpired.Get() || w.qrPending.Get() != "" }, w.qrView, func() {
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
		src := skinImage(skin, name)
		ui.Image(func() ui.ImageSource { return src }).Style(box)
	}
	part("screw.png", at(26, 44, 17, 17))
	part("screw.png", at(309, 44, 17, 17))
	ui.Row().Style(at(48, 30, 256, 44), centered, s.Gap(8)).Children(func() {
		ui.DynamicOn(func() bool { return w.face.Get().status == "连接中" && !w.reduceMotion.Get() }, func(pulsing bool) {
			var pulse s.Attr = s.Opacity(1)
			if pulsing {
				level := ui.Keyframes([]ui.Keyframe{{Value: 1}, {At: 1400 * time.Millisecond, Value: .48}}, ui.KeyframeOptions{Repeat: ui.RepeatForever, Alternate: true})
				pulse = s.Dynamic(func() s.Attr { return s.Opacity(level.Get()) })
			}
			ui.Box().Style(s.Width(12), s.Height(12), s.Radius(6), pulse, s.BorderWidth(1), s.BorderColor(s.RGBA(0, 0, 0, .28)), s.Dynamic(func() s.Attr {
				lamp := w.face.Get().lamp
				r, g, b := uint8(lamp>>16), uint8(lamp>>8), uint8(lamp)
				return s.Of(s.Background(s.RGB(r, g, b)), s.Shadow(s.BoxShadow{Inset: true, Y: 1, Blur: 3, Color: s.RGBA(0, 0, 0, .32)}, s.BoxShadow{Blur: 8, Color: s.RGBA(r, g, b, .48)}))
			}))
		})
		ui.Text(func() string { return w.face.Get().status }).Style(s.FontSize(24), titleFont)
	})
	ui.ButtonBase().Group().Style(at(32, 72, 288, 30), centered, s.Disabled(s.Opacity(1))).Disabled(func() bool { return !w.face.Get().interactive }).OnClick(func() { w.page.Set("连接详情") }).Children(func() {
		ui.Text(func() string {
			f := w.face.Get()
			if f.interactive {
				return f.detail + "  ›"
			}
			return f.detail
		}).Style(s.FontSize(14), s.Dynamic(func() s.Attr {
			f := w.face.Get()
			if f.interactive {
				color := c.ink
				if f.issue != "" {
					color = c.alert
				}
				return s.Of(s.TextColor(color), s.GroupHover(s.Underline(true)))
			}
			return s.Of(s.TextColor(c.dim), s.When(f.status == "已连接", s.Font(monoFamily)))
		}))
	})
	// Track end centers are (116, 46) and (202, 46) in the 306×92 artwork.
	part("track.png", at(23, 118, 306, 92))
	offset := ui.NewSignal(float32(0))
	rawTravel := func() float32 { return min(86, max(0, w.face.Get().travel+offset.Get())) }
	animatedTravel := ui.AnimateTo(rawTravel, ui.Animation{Duration: 140 * time.Millisecond})
	travel := func() float32 {
		if w.reduceMotion.Get() {
			return rawTravel()
		}
		return animatedTravel.Get()
	}
	var pressX, origin float32
	var dragging bool
	pointer := func(e ui.PointerEvent) {
		if e.Button != 0 {
			return
		}
		switch e.Kind {
		case ui.PointerPress:
			pressX, origin, dragging = e.X, w.face.Peek().travel, false
		case ui.PointerMove:
			dx := e.X - pressX
			if dragging || dx > 5 || dx < -5 {
				dragging = true
				offset.Set(dx)
			}
		case ui.PointerCancel:
			dragging = false
			offset.Set(0)
		case ui.PointerRelease:
			offset.Set(0)
			if dragging {
				// PointerRelease precedes the button's click. Consume that click even
				// when a short drag springs back to its starting position.
				ui.Current().After(0, func() { dragging = false })
				dx := e.X - pressX
				if w.face.Peek().travel == origin && ((origin == 0 && dx >= 43) || (origin == 86 && dx <= -43)) {
					w.toggle()
				}
			}
		}
	}
	// The lower bevel puts the visible center 5 px below center in the 3x asset.
	ui.ButtonBase().Group().Style(at(96, 121, 172, 86), s.Radius(43), s.Disabled(s.Opacity(.58))).
		Label(func() string { return w.face.Get().action }).
		Tooltip(func() string { return w.face.Get().action }).OnPointer(pointer).
		Disabled(func() bool { return w.face.Get().disabled }).OnClick(func() {
		if !dragging {
			w.toggle()
		}
	}).Children(func() {
		part("thumb.png", s.Of(s.Dynamic(func() s.Attr { return at(2+travel(), 3-5.0/3, 82, 80) }), s.GroupPressed(s.Y(2))))
		ui.Box().Style(s.Dynamic(func() s.Attr { return at(8+travel(), 8, 70, 70) }), s.Radius(35), s.GroupHover(s.Background(s.Hex("#ffcc8844")), s.Shadow(s.BoxShadow{Blur: 10, Color: s.Hex("#ff96385a")})), s.GroupPressed(s.Y(2), s.Background(s.Hex("#32180022"))))
	})
	part("mode.png", at(22, 250, 308, 58))
	ui.ButtonBase().Label("网络模式").Style(
		at(24, 252, 304, 54), s.Radius(12), s.Hover(s.Background(c.modeHover)), s.Pressed(s.Y(1), s.Background(c.recess)),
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
		ui.ButtonBase().Label(label).Tooltip(label).Style(
			at(x+4, 322, 36, 36), centered, s.Radius(12),
			s.Hover(s.Background(c.keyHover)), s.Pressed(s.Y(1), s.Background(c.recess)),
		).OnClick(tap).Children(func() {
			ui.Icon(glyph(name)).Style(s.Width(20), s.Height(20))
		})
	}
	key(21, "logs", "连接诊断", w.showLogs)
	key(287, "settings", "设置", func() { w.page.Set("设置") })
}
