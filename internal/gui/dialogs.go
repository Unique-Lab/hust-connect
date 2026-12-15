// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"image"
	"strings"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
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

func (w *sessionWindow) preferredNetworkMode() controller.Mode {
	if w.prefs.Mode == "" {
		return controller.ModeSystemProxy
	}
	return w.prefs.Mode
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

func (w *sessionWindow) closeSettings() {
	w.fromSettings = false
	w.page.Set("")
}

func (w *sessionWindow) back() {
	if w.fromSettings {
		w.fromSettings = false
		w.page.Set("设置")
		return
	}
	w.closeSettings()
}

var sheetMotion = ui.Animate(&ui.Transition{Animation: ui.Animation{Duration: 210 * time.Millisecond}})

type sheetColors struct {
	paper, ink, dim, alert, top, bottom, low, rim, recess s.Color
	hoverTop, hoverBottom, modeHover, keyHover            s.Color
}

func panelColors(dark bool) sheetColors {
	if dark {
		return sheetColors{
			hoverTop: s.Hex("#414447"), hoverBottom: s.Hex("#2e3134"), modeHover: s.Hex("#212427"), keyHover: s.Hex("#ffffff07"),
			paper: s.Hex("#363839"), ink: s.Hex("#f2f1e9"), dim: s.Hex("#b0b1af"), alert: s.Hex("#ff9977"),
			top: s.Hex("#3e4144"), bottom: s.Hex("#2c2f32"), low: s.Hex("#080808b0"),
			rim: s.Hex("#ffffff24"), recess: s.Hex("#00000022"),
		}
	}
	return sheetColors{
		hoverTop: s.Hex("#fffef8"), hoverBottom: s.Hex("#e9e7de"), modeHover: s.Hex("#827c651c"), keyHover: s.Hex("#ffffff99"),
		paper: s.Hex("#f5f4ed"), ink: s.Hex("#252624"), dim: s.Hex("#696960"), alert: s.Hex("#a43818"),
		top: s.Hex("#f6f4ed"), bottom: s.Hex("#dfddd4"), low: s.Hex("#29271c30"),
		rim: s.Hex("#ffffff99"), recess: s.Hex("#2e2a1a09"),
	}
}

func (c sheetColors) key(selected func() bool) s.Attr {
	down := s.Of(s.Y(1), s.Background(c.recess),
		s.Shadow(s.BoxShadow{Inset: true, Y: 2, Blur: 4, Color: c.low}, s.BoxShadow{Y: 1, Color: c.rim}))
	return s.Of(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(11), s.Height(47), s.Padding(0, 15),
		s.Disabled(s.Opacity(.56)), s.Radius(11), s.BorderWidth(1), s.BorderColor(c.low),
		s.Dynamic(func() s.Attr {
			if selected != nil && selected() {
				return down
			}
			return s.Of(ui.GradientFill(ui.LinearGradient{From: c.top, To: c.bottom, Angle: 180}),
				s.Shadow(s.BoxShadow{Inset: true, Y: 1, Blur: 1, Color: c.rim}, s.BoxShadow{Y: 2, Color: c.low}, s.BoxShadow{Y: 3, Blur: 4, Color: s.Hex("#00000011")}),
				s.Hover(ui.GradientFill(ui.LinearGradient{From: c.hoverTop, To: c.hoverBottom, Angle: 180})),
				s.Pressed(ui.GradientFill(nil), down))
		}))
}

func (c sheetColors) dot(selected bool) {
	color := c.low
	if selected {
		color = s.Hex("#ff671b")
	}
	ui.Box().Style(s.Width(7), s.Height(7), s.Radius(4), s.Background(color))
}

func (w *sessionWindow) sheet(page string, dark bool) {
	c := panelColors(dark)
	state := w.controller.State()
	manual := state.Status == controller.Connected && w.networkMode(state) == controller.ModeManual
	title := page
	height := 274
	switch page {
	case "网络模式":
		height += 44
		if !w.editable() {
			height += 30
		}
	case "连接详情":
		if manual {
			title = manualMode
			height = 310
			if state.Mode == controller.ModeSystemProxy {
				title = "已切换到手动代理"
			}
		}
	}
	ui.Overlay(func() {
		ui.Column().Modal().Style(
			at(0, 0, homeWidth, windowHeight), sheetMotion, s.Enter(s.Opacity(0)), s.Exit(s.Opacity(0)), s.Background(s.Hex("#0c0d1059")),
			s.Font(bodyFamily), s.FontSize(14), s.TextColor(c.ink),
		).Children(func() {
			ui.Shortcut(0, ui.KeyEscape, w.back)
			ui.Shortcut(ui.Cmd, ui.KeyQ, w.quit)
			ui.Box().Style(s.Width(s.Fill), s.Grow(1)).OnClick(w.closeSettings)
			ui.Column().Role(ui.RoleDialog).Label(title).Style(
				sheetMotion, s.Enter(s.Y(float32(height))), s.Exit(s.Y(float32(height))),
				s.Width(s.Fill), s.Height(height), s.Background(c.paper), s.Radius(21, 21, 0, 0),
				s.Padding(21, 24, 26), s.Gap(12), s.When(page == "设置", s.Padding(14, 24, 15), s.Gap(9)),
				s.Shadow(s.BoxShadow{Y: -8, Blur: 30, Color: s.Hex("#00000022")}, s.BoxShadow{Inset: true, Y: 1, Blur: 1, Color: c.rim}),
			).Children(func() {
				w.sheetHeading(title, c)
				switch page {
				case "网络模式":
					w.modes(state, c)
				case "设置":
					w.settings(c)
				case "登录设置":
					w.login(c)
				case "连接详情":
					w.details(c, manual, state.Err != nil)
				case "连接记录":
					w.logPanel(c)
				}
			})
		})
	})
}

func (w *sessionWindow) sheetHeading(title string, c sheetColors) {
	ui.Row().Style(s.Align(s.Center), s.Height(32)).Children(func() {
		if w.fromSettings {
			ui.ButtonBase().Label("返回设置").Style(c.key(nil), s.Height(32), s.Padding(0, 8), s.MarginRight(10)).OnClick(w.back).Children(func() { ui.Text("‹ 返回") })
		}
		ui.Text(title).Style(s.FontSize(17), titleFont)
		ui.Spacer()
		if title == "连接记录" {
			w.copyLogs(c)
		}
		ui.ButtonBase().Label("关闭").Style(
			s.Width(32), s.Height(32), centered, s.Radius(9), s.MarginRight(-6), s.TextColor(c.dim), s.Hover(s.Background(c.recess), s.TextColor(c.ink)),
		).OnClick(w.closeSettings).Children(func() {
			ui.Icon(glyph("x")).Style(s.Width(18), s.Height(18))
		})
	})
}

func (w *sessionWindow) logPanel(c sheetColors) {
	ui.Box().Style(s.Grow(1), s.Height(0), s.Padding(10, 12), s.Background(c.recess), s.Radius(9)).Children(func() {
		ui.ScrollView().FollowEnd().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
			ui.RichText(func() {
				ui.Spans(func() []ui.Span { return c.logSpans(w.logText.Get()) })
			}).Style(s.FontSize(13.5), s.LineHeight(1.65), s.Width(s.Fill))
		})
	})
	ui.Show(func() bool { return w.face.Get().issue != "" }, func() {
		ui.ButtonBase().Label("查看详情").Style(c.key(nil)).OnClick(func() { w.page.Set("连接详情") }).Children(func() {
			ui.Text("查看详情")
			ui.Spacer()
			ui.Icon(glyph("next"))
		})
	})
}

// Keep the complete diagnostic record on the clipboard. Show local time
// and the event on screen so the metadata doesn't occupy a line of its own.
func (c sheetColors) logSpans(raw string) []ui.Span {
	var spans []ui.Span
	stampStyle := s.Of(s.FontSize(12), s.TextColor(c.dim))
	for line := range strings.SplitSeq(raw, "\n") {
		if len(spans) > 0 {
			spans[len(spans)-1].Text += "\n"
		}
		meta, event, ok := strings.Cut(line, " [gui] ")
		level, stamp, _ := strings.Cut(meta, " ")
		t, err := time.Parse(time.RFC3339, stamp)
		if !ok || err != nil {
			spans = append(spans, ui.Span{Text: line})
			continue
		}
		spans = append(spans, ui.Span{Text: t.Local().Format("15:04:05") + "   ", Style: stampStyle})
		if level != "INFO" {
			spans = append(spans, ui.Span{Text: level + " ", Style: s.TextColor(c.alert)})
		}
		const ready = "Desktop ready, build "
		if rev, ok := strings.CutPrefix(event, ready); ok && len(rev) == 40 {
			event = ready + rev[:8]
		}
		spans = append(spans, ui.Span{Text: event})
	}
	return spans
}

func (w *sessionWindow) copyLogs(c sheetColors) {
	label := ui.NewSignal("复制日志")
	ui.ButtonBase().Label("复制日志").Style(s.Padding(6, 10), s.MarginRight(6), s.Background(c.recess), s.Radius(9), s.Hover(s.Background(c.low))).OnClick(func() {
		ui.Current().WriteClipboard(w.logText.Peek())
		label.Set("已复制")
		ui.Current().After(1500*time.Millisecond, func() { label.Set("复制日志") })
	}).Children(func() { ui.Text(label).Style(s.FontSize(12)) })
}

func (w *sessionWindow) modes(state controller.Snapshot, c sheetColors) {
	locked := !w.editable()
	if locked {
		ui.Text("断开后可更改模式。")
	}
	ui.Text("推荐系统代理，浏览器等应用可直接使用。\n手动代理需在应用内填写地址和端口。").Style(s.TextColor(c.dim), s.FontSize(13))
	icons := map[controller.Mode]string{controller.ModeManual: "manual", controller.ModeSystemProxy: "system", controller.ModeTUN: "tun"}
	for _, mode := range desktopModes() {
		selected := mode == w.networkMode(state)
		ui.ButtonBase().Label(networkModeLabel(mode)).Checked(selected).Disabled(locked).Style(
			c.key(func() bool { return selected }),
		).OnClick(func() {
			if !w.editable() {
				return
			}
			p := w.prefs
			p.Mode = mode
			if w.save(p) {
				w.back()
				w.render()
			}
		}).Children(func() {
			ui.Icon(glyph(icons[mode]))
			ui.Text(networkModeLabel(mode))
			ui.Spacer()
			c.dot(selected)
		})
	}
}

func (c sheetColors) choice(name string, active func() bool, tap func()) ui.Element {
	return ui.ButtonBase().Label(name).Checked(active).Style(
		c.key(active), s.Width(0), s.Grow(1), s.Height(44), centered, s.Gap(6), s.Padding(0),
	).OnClick(tap).Children(func() {
		ui.Show(active, func() { c.dot(true) })
		ui.Text(name)
	})
}

func (w *sessionWindow) settings(c sheetColors) {
	method := "浏览器"
	if w.prefs.Login == "qr" {
		method = "扫码"
	}
	link := func(icon, name, value string) {
		ui.ButtonBase().Label(name).Style(c.key(nil)).OnClick(func() { w.fromSettings = true; w.page.Set(name) }).Children(func() {
			ui.Icon(glyph(icon)).Style(s.Width(18), s.Height(18))
			ui.Text(name)
			ui.Spacer()
			ui.Text(value).Style(s.TextColor(c.dim))
			ui.Icon(glyph("next")).Style(s.Width(15), s.Height(15))
		})
	}
	link("network", "网络模式", w.face.Peek().mode)
	link("session", "登录设置", method)
	ui.Text("外观").Style(s.FontSize(13), s.TextColor(c.dim), s.MarginTop(3))
	appearance := ui.NewSignal(w.prefs.Appearance)
	ui.Row().Style(s.Gap(7)).Children(func() {
		for i, key := range []string{"light", "dark", "system"} {
			name := []string{"浅色", "深色", "系统"}[i]
			active := func() bool { return appearance.Get() == key }
			c.choice(name, active, func() {
				p := w.prefs
				p.Appearance = key
				if w.save(p) {
					appearance.Set(key)
					w.applyTheme()
				}
			})
		}
	})
	tls := "未验证"
	if w.tunnelServerName != "" {
		tls = "已启用验证"
	}
	ui.Text("隧道 TLS   ·   "+tls).Style(s.FontSize(12), s.TextColor(c.dim))
}

func (c sheetColors) primary(name string, action func()) ui.Element {
	return ui.ButtonBase().Label(name).Style(c.key(nil), s.Height(44), centered, titleFont).OnClick(action).Children(func() { ui.Text(name) })
}

func (w *sessionWindow) login(c sheetColors) {
	locked := !w.editable()
	method, path := ui.NewSignal(w.prefs.Login), ui.NewSignal(w.prefs.Browser)
	ui.Row().Style(s.Gap(8)).Children(func() {
		for i, key := range []string{"browser", "qr"} {
			name := []string{"浏览器", "企业微信扫码"}[i]
			active := func() bool { return method.Get() == key }
			c.choice(name, active, func() { method.Set(key) }).Disabled(locked)
		}
	})
	ui.TextInput(path).Placeholder("浏览器绝对路径（可选）").Label("浏览器路径").Disabled(locked).Style(s.Height(42), s.Radius(9), s.TextColor(c.ink), s.Background(c.recess), s.BorderColor(c.low))
	ui.Spacer()
	c.primary("保存", func() {
		if !w.editable() {
			return
		}
		p := w.prefs
		p.Login = method.Peek()
		p.Browser = strings.TrimSpace(path.Peek())
		if w.save(p) {
			w.back()
		}
	}).Disabled(locked)
}

func (w *sessionWindow) details(c sheetColors, manual, failed bool) {
	if manual {
		ui.Text("请在需要访问校内资源的应用中填写代理地址。")
		w.address(c, "HTTP", controller.DefaultHTTPAddr)
		w.address(c, "SOCKS5", controller.DefaultSOCKSAddr)
	}
	ui.ScrollView().Style(s.Grow(1), s.Height(0)).Children(func() {
		ui.Text(func() string { return w.face.Get().issue }).Style(s.Width(s.Fill), s.TextColor(c.dim), s.FontSize(13.5), s.LineHeight(1.7))
	})
	if w.editable() && failed {
		c.primary("重新连接", w.toggle)
	} else {
		c.primary("知道了", w.closeSettings)
	}
}

func (w *sessionWindow) address(c sheetColors, protocol, address string) {
	ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
		ui.Text(protocol).Style(s.Width(64))
		ui.Text(address)
		ui.Spacer()
		label := ui.NewSignal("复制")
		ui.ButtonBase().Label(label).Style(c.key(nil), s.Width(58), s.Height(32), s.Padding(0), centered, s.FontSize(12)).OnClick(func() {
			ui.Current().WriteClipboard(address)
			label.Set("已复制")
			ui.Current().After(1500*time.Millisecond, func() { label.Set("复制") })
		}).Children(func() { ui.Text(label) })
	})
}

func (w *sessionWindow) showLogs() {
	w.logText.Set(strings.Join(w.logs, "\n"))
	w.page.Set("连接记录")
}

func (w *sessionWindow) qrView() {
	c := panelColors(w.dark.Peek())
	retry := func(method string) {
		if w.stopping || w.quitting {
			return
		}
		start := func() { w.startWith(method) }
		if w.editable() {
			start()
		} else {
			w.stopThen(start)
		}
	}
	cancel := func() {
		w.qrExpired.Set(false)
		if !w.editable() {
			w.stop()
		}
	}
	ui.Shortcut(0, ui.KeyEscape, cancel)
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), centered, s.Gap(9)).Children(func() {
		ui.Show(w.qrExpired.Get, func() {
			ui.Text("二维码已失效，请重新获取").Style(titleFont)
		}, func() {
			ui.Text("请使用企业微信扫码登录").Style(titleFont)
			ui.Image(func() ui.ImageSource { return w.qr.Get() }).Label("企业微信登录二维码").Style(s.Width(216), s.Height(216))
			ui.Text("等待扫码或手机确认…").Style(s.TextColor(c.dim))
		})
		ui.Row().Style(s.Gap(10)).Children(func() {
			c.primary("重新获取", func() { retry("qr") })
			c.primary("用浏览器登录", func() { retry("browser") })
		})
		c.primary("取消登录", cancel)
	})
}

// Only the worker that presented this challenge may dismiss it.
func (w *sessionWindow) showQR(ctx context.Context, qr image.Image) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var bitmap *ui.Bitmap
	w.dispatch(func() {
		if ctx.Err() != nil || w.stopping || w.quitting {
			return
		}
		w.show()
		bitmap = ui.NewBitmap(qr).Pixelated()
		w.qr.Set(bitmap)
		w.log("Waiting for QR sign-in")
	})
	return func() {
		w.dispatch(func() {
			if bitmap != nil && w.qr.Peek() == bitmap {
				w.qrExpired.Set(ctx.Err() == context.DeadlineExceeded && !w.stopping && !w.quitting)
				w.qr.Set(nil)
			}
		})
	}, nil
}
