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
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/state"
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
	if page == "连接详情" && manual {
		title = manualMode
	}
	w.saveError.Set("")
	ui.Overlay(func() {
		ui.Column().Modal().Style(
			s.Position(s.Absolute), s.Left(0), s.Top(0), s.Width(s.Fill), s.Height(s.Fill), sheetMotion, s.Enter(s.Opacity(0)), s.Exit(s.Opacity(0)), s.Background(s.Hex("#0c0d1059")),
			s.Font(bodyFamily), s.FontSize(14), s.TextColor(c.ink),
		).Children(func() {
			ui.Shortcut(0, ui.KeyEscape, w.back)
			ui.Shortcut(ui.Cmd, ui.KeyQ, w.quit)
			ui.Box().Style(s.Width(s.Fill), s.Grow(1)).OnClick(w.closeSettings)
			ui.Column().Role(ui.RoleDialog).Label(title).Style(
				sheetMotion, s.Enter(s.Y(36)), s.Exit(s.Y(36)),
				s.Width(s.Fill), s.MaxHeight(s.Fill), s.When(page == "连接记录", s.Height(326)), s.Background(c.paper), s.Radius(21, 21, 0, 0),
				s.Padding(18, 14, 12), s.Gap(6), s.When(page == "连接记录", s.Padding(18, 22, 22), s.Gap(12)),
				s.Shadow(s.BoxShadow{Y: -8, Blur: 30, Color: s.Hex("#00000022")}, s.BoxShadow{Inset: true, Y: 1, Blur: 1, Color: c.rim}),
			).Children(func() {
				ui.Column().Style(s.When(page != "连接记录", s.Padding(0, 8))).Children(func() { w.sheetHeading(title, c) })
				if page == "连接记录" {
					w.logPanel(c)
					return
				}
				ui.ScrollView().Style(s.Width(s.Fill), s.Shrink(1), s.Padding(6, 8, 10), s.Gap(12), s.When(page == "登录设置", s.Gap(10))).Children(func() {
					ui.Show(func() bool { return w.saveError.Get() != "" }, func() { ui.Text(w.saveError.Get).Style(s.TextColor(c.alert), s.FontSize(14)) })
					switch page {
					case "网络模式":
						w.modes(state, c)
					case "设置":
						w.settings(c)
					case "登录设置":
						w.login(c)
					case "连接详情":
						w.details(c, manual, state.Err != nil)
					}
				})
			})
		})
	})
}

func (w *sessionWindow) sheetHeading(title string, c sheetColors) {
	ui.Row().Style(s.Align(s.Center), s.Height(32)).Children(func() {
		if w.fromSettings {
			ui.ButtonBase().Label("返回设置").Group().Style(
				s.Width(54), s.Height(32), s.MarginLeft(-18), centered, s.TextColor(c.dim),
			).OnClick(w.back).Children(func() {
				ui.Box().Style(s.Width(32), s.Height(32), centered, s.Radius(9),
					s.GroupHover(s.Background(c.recess), s.TextColor(c.ink)),
				).Children(func() {
					ui.Icon(glyph("next")).Style(s.Width(22), s.Height(22), s.Rotate(180))
				})
			})
		}
		ui.Text(title).Style(s.FontSize(17), titleFont)
		ui.Spacer()
		if title == "连接记录" {
			w.logActions(c)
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
		ui.Show(func() bool { return w.logText.Get() == "" }, func() { ui.Text("暂无连接记录").Style(s.TextColor(c.dim)) }, func() {
			ui.ScrollView().FollowEnd().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				ui.RichText(func() {
					ui.Spans(func() []ui.Span { return c.logSpans(w.logText.Get()) })
				}).Style(s.FontSize(14), s.LineHeight(1.65), s.Width(s.Fill))
			})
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
	stampStyle := s.Of(s.Font(monoFamily), s.FontSize(13), s.TextColor(c.dim))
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
		event = displayEvent(event)
		spans = append(spans, ui.Span{Text: event})
	}
	return spans
}

var logLabels = strings.NewReplacer(
	"Tunnel TLS verification disabled", "未启用隧道 TLS 验证",
	"Tunnel TLS verification required", "已启用隧道 TLS 验证",
	"Platform ", "系统 ",
	"System tray unavailable", "系统托盘不可用",
	"Session cleanup did not complete successfully", "未能完成连接清理",
	"Proxy recovery check completed", "已完成代理恢复检查",
	"Session refreshed", "登录信息已刷新",
	"Network checks recovered", "网络检查已恢复正常",
	"Could not update tray icon", "无法更新托盘图标",
	"Waiting for QR sign-in", "等待扫描二维码",
	"Disconnected ", "未连接 ", "Disconnecting ", "断开中 ", "Connecting ", "连接中 ", "Connected ", "已连接 ",
	"(system-proxy)", "(系统代理)", "(manual)", "(手动代理)", "(tun)", "(TUN)",
)

func displayEvent(event string) string {
	if rev, ok := strings.CutPrefix(event, "Desktop ready, build "); ok {
		if len(rev) == 40 {
			rev = rev[:8]
		}
		return "桌面版已启动，版本 " + rev
	}
	if strings.HasPrefix(event, "No VPN tunnel node") || strings.HasPrefix(event, "The gateway did not provide") {
		return "未找到可用的隧道节点"
	}
	return logLabels.Replace(event)
}

func (w *sessionWindow) logActions(c sheetColors) {
	label := ui.NewSignal("复制")
	action := func(name string, text func() string, click func()) {
		ui.ButtonBase().Label(name).Disabled(func() bool { return w.logText.Get() == "" }).Style(s.Width(56), s.Height(30), centered, s.MarginRight(6), s.Background(c.recess), s.Radius(9), s.Hover(s.Background(c.low)), s.Disabled(s.Opacity(.55))).OnClick(click).Children(func() { ui.Text(text).Style(s.FontSize(14)) })
	}
	action("复制", label.Get, func() {
		ui.Current().WriteClipboard(w.logText.Peek())
		label.Set("已复制")
		ui.Current().After(1500*time.Millisecond, func() { label.Set("复制") })
	})
	action("清除", func() string { return "清除" }, func() {
		w.logs = nil
		w.logText.Set("")
		label.Set("复制")
	})
}

func (w *sessionWindow) modes(state controller.Snapshot, c sheetColors) {
	locked := !w.editable()
	if locked {
		ui.Text("断开后可更改模式")
	}
	hints := map[controller.Mode]string{
		controller.ModeSystemProxy: "推荐，浏览器等应用可直接使用",
		controller.ModeManual:      "仅为指定应用配置代理",
		controller.ModeTUN:         "让不支持代理的应用访问校内资源，需授权",
	}
	icons := map[controller.Mode]string{controller.ModeManual: "manual", controller.ModeSystemProxy: "system", controller.ModeTUN: "tun"}
	for _, mode := range desktopModes() {
		selected := mode == w.networkMode(state)
		ui.ButtonBase().Label(networkModeLabel(mode)).Checked(selected).Disabled(locked).Style(
			c.key(func() bool { return selected }), s.MinHeight(64), s.Height(s.Auto), s.Padding(10, 15), s.When(selected, s.Disabled(s.Opacity(1))),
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
			ui.Column().Style(s.Width(0), s.Grow(1), s.Gap(3)).Children(func() {
				ui.Text(networkModeLabel(mode)).Style(titleFont)
				ui.Text(hints[mode]).Style(s.TextColor(c.dim), s.FontSize(14))
			})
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
		method = "二维码"
	}
	ui.ButtonBase().Label("登录设置").Style(c.key(nil)).OnClick(func() { w.fromSettings = true; w.page.Set("登录设置") }).Children(func() {
		ui.Icon(glyph("session")).Style(s.Width(18), s.Height(18))
		ui.Text("登录设置")
		ui.Spacer()
		ui.Text(method).Style(s.TextColor(c.dim))
		ui.Icon(glyph("next")).Style(s.Width(15), s.Height(15))
	})
	w.clearLogin(c)
	ui.Text("外观").Style(s.FontSize(14), s.TextColor(c.dim), s.MarginTop(3))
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
}

func (w *sessionWindow) clearLogin(c sheetColors) {
	locked := !w.editable()
	message := ui.NewSignal("")
	confirm := ui.NewSignal(false)
	ui.Show(confirm.Get, func() {
		ui.Text("清除此设备保存的登录信息？\n下次连接需重新登录").Style(s.FontSize(14))
		ui.Row().Style(s.Gap(10)).Children(func() {
			c.primary("取消", func() { confirm.Set(false) }).Style(s.Grow(1))
			c.primary("清除", func() {
				if !w.editable() {
					return
				}
				file, err := state.DefaultPath()
				if err == nil {
					ctx, cancel := context.WithTimeout(w.ctx, 50*time.Millisecond)
					defer cancel()
					err = state.ClearSession(ctx, file)
				}
				if err != nil {
					message.Set("无法清除登录信息，请稍后重试")
				} else {
					message.Set("已清除登录信息")
				}
				confirm.Set(false)
			}).Style(s.Grow(1), s.TextColor(c.alert))
		})
	}, func() {
		ui.ButtonBase().Label("清除登录信息").Disabled(locked).Style(c.key(nil)).OnClick(func() { message.Set(""); confirm.Set(true) }).Children(func() {
			ui.Icon(glyph("clear")).Style(s.Width(18), s.Height(18))
			ui.Text("清除登录信息")
			ui.Spacer()
			if locked {
				ui.Text("请先断开").Style(s.TextColor(c.dim))
			}
		})
	})
	ui.Show(func() bool { return message.Get() != "" }, func() { ui.Text(message.Get).Style(s.FontSize(14), s.TextColor(c.dim)) })
}

func (c sheetColors) primary(name string, action func()) ui.Element {
	return ui.ButtonBase().Label(name).Style(c.key(nil), s.Height(44), centered, titleFont).OnClick(action).Children(func() { ui.Text(name) })
}

func (w *sessionWindow) login(c sheetColors) {
	locked := !w.editable()
	method, path := ui.NewSignal(w.prefs.Login), ui.NewSignal(w.prefs.Browser)
	message := ui.NewSignal("")
	ui.Row().Style(s.Gap(8)).Children(func() {
		for i, key := range []string{"browser", "qr"} {
			name := []string{"浏览器", "二维码"}[i]
			active := func() bool { return method.Get() == key }
			c.choice(name, active, func() { method.Set(key); message.Set("") }).Disabled(locked)
		}
	})
	if locked {
		ui.Text("断开后可更改登录设置").Style(s.TextColor(c.dim), s.FontSize(14))
	}
	advanced := ui.NewSignal(path.Peek() != "")
	ui.Show(func() bool { return method.Get() == "browser" }, func() {
		name, exe := hustauth.DetectBrowser()
		ui.ButtonBase().Label("高级设置").Expanded(advanced.Get).Style(s.Height(30), s.Direction(s.Horizontal), s.Align(s.Center), s.TextColor(c.dim), s.FontSize(14)).OnClick(func() { advanced.Set(!advanced.Peek()) }).Children(func() {
			ui.Text(func() string {
				if path.Get() == "" {
					if exe != "" {
						return "自动使用 " + name
					}
					if name != "" {
						return "仅找到 " + name
					}
					return "未找到可用浏览器"
				}
				return "自定义浏览器路径"
			})
			ui.Spacer()
			ui.Text(func() string {
				if advanced.Get() {
					return "收起"
				}
				return "高级设置 ›"
			})
		})
		if exe == "" {
			ui.Show(func() bool { return path.Get() == "" && message.Get() == "" }, func() {
				ui.Text("浏览器登录需要 Edge、Chrome 或 Chromium，可改用二维码").Style(s.FontSize(14), s.TextColor(c.dim))
			})
		}
		ui.Show(advanced.Get, func() {
			ui.Row().Style(s.Gap(8)).Children(func() {
				ui.TextInput(path).Placeholder("留空自动查找").Label("浏览器路径").Disabled(locked).Style(s.Width(0), s.Grow(1), s.Height(42), s.Radius(9), s.TextColor(c.ink), s.Background(c.recess), s.BorderColor(c.low))
				c.primary("选择", func() {
					files, err := w.chooseBrowser()
					if err != nil {
						message.Set("无法打开文件选择窗口")
					} else if len(files) > 0 {
						path.Set(files[0])
						message.Set("")
					}
				}).Disabled(locked)
			})
		})
	})
	ui.Show(func() bool { return message.Get() != "" }, func() { ui.Text(message.Get).Style(s.FontSize(14), s.TextColor(c.alert)) })
	c.primary("保存", func() {
		if !w.editable() {
			return
		}
		p := w.prefs
		p.Login = method.Peek()
		if p.Login == "browser" {
			p.Browser = strings.TrimSpace(path.Peek())
			if _, err := hustauth.ResolveBrowserExecutable(p.Browser); err != nil {
				if p.Browser != "" && err != hustauth.ErrBrowserUnsupported {
					advanced.Set(true)
					message.Set("请选择可运行的浏览器程序")
				} else {
					message.Set(connectionIssue(err))
				}
				return
			}
		}
		if w.save(p) {
			w.back()
		}
	}).Disabled(locked)
}

func (w *sessionWindow) details(c sheetColors, manual, failed bool) {
	if manual {
		ui.Text("请在需要访问校内资源的应用中填写代理地址")
		w.address(c, "HTTP", controller.DefaultHTTPAddr)
		w.address(c, "SOCKS5", controller.DefaultSOCKSAddr)
	}
	ui.Show(func() bool { return w.face.Get().issue != "" }, func() {
		ui.Text(func() string { return w.face.Get().issue }).Style(s.Width(s.Fill), s.TextColor(c.dim), s.FontSize(14), s.LineHeight(1.6))
	})
	if w.editable() && failed {
		if w.preferredNetworkMode() == controller.ModeSystemProxy && systemProxyIssue(w.controller.State().Err) != "" {
			c.primary("更改网络模式", func() { w.page.Set("网络模式") })
		}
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
		ui.ButtonBase().Label(label).Style(c.key(nil), s.Width(58), s.Height(32), s.Padding(0), centered, s.FontSize(14)).OnClick(func() {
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
		if w.stopping || w.quitting || w.qrPending.Peek() != "" {
			return
		}
		start := func() {
			w.qrPending.Set(method)
			w.startWith(method)
			if w.editable() {
				w.qrPending.Set("")
			}
		}
		if w.editable() {
			start()
			return
		}
		w.qrPending.Set(method)
		w.stopThen(start)
	}
	disabled := func() bool { return w.face.Get().disabled || w.qrPending.Get() != "" }
	cancel := func() {
		if w.stopping || w.quitting {
			return
		}
		w.qrExpired.Set(false)
		if !w.editable() {
			w.stop()
		}
	}
	ui.Shortcut(0, ui.KeyEscape, cancel)
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), centered, s.Gap(9)).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Height(276), centered, s.Gap(8)).Children(func() {
			ui.Show(func() bool { return w.qrPending.Get() != "" }, func() {
				ui.Spinner().Style(s.Width(28), s.Height(28))
				ui.Text(func() string {
					if w.qrPending.Get() == "browser" {
						return "正在切换登录方式…"
					}
					return "正在重新获取…"
				}).Style(titleFont)
			}, func() {
				ui.Show(w.qrExpired.Get, func() {
					ui.Text("二维码已失效，请重新获取").Style(titleFont)
				}, func() {
					ui.Text("请使用企业微信扫描二维码").Style(titleFont)
					ui.Image(func() ui.ImageSource { return w.qr.Get() }).Label("企业微信登录二维码").Style(s.Width(216), s.Height(216))
					ui.Text("等待扫描二维码或在手机上确认…").Style(s.TextColor(c.dim))
				})
			})
		})
		ui.Row().Style(s.Gap(10)).Children(func() {
			c.primary("重新获取", func() { retry("qr") }).Disabled(disabled).Style(s.Dynamic(func() s.Attr {
				if w.qrExpired.Get() {
					return s.Of(s.TextColor(s.Hex("#252624")), ui.GradientFill(nil), s.Background(s.Hex("#ff883f")))
				}
				return s.TextColor(c.ink)
			}))
			c.primary("用浏览器登录", func() { retry("browser") }).Disabled(disabled)
		})
		ui.ButtonBase().Label("取消登录").Style(s.Height(32), s.Padding(0, 15), centered, s.TextColor(c.dim), s.Hover(s.Underline(true)), s.Disabled(s.Opacity(.56))).Disabled(func() bool { return w.face.Get().disabled }).OnClick(cancel).Children(func() { ui.Text("取消登录") })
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
		w.qrPending.Set("")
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
