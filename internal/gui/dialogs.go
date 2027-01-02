// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"fmt"
	"image"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core"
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
	w.saveError.Set("")
	w.diagOpen.Store(false)
	w.page.Set("")
}

func (w *sessionWindow) openPage(page string) {
	w.saveError.Set("")
	w.diagOpen.Store(page == "连接诊断")
	w.page.Set(page)
}

func (w *sessionWindow) back() {
	if w.fromSettings {
		w.fromSettings = false
		w.openPage("设置")
		return
	}
	w.closeSettings()
}

var sheetMotionAttr = ui.Animate(&ui.Transition{Animation: ui.Animation{Duration: 210 * time.Millisecond}})

func (w *sessionWindow) sheetMotion() s.Attr {
	if w.reduceMotion.Peek() {
		return s.Of()
	}
	return sheetMotionAttr
}

func friendlyOS(goos string) string {
	switch goos {
	case "linux":
		return "Linux"
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	default:
		return goos
	}
}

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
		if w.face.Peek().issue != "" {
			title = "连接警告"
		} else {
			title = manualMode
		}
	}
	motion := w.sheetMotion()
	ui.Overlay(func() {
		ui.Column().Modal().Style(
			s.Position(s.Absolute), s.Left(0), s.Top(0), s.Width(s.Fill), s.Height(s.Fill), motion, s.Enter(s.Opacity(0)), s.Exit(s.Opacity(0)), s.Background(s.Hex("#0c0d1059")),
			s.Font(bodyFamily), s.FontSize(14), s.TextColor(c.ink),
		).Children(func() {
			ui.Shortcut(0, ui.KeyEscape, w.back)
			ui.Shortcut(ui.Cmd, ui.KeyQ, w.quit)
			ui.Box().Style(s.Width(s.Fill), s.Grow(1)).OnClick(w.back)
			ui.Column().Role(ui.RoleDialog).Label(title).Style(
				motion, s.Enter(s.Y(36)), s.Exit(s.Y(36)),
				s.Width(s.Fill), s.MaxHeight(s.Fill), s.When(page == "连接诊断", s.Height(374)), s.Background(c.paper), s.Radius(21, 21, 0, 0),
				s.Padding(18, 14, 12), s.Gap(6), s.When(page == "连接诊断", s.Padding(12, 16, 12), s.Gap(6)),
				s.Shadow(s.BoxShadow{Y: -8, Blur: 30, Color: s.Hex("#00000022")}, s.BoxShadow{Inset: true, Y: 1, Blur: 1, Color: c.rim}),
			).Children(func() {
				ui.Column().Style(s.When(page != "连接诊断", s.Padding(0, 8))).Children(func() { w.sheetHeading(title, c) })
				if page == "连接诊断" {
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
					case "代理端口":
						w.ports(c)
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
		if title == "连接诊断" {
			w.logActions(c)
		}
		ui.ButtonBase().Label("关闭").Style(
			s.Width(32), s.Height(32), centered, s.Radius(9), s.MarginRight(-6), s.TextColor(c.dim), s.Hover(s.Background(c.recess), s.TextColor(c.ink)),
		).OnClick(w.closeSettings).Children(func() {
			ui.Icon(glyph("x")).Style(s.Width(18), s.Height(18))
		})
	})
}

func (w *sessionWindow) diagSummaryText() string {
	d := w.diag.Peek()
	health := func(failed bool) string {
		if failed {
			return "异常"
		}
		return "正常"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "HUST Connect %s (%s)\n", d.build, friendlyOS(runtime.GOOS))
	fmt.Fprintf(&b, "状态: %s · %s\n", d.status, d.mode)
	fmt.Fprintf(&b, "阶段: %s\n", d.stage)
	if d.reason != "" && d.reason != "stopped" {
		fmt.Fprintf(&b, "原因: %s (阶段: %s)\n", d.reason, d.failedAt)
	}
	if d.connected {
		fmt.Fprintf(&b, "在线时长: %s · 活跃连接: %d\n", d.online, d.trackedFlows)
	}
	fmt.Fprintf(&b, "DNS 缓存: 命中 %d / 未命中 %d · 刷新: %d\n", d.dnsHits, d.dnsMisses, d.refreshes)
	fmt.Fprintf(&b, "健康检查: 网关 %s · 代理 %s · DNS %s · 刷新 %s\n",
		health(d.gatewayFailed), health(d.proxyChanged), health(d.dnsFailed), health(d.refreshFailed))
	fmt.Fprintf(&b, "本地代理: HTTP %s · SOCKS5 %s\n", w.prefs.httpAddr(), w.prefs.socksAddr())
	if w.prefs.UpstreamProxy != "" {
		fmt.Fprintf(&b, "上游代理: %s\n", w.prefs.UpstreamProxy)
	}
	if len(w.logs) > 0 {
		b.WriteString("\n--- 事件记录 ---\n")
		b.WriteString(strings.Join(w.logs, "\n"))
	}
	return b.String()
}

func (w *sessionWindow) logPanel(c sheetColors) {
	// Hero status card with live lamp dot, stage + clock, and health badge.
	ui.Row().Style(
		s.Align(s.Center), s.Gap(10), s.Padding(8, 12), s.Radius(12),
		s.BorderWidth(1), s.BorderColor(c.low),
		ui.GradientFill(ui.LinearGradient{From: c.top, To: c.bottom, Angle: 180}),
		s.Shadow(s.BoxShadow{Inset: true, Y: 1, Blur: 1, Color: c.rim}, s.BoxShadow{Y: 1, Blur: 2, Color: s.Hex("#00000010")}),
	).Children(func() {
		ui.Box().Style(s.Width(9), s.Height(9), s.Radius(5), s.BorderWidth(1), s.BorderColor(s.RGBA(0, 0, 0, .24)), s.Dynamic(func() s.Attr {
			lamp := w.face.Get().lamp
			r, g, b := uint8(lamp>>16), uint8(lamp>>8), uint8(lamp)
			return s.Of(s.Background(s.RGB(r, g, b)), s.Shadow(s.BoxShadow{Blur: 6, Color: s.RGBA(r, g, b, .5)}))
		}))
		ui.Column().Style(s.Width(0), s.Grow(1), s.Gap(2)).Children(func() {
			ui.Text(func() string {
				d := w.diag.Get()
				return d.status + " · " + d.mode
			}).Style(s.FontSize(13), titleFont)
			ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
				ui.Text(func() string {
					d := w.diag.Get()
					if d.reason != "" && d.reason != "stopped" {
						return d.stage + " · " + d.reason
					}
					return d.stage
				}).Style(s.FontSize(11), s.Dynamic(func() s.Attr {
					r := w.diag.Get().reason
					if r != "" && r != "stopped" {
						return s.TextColor(c.alert)
					}
					return s.TextColor(c.dim)
				}))
				ui.Show(func() bool { return w.diag.Get().connected }, func() {
					ui.Text("·").Style(s.FontSize(11), s.TextColor(c.dim))
					ui.Text(func() string { return w.diag.Get().online }).Style(s.Font(monoFamily), s.FontSize(11), s.TextColor(c.dim))
				})
			})
		})
		ui.Box().Style(s.Padding(3, 8), s.Radius(9), s.BorderWidth(1), s.Dynamic(func() s.Attr {
			d := w.diag.Get()
			if d.gatewayFailed || d.proxyChanged || d.dnsFailed || d.refreshFailed {
				return s.Of(s.Background(s.RGBA(228, 64, 56, .14)), s.BorderColor(s.RGBA(228, 64, 56, .32)))
			}
			return s.Of(s.Background(s.RGBA(110, 195, 70, .14)), s.BorderColor(s.RGBA(110, 195, 70, .30)))
		})).Children(func() {
			ui.Text(func() string {
				d := w.diag.Get()
				bad := 0
				for _, failed := range []bool{d.gatewayFailed, d.proxyChanged, d.dnsFailed, d.refreshFailed} {
					if failed {
						bad++
					}
				}
				if bad == 0 {
					return "全部正常"
				}
				return fmt.Sprintf("%d项异常", bad)
			}).Style(s.FontSize(11), titleFont, s.Dynamic(func() s.Attr {
				d := w.diag.Get()
				if d.gatewayFailed || d.proxyChanged || d.dnsFailed || d.refreshFailed {
					return s.TextColor(c.alert)
				}
				return s.TextColor(c.ink)
			}))
		})
	})

	// 2x2 single-line KPI tiles.
	tile := func(label string, val func() string, alert func() bool) {
		ui.Row().Style(
			s.Width(0), s.Grow(1), s.Height(30), s.Align(s.Center), s.Justify(s.SpaceBetween),
			s.Padding(0, 10), s.Radius(9),
			s.Background(c.recess), s.BorderWidth(1), s.BorderColor(c.low), s.Gap(4),
		).Children(func() {
			ui.Text(label).Style(s.FontSize(12), s.TextColor(c.dim), s.Shrink(0))
			ui.Text(val).Style(s.FontSize(12), titleFont, s.Shrink(0), s.Dynamic(func() s.Attr {
				if alert != nil && alert() {
					return s.TextColor(c.alert)
				}
				return s.TextColor(c.ink)
			}))
		})
	}
	ui.Row().Style(s.Gap(6)).Children(func() {
		tile("活跃连接", func() string {
			d := w.diag.Get()
			if !d.connected {
				return "—"
			}
			return fmt.Sprintf("%d", d.trackedFlows)
		}, nil)
		tile("DNS 命中", func() string {
			d := w.diag.Get()
			total := d.dnsHits + d.dnsMisses
			if total == 0 {
				return "—"
			}
			return fmt.Sprintf("%d%%", d.dnsHits*100/total)
		}, func() bool { return w.diag.Get().dnsFailed })
	})
	ui.Row().Style(s.Gap(6)).Children(func() {
		tile("会话刷新", func() string {
			return fmt.Sprintf("%d 次", w.diag.Get().refreshes)
		}, func() bool { return w.diag.Get().refreshFailed })
		tile("构建版本", func() string {
			return w.diag.Get().build
		}, nil)
	})

	// Compact health check pill bar.
	healthPill := func(name string, failed func() bool) {
		ui.Row().Style(
			s.Width(0), s.Grow(1), s.Align(s.Center), s.Justify(s.Center), s.Gap(5),
			s.Height(24), s.Radius(7), s.Background(c.recess),
		).Children(func() {
			ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Dynamic(func() s.Attr {
				if failed() {
					return s.Background(s.RGB(0xe4, 0x40, 0x38))
				}
				return s.Background(s.RGB(0x7c, 0xc9, 0x4e))
			}))
			ui.Text(name).Style(s.FontSize(11), s.Dynamic(func() s.Attr {
				if failed() {
					return s.TextColor(c.alert)
				}
				return s.TextColor(c.dim)
			}))
		})
	}
	ui.Row().Style(s.Gap(5)).Children(func() {
		ui.Text("健康检查").Style(s.FontSize(11), s.TextColor(c.dim), s.Width(48), s.Shrink(0), s.AlignSelf(s.Center))
		healthPill("网关", func() bool { return w.diag.Get().gatewayFailed })
		healthPill("代理", func() bool { return w.diag.Get().proxyChanged })
		healthPill("DNS", func() bool { return w.diag.Get().dnsFailed })
		healthPill("刷新", func() bool { return w.diag.Get().refreshFailed })
	})

	// Proxy route strip (strictly single-line, using glyphs present in Connect-Regular).
	ui.Row().Style(
		s.Align(s.Center), s.Justify(s.SpaceBetween), s.Height(28), s.Padding(0, 10),
		s.Radius(9), s.Background(c.recess), s.Gap(8),
	).Children(func() {
		ui.Text("本地代理").Style(s.FontSize(12), s.TextColor(c.dim), s.Shrink(0))
		ui.Text(func() string {
			route := fmt.Sprintf("%d / %d", w.prefs.httpPort(), w.prefs.socksPort())
			if w.prefs.UpstreamProxy != "" {
				return route + " › " + strings.TrimPrefix(strings.TrimPrefix(w.prefs.UpstreamProxy, "http://"), "socks5://")
			}
			return route + " › 直连"
		}).Style(s.FontSize(12), s.SingleLine(true), s.Shrink(1), s.Dynamic(func() s.Attr {
			if w.diag.Get().proxyChanged {
				return s.TextColor(c.alert)
			}
			return s.TextColor(c.ink)
		}))
	})

	// Recent events header + OS name.
	ui.Row().Style(s.Align(s.Center), s.Justify(s.SpaceBetween), s.Padding(2, 2, 0)).Children(func() {
		ui.Text("最近事件").Style(s.FontSize(12), s.TextColor(c.dim))
		ui.Text(friendlyOS(runtime.GOOS)).Style(s.FontSize(11), s.TextColor(c.dim))
	})
	ui.Box().Style(s.Grow(1), s.Height(0), s.Padding(7, 10), s.Background(c.recess), s.Radius(9), s.BorderWidth(1), s.BorderColor(c.low)).Children(func() {
		ui.Show(func() bool { return len(w.logEntries.Get()) == 0 }, func() { ui.Text("暂无事件记录").Style(s.TextColor(c.dim), s.FontSize(12)) }, func() {
			ui.ScrollView().FollowEnd().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				ui.Column().Style(s.Width(s.Fill)).Children(func() {
					ui.For(w.logEntries, func(e logEntry) uint64 { return e.id }, func(e logEntry) {
						ui.RichText(func() {
							ui.Spans(func() []ui.Span { return c.logLineSpans(e.raw) })
						}).Style(s.FontSize(12), s.LineHeight(1.55), s.Width(s.Fill))
					})
				})
			})
		})
	})
	ui.Show(func() bool { return w.face.Get().issue != "" }, func() {
		ui.ButtonBase().Label("查看详情").Style(c.key(nil)).OnClick(func() { w.openPage("连接详情") }).Children(func() {
			ui.Text("查看详情")
			ui.Spacer()
			ui.Icon(glyph("next"))
		})
	})
}

// Keep the complete diagnostic record on the clipboard. Show local time
// and the event on screen so the metadata doesn't occupy a line of its own.
func (c sheetColors) logLineSpans(line string) []ui.Span {
	stampStyle := s.Of(s.Font(monoFamily), s.FontSize(13), s.TextColor(c.dim))
	meta, event, ok := strings.Cut(line, " [gui] ")
	level, stamp, _ := strings.Cut(meta, " ")
	t, err := time.Parse(time.RFC3339, stamp)
	if !ok || err != nil {
		return []ui.Span{{Text: line}}
	}
	spans := []ui.Span{{Text: t.Local().Format("15:04:05") + "   ", Style: stampStyle}}
	if level != "INFO" {
		spans = append(spans, ui.Span{Text: level + " ", Style: s.TextColor(c.alert)})
	}
	return append(spans, ui.Span{Text: displayEvent(event)})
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
	action := func(name string, click func(), disabled func() bool) {
		ui.ButtonBase().Label(name).Disabled(disabled).Style(s.Width(56), s.Height(30), centered, s.MarginRight(6), s.Background(c.recess), s.Radius(9), s.Hover(s.Background(c.low)), s.Disabled(s.Opacity(.55))).OnClick(click).Children(func() { ui.Text(name).Style(s.FontSize(14)) })
	}
	action("复制", func() {
		ui.Current().WriteClipboard(w.diagSummaryText())
		ui.Current().AddToast(ui.Toast{ID: "copied", Title: "已复制", Timeout: 1500 * time.Millisecond})
	}, func() bool { return false })
	action("清除", func() {
		w.logs = nil
		w.logEntries.Set(nil)
	}, func() bool { return len(w.logEntries.Get()) == 0 })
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
	ui.ButtonBase().Label("登录设置").Style(c.key(nil)).OnClick(func() { w.fromSettings = true; w.openPage("登录设置") }).Children(func() {
		ui.Icon(glyph("session")).Style(s.Width(18), s.Height(18))
		ui.Text("登录设置")
		ui.Spacer()
		ui.Text(method).Style(s.TextColor(c.dim))
		ui.Icon(glyph("next")).Style(s.Width(15), s.Height(15))
	})
	ui.ButtonBase().Label("代理端口").Style(c.key(nil)).OnClick(func() { w.fromSettings = true; w.openPage("代理端口") }).Children(func() {
		ui.Icon(glyph("manual")).Style(s.Width(18), s.Height(18))
		ui.Text("代理端口")
		ui.Spacer()
		summary := fmt.Sprintf("%d / %d", w.prefs.httpPort(), w.prefs.socksPort())
		if w.prefs.UpstreamProxy != "" {
			summary += " · 上游"
		}
		ui.Text(summary).Style(s.FontSize(13), s.TextColor(c.dim))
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

func (w *sessionWindow) ports(c sheetColors) {
	locked := !w.editable()
	httpText := ui.NewSignal(strconv.Itoa(w.prefs.httpPort()))
	socksText := ui.NewSignal(strconv.Itoa(w.prefs.socksPort()))
	upstreamText := ui.NewSignal(w.prefs.UpstreamProxy)
	message := ui.NewSignal("")
	if locked {
		ui.Text("断开后可更改代理端口").Style(s.TextColor(c.dim), s.FontSize(14))
	}
	advanced := ui.NewSignal(w.prefs.UpstreamProxy != "")
	field := func(label, placeholder string, val *ui.Signal[string]) {
		ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
			ui.Text(label).Style(s.Width(72))
			ui.TextInput(val).Placeholder(placeholder).Label(label).Disabled(locked).Style(
				s.Width(0), s.Grow(1), s.Height(40), s.Radius(9),
				s.TextColor(c.ink), s.Background(c.recess), s.BorderColor(c.low),
			)
		})
	}
	field("HTTP 端口", strconv.Itoa(defaultHTTPPort), httpText)
	field("SOCKS5 端口", strconv.Itoa(defaultSOCKSPort), socksText)
	ui.ButtonBase().Label("高级设置").Expanded(advanced.Get).Style(s.Height(30), s.Direction(s.Horizontal), s.Align(s.Center), s.TextColor(c.dim), s.FontSize(14)).OnClick(func() { advanced.Set(!advanced.Peek()) }).Children(func() {
		ui.Text(func() string {
			if strings.TrimSpace(upstreamText.Get()) != "" {
				return "已设置上游"
			}
			return "直连（无上游）"
		})
		ui.Spacer()
		ui.Text(func() string {
			if advanced.Get() {
				return "收起"
			}
			return "高级设置 ›"
		})
	})
	ui.Show(advanced.Get, func() {
		field("上游代理", "留空直连，如 http://127.0.0.1:7890", upstreamText)
		ui.Text("非校内流量转发至上游代理（支持 HTTP 和 SOCKS5，上游代理无需开启系统代理模式）").Style(s.FontSize(12), s.TextColor(c.dim))
	})
	ui.Show(func() bool { return message.Get() != "" }, func() {
		ui.Text(message.Get).Style(s.FontSize(14), s.TextColor(c.alert))
	})
	ui.Row().Style(s.Gap(8)).Children(func() {
		c.primary("恢复默认", func() {
			httpText.Set(strconv.Itoa(defaultHTTPPort))
			socksText.Set(strconv.Itoa(defaultSOCKSPort))
			upstreamText.Set("")
			message.Set("")
		}).Disabled(locked).Style(s.Grow(1))
		c.primary("保存", func() {
			if !w.editable() {
				return
			}
			hp, err1 := parsePort(httpText.Peek())
			sp, err2 := parsePort(socksText.Peek())
			if err1 != nil || err2 != nil {
				message.Set("请输入 1–65535 之间的有效端口号")
				return
			}
			if hp == sp {
				message.Set("HTTP 与 SOCKS5 端口不能相同")
				return
			}
			upstream := strings.TrimSpace(upstreamText.Peek())
			if upstream != "" {
				_, upstreamAddr, err := core.ParseUpstreamProxy(upstream)
				if err != nil {
					message.Set("上游代理格式需为 http:// 或 socks5://host:port（不含账号密码）")
					return
				}
				if upstreamAddr == fmt.Sprintf("127.0.0.1:%d", hp) || upstreamAddr == fmt.Sprintf("127.0.0.1:%d", sp) {
					message.Set("上游代理不能指向本程序自己的端口")
					return
				}
			}
			p := w.prefs
			p.HTTPPort = hp
			p.SOCKSPort = sp
			p.UpstreamProxy = upstream
			if w.save(p) {
				w.back()
				w.render()
			}
		}).Disabled(locked).Style(s.Grow(1))
	})
}

func parsePort(raw string) (int, error) {
	port, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port: %q", raw)
	}
	return port, nil
}

func (w *sessionWindow) details(c sheetColors, manual, failed bool) {
	if manual {
		ui.Text("请在需要访问校内资源的应用中填写代理地址")
		w.address(c, "HTTP", w.prefs.httpAddr())
		w.address(c, "SOCKS5", w.prefs.socksAddr())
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
			ui.Current().AddToast(ui.Toast{ID: "copied", Title: "已复制", Timeout: 1500 * time.Millisecond})
			label.Set("已复制")
			ui.Current().After(1500*time.Millisecond, func() { label.Set("复制") })
		}).Children(func() { ui.Text(label) })
	})
}

func (w *sessionWindow) showLogs() {
	w.syncLogEntries()
	w.openPage("连接诊断")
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
