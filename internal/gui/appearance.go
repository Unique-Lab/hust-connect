// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"embed"
	"fmt"
	"image/color"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const (
	appearanceKey                             = "appearance"
	homeWidth, homeHeight                     = 352, 375
	desktopStatusSize     fyne.ThemeSizeName  = "hustStatus"
	desktopTitleSize      fyne.ThemeSizeName  = "hustTitle"
	desktopLogSize        fyne.ThemeSizeName  = "hustLog"
	desktopStage          fyne.ThemeColorName = "hustStage"
	shellTop              fyne.ThemeColorName = "hustTop"
)

//go:embed fonts/*.ttf icons/*.svg icons/app.png skin/*.png skin/*.svg
var assets embed.FS

func resource(path string) fyne.Resource {
	data, err := assets.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return fyne.NewStaticResource(path, data)
}

var (
	appIcon = resource("icons/app.png")
	regular = resource("fonts/Connect-Regular.ttf")
	bold    = resource("fonts/Connect-Semibold.ttf")
)

type desktopTheme struct {
	fyne.Theme
	appearance string
}

func (t desktopTheme) Font(style fyne.TextStyle) fyne.Resource {
	if style.Monospace || style.Italic {
		return t.Theme.Font(style)
	}
	if style.Bold {
		return bold
	}
	return regular
}

func (t desktopTheme) variant(v fyne.ThemeVariant) fyne.ThemeVariant {
	switch t.appearance {
	case "dark":
		return theme.VariantDark
	case "light":
		return theme.VariantLight
	}
	return v
}

func rgb(n uint32) color.NRGBA {
	return color.NRGBA{R: uint8(n >> 16), G: uint8(n >> 8), B: uint8(n), A: 255}
}

func (t desktopTheme) Color(name fyne.ThemeColorName, v fyne.ThemeVariant) color.Color {
	v = t.variant(v)
	var light, dark uint32
	switch name {
	case shellTop:
		light, dark = 0xfaf8f0, 0x3e4144
	case theme.ColorNameBackground:
		light, dark = 0xe6e3d9, 0x2c2f32
	case theme.ColorNameOverlayBackground:
		light, dark = 0xf5f4ed, 0x363839
	case theme.ColorNameForeground, theme.ColorNamePrimary:
		light, dark = 0x252624, 0xf2f1e9
	case theme.ColorNameForegroundOnPrimary:
		light, dark = 0xf5f4ed, 0x292b2d
	case theme.ColorNameDisabled, theme.ColorNamePlaceHolder:
		light, dark = 0x63625b, 0xb0b1af
	case theme.ColorNameSeparator, theme.ColorNameInputBorder:
		light, dark = 0xceccc2, 0x1b1c1c
	case theme.ColorNameButton, theme.ColorNameDisabledButton:
		light, dark = 0xe7e4db, 0x2b2d30
	case theme.ColorNameInputBackground, desktopStage:
		light, dark = 0xebe9df, 0x222425
	case theme.ColorNameError:
		light, dark = 0xa43818, 0xff9977
	default:
		return t.Theme.Color(name, v)
	}
	if v == theme.VariantLight {
		return rgb(light)
	}
	return rgb(dark)
}

func (t desktopTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case desktopStatusSize:
		return 24
	case desktopTitleSize:
		return 16
	case desktopLogSize:
		return 11
	case theme.SizeNameText:
		return 13
	case theme.SizeNameInlineIcon:
		return 18
	case theme.SizeNameButtonRadius:
		return 10
	case theme.SizeNamePopupRadius:
		return 18
	case theme.SizeNameModalBlurRadius:
		return 0
	}
	return t.Theme.Size(name)
}

type glyph string

func (g glyph) Name() string { return fmt.Sprintf("%s-%x.svg", string(g), theme.ForegroundColor()) }
func (g glyph) Content() []byte {
	r, green, b, _ := theme.ForegroundColor().RGBA()
	return []byte(strings.ReplaceAll(string(resource("icons/"+string(g)+".svg").Content()), "#000000", fmt.Sprintf("#%02x%02x%02x", r>>8, green>>8, b>>8)))
}

// Fyne normally paints opaque backgrounds even on low-importance buttons
// when hovered. These hit targets sit over the switch and mode artwork.
type overlayTheme struct {
	fyne.Theme
	radius float32
}

func (t overlayTheme) Size(n fyne.ThemeSizeName) float32 {
	if n == theme.SizeNameButtonRadius {
		return t.radius
	}
	return t.Theme.Size(n)
}

func (t overlayTheme) Color(n fyne.ThemeColorName, v fyne.ThemeVariant) color.Color {
	switch n {
	case theme.ColorNameButton, theme.ColorNameDisabledButton:
		return color.Transparent
	case theme.ColorNameHover:
		return color.NRGBA{R: 255, G: 255, B: 255, A: 8}
	case theme.ColorNameFocus:
		return color.NRGBA{R: 255, G: 135, B: 64, A: 60}
	}
	return t.Theme.Color(n, v)
}

type iconButton struct {
	widget.Button
	label string
}

func (b *iconButton) AccessibilityLabel() string { return b.label }

func control(name, label string, tap func()) *iconButton {
	b := &iconButton{Button: widget.Button{OnTapped: tap, Importance: widget.LowImportance}, label: label}
	if name != "" {
		b.Icon = glyph(name)
	}
	b.ExtendBaseWidget(b)
	return b
}

// All positions are logical pixels. Fyne scales the artwork and renders live
// text and controls independently of the decorative layers.
func place(c *fyne.Container, o fyne.CanvasObject, x, y, w, h float32) {
	o.Move(fyne.NewPos(x, y))
	o.Resize(fyne.NewSize(w, h))
	c.Add(o)
}

func (ui *sessionWindow) applyAppearance() {
	s := ui.app.Settings()
	t := desktopTheme{Theme: theme.DefaultTheme(), appearance: ui.app.Preferences().String(appearanceKey)}
	s.SetTheme(t)
	ui.refreshAppearance(s)
}

func (ui *sessionWindow) refreshAppearance(s fyne.Settings) {
	t, ok := s.Theme().(desktopTheme)
	if !ok {
		return
	}
	v := t.variant(s.ThemeVariant())
	skin := "ivory"
	if v == theme.VariantDark {
		skin = "graphite"
	}
	if ui.skin == skin {
		return
	}
	ui.skin = skin
	ui.shell.StartColor = t.Color(shellTop, v)
	ui.shell.EndColor = t.Color(theme.ColorNameBackground, v)
	ui.shell.Refresh()
	for img, part := range ui.art {
		img.Resource = resource("skin/" + skin + "-" + part)
		img.Refresh()
	}
	if ui.logBackdrop != nil {
		ui.logBackdrop.FillColor = t.Color(desktopStage, v)
		ui.logBackdrop.Refresh()
	}
	ui.home.Refresh()
}

func (ui *sessionWindow) buildHome() {
	size := fyne.NewSize(homeWidth, homeHeight)
	ui.home = container.NewWithoutLayout()
	ui.art = make(map[*canvas.Image]string)
	part := func(name string, x, y, w, h float32) *canvas.Image {
		img := canvas.NewImageFromResource(nil)
		ui.art[img] = name
		place(ui.home, img, x, y, w, h)
		return img
	}

	part("screw.png", 26, 44, 17, 17)
	part("screw.png", 309, 44, 17, 17)
	ui.lamp = canvas.NewCircle(rgb(0x999990))
	ui.lamp.StrokeWidth = 1
	ui.lamp.StrokeColor = color.NRGBA{A: 100}
	ui.status = widget.NewLabelWithStyle("", fyne.TextAlignCenter, fyne.TextStyle{Bold: true})
	ui.status.SizeName = desktopStatusSize
	light := container.NewGridWrap(fyne.NewSquareSize(12), ui.lamp)
	row := container.NewHBox(container.NewCenter(light), ui.status)
	place(ui.home, container.NewCenter(row), 48, 30, 256, 44)
	ui.detail = widget.NewButton("", ui.showDetails)
	ui.detail.Importance = widget.LowImportance
	ui.session = widget.NewLabelWithStyle("", fyne.TextAlignCenter, fyne.TextStyle{})
	ui.session.Importance = widget.LowImportance
	place(ui.home, container.NewStack(ui.session, ui.detail), 32, 72, 288, 30)

	part("track.png", 23, 118, 306, 92)
	ui.thumb = part("thumb.png", 93, 123, 82, 80)
	ui.power = control("", "Connect", ui.toggle)
	place(ui.home, container.NewThemeOverride(ui.power, overlayTheme{theme.DefaultTheme(), 43}), 90, 121, 172, 86)

	part("mode.png", 22, 250, 308, 58)
	ui.mode = widget.NewLabel("")
	network := widget.NewLabel("网络模式")
	network.Importance = widget.LowImportance
	left := container.NewHBox(container.NewCenter(widget.NewIcon(glyph("network"))), container.NewCenter(network))
	right := container.NewHBox(container.NewCenter(ui.mode), container.NewCenter(widget.NewIcon(glyph("next"))))
	ui.modeButton = control("", "网络模式", ui.showModes)
	place(ui.home, container.NewBorder(nil, nil, left, right), 40, 252, 272, 54)
	place(ui.home, container.NewThemeOverride(ui.modeButton, overlayTheme{theme.DefaultTheme(), 12}), 24, 252, 304, 54)

	part("vents.svg", 117, 328, 118, 24)
	part("key.png", 21, 318, 44, 44)
	part("key.png", 287, 318, 44, 44)
	ui.settings = control("settings", "设置", ui.showSettings)
	place(ui.home, control("logs", "连接记录", ui.showLogs), 25, 322, 36, 36)
	place(ui.home, ui.settings, 291, 322, 36, 36)

	ui.shell = canvas.NewVerticalGradient(color.White, color.Black)
	ui.home.Resize(size)
	ui.window.SetPadded(false)
	ui.window.SetContent(container.NewStack(ui.shell, container.NewCenter(container.NewGridWrap(size, ui.home))))
	ui.window.Resize(size)
	ui.window.SetFixedSize(true)
	ui.window.CenterOnScreen()
	ui.applyAppearance()
	ui.app.Settings().AddListener(func(s fyne.Settings) { ui.dispatch(func() { ui.refreshAppearance(s) }) })
}
