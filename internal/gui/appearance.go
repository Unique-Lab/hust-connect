// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	_ "embed"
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
	desktopStatusSize fyne.ThemeSizeName  = "hustStatus"
	desktopDetailSize fyne.ThemeSizeName  = "hustDetail"
	desktopLogSize    fyne.ThemeSizeName  = "hustLog"
	desktopIdle       fyne.ThemeColorName = "hustIdle"
	desktopStage      fyne.ThemeColorName = "hustStage"
	desktopBorder     fyne.ThemeColorName = "hustBorder"
)

type desktopTheme struct {
	fyne.Theme
}

func (t desktopTheme) Color(name fyne.ThemeColorName, v fyne.ThemeVariant) color.Color {
	var dark, light uint32
	switch name {
	case theme.ColorNameBackground, theme.ColorNameOverlayBackground:
		dark, light = 0x191b20, 0xfafafb
	case theme.ColorNameForeground:
		dark, light = 0xe6e8ec, 0x24272c
	case theme.ColorNameDisabled, theme.ColorNamePlaceHolder:
		dark, light = 0x8c929e, 0x737985
	case theme.ColorNameSeparator, theme.ColorNameInputBorder:
		dark, light = 0x30333a, 0xdfe2e7
	case theme.ColorNamePrimary:
		dark, light = 0x347ce1, 0x347ce1
	case theme.ColorNameForegroundOnPrimary:
		dark, light = 0xffffff, 0xffffff
	case theme.ColorNameSuccess:
		dark, light = 0x48b69b, 0x23836b
	case theme.ColorNameButton, theme.ColorNameDisabledButton:
		dark, light = 0x30343a, 0xe6e8eb
	case theme.ColorNameInputBackground:
		dark, light = 0x24262c, 0xebedf0
	case desktopIdle:
		dark, light = 0xa3aab8, 0x697586
	case desktopStage:
		dark, light = 0x101216, 0xe9ebef
	case desktopBorder:
		dark, light = 0x363940, 0xd6d9df
	case theme.ColorNameHover:
		if v == theme.VariantLight {
			return color.NRGBA{A: 14}
		}
		return color.NRGBA{R: 255, G: 255, B: 255, A: 16}
	default:
		return t.Theme.Color(name, v)
	}
	if v == theme.VariantLight {
		dark = light
	}
	return color.NRGBA{R: uint8(dark >> 16), G: uint8(dark >> 8), B: uint8(dark), A: 255}
}

func (t desktopTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case desktopStatusSize:
		return 23
	case desktopDetailSize:
		return 12
	case desktopLogSize:
		return 11
	case theme.SizeNameText:
		return 13
	case theme.SizeNameButtonRadius:
		return 9
	case theme.SizeNameInputRadius:
		return 6
	default:
		return t.Theme.Size(name)
	}
}

type powerTheme struct{ fyne.Theme }

func (t powerTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNameButtonRadius:
		return 58
	case theme.SizeNameInnerPadding:
		return 0
	default:
		return t.Theme.Size(name)
	}
}

type powerButton struct {
	widget.Button
	label string
}

func (b *powerButton) AccessibilityLabel() string { return b.label }

//go:embed fonts/campus-caption.otf
var campusCaption []byte

var subtitleFont = fyne.NewStaticResource("campus-caption.otf", campusCaption)

type footerTheme struct{ fyne.Theme }

func (t footerTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNameText:
		return 12
	case theme.SizeNameInlineIcon:
		return 15
	case theme.SizeNameButtonRadius:
		return 5
	case theme.SizeNameInnerPadding:
		return 2
	default:
		return t.Theme.Size(name)
	}
}

func (t footerTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	if name == theme.ColorNameForeground {
		name = theme.ColorNamePlaceHolder
	}
	return t.Theme.Color(name, variant)
}

// Reuse the vector outlines and power rings from the supplied reference.
var (
	powerArtwork = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 140 140"><g stroke="#000000" fill="#000000"><circle cx="70" cy="70" r="66" fill-opacity=".035" stroke-opacity=".1"/><circle cx="70" cy="70" r="55" fill-opacity=".055" stroke-opacity=".25"/><circle cx="70" cy="70" r="44" fill-opacity=".07" stroke-width="1.4"/><path d="M70 44V68M52 53A25 25 0 1 0 88 53" fill="none" stroke-width="3.5" stroke-linecap="round"/></g></svg>`
	powerIdle    = tintedSVG{"power", powerArtwork, desktopIdle}
	powerActive  = tintedSVG{"power", powerArtwork, theme.ColorNameSuccess}
)

//go:embed icons/shield.svg
var shieldArtwork string

//go:embed icons/gateway.svg
var gatewayArtwork string

//go:embed icons/routing.svg
var routingArtwork string

//go:embed icons/network.svg
var networkArtwork string

//go:embed icons/session.svg
var sessionArtwork string

//go:embed icons/logs.svg
var logsArtwork string

//go:embed icons/settings.svg
var settingsArtwork string

var (
	appIcon      = tintedSVG{"shield", shieldArtwork, theme.ColorNameForeground}
	gatewayIcon  = tintedSVG{"gateway", gatewayArtwork, theme.ColorNamePlaceHolder}
	routingIcon  = tintedSVG{"routing", routingArtwork, theme.ColorNamePlaceHolder}
	networkIcon  = tintedSVG{"network", networkArtwork, theme.ColorNamePlaceHolder}
	sessionIcon  = tintedSVG{"session", sessionArtwork, theme.ColorNamePlaceHolder}
	logsIcon     = tintedSVG{"logs", logsArtwork, theme.ColorNamePlaceHolder}
	settingsIcon = tintedSVG{"settings", settingsArtwork, theme.ColorNamePlaceHolder}
)

// Retint only the reference's color token so the vector strokes and opacity stay intact.
type tintedSVG struct {
	name, source string
	tint         fyne.ThemeColorName
}

func (r tintedSVG) ThemeColorName() fyne.ThemeColorName { return r.tint }
func (r tintedSVG) Name() string                        { return r.name + "-" + r.hexColor() + ".svg" }
func (r tintedSVG) Content() []byte {
	return []byte(strings.ReplaceAll(r.source, "#000000", "#"+r.hexColor()))
}

func (r tintedSVG) hexColor() string {
	red, green, blue, _ := theme.Color(r.tint).RGBA()
	return fmt.Sprintf("%02x%02x%02x", red>>8, green>>8, blue>>8)
}

func mutedLabel(text string) *widget.Label {
	label := widget.NewLabel(text)
	label.Importance = widget.LowImportance
	label.SizeName = desktopDetailSize
	return label
}

func detailRow(icon fyne.Resource, name string, value *widget.Label) fyne.CanvasObject {
	image := canvas.NewImageFromResource(icon)
	image.FillMode = canvas.ImageFillContain
	image.SetMinSize(fyne.NewSquareSize(16))
	value.SizeName = desktopDetailSize
	value.Alignment = fyne.TextAlignTrailing
	left := container.NewHBox(container.NewCenter(image), container.NewCenter(mutedLabel(name)))
	return container.NewBorder(nil, nil, left, container.NewCenter(value))
}

const homeWidth, homeHeight = 340, 474 // The content dimensions below the title bar.

type homeLayout struct{}

func (homeLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	return fyne.NewSize(homeWidth, homeHeight+issueHeight(objects[4]))
}

func (homeLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	const inset = 20
	issue := issueHeight(objects[4])
	extra := fyne.Max(0, size.Height-homeHeight-issue)
	width := fyne.Max(0, size.Width-2*inset)
	place := func(index int, x, y, w, h float32) {
		objects[index].Move(fyne.NewPos(x, y))
		objects[index].Resize(fyne.NewSize(w, h))
	}
	place(0, (size.Width-116)/2, 24+extra/2, 116, 116)
	place(1, inset, 148+extra/2, width, 29)
	place(2, inset, 179+extra/2, width, 18)
	place(3, (size.Width-184)/2, 218+extra/2, 184, 36)
	place(4, inset, 258+extra/2, width, issue)
	top := 277 + extra + issue
	place(5, inset, top, width, 1)
	for row := range 4 {
		place(6+row, inset, top+4+36*float32(row), width, 36)
	}
	place(10, inset, top+152, width, 1)
	logsWidth := objects[11].MinSize().Width
	settingsWidth := objects[12].MinSize().Width
	place(11, inset, top+158, logsWidth, 33)
	place(12, size.Width-inset-settingsWidth, top+158, settingsWidth, 33)
}

func issueHeight(issue fyne.CanvasObject) float32 {
	if issue.Visible() {
		return 82
	}
	return 0
}
