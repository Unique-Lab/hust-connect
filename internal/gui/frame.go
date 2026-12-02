// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const titleHeight = 36

var (
	frameClose    = tintedSVG{"close", `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="m6 6 12 12M18 6 6 18" fill="none" stroke="#000000" stroke-width="1.65" stroke-linecap="round"/></svg>`, theme.ColorNamePlaceHolder}
	frameMinimize = tintedSVG{"minimize", `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="M5 12h14" fill="none" stroke="#000000" stroke-width="1.65" stroke-linecap="round"/></svg>`, theme.ColorNamePlaceHolder}
)

type clientFrame struct {
	*fyne.Container
	title, outline *canvas.Rectangle
}

func newClientFrame(content fyne.CanvasObject, closeWindow, minimize func(), settings fyne.Settings) *clientFrame {
	logo := canvas.NewImageFromResource(appIcon)
	logo.FillMode = canvas.ImageFillContain
	logo.SetMinSize(fyne.NewSquareSize(14))
	name := widget.NewLabelWithStyle(appTitle, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	name.SizeName = desktopDetailSize
	leading := container.New(layout.NewCustomPaddedHBoxLayout(0), container.NewCenter(logo), container.NewCenter(name))
	button := func(icon fyne.Resource, label string, tapped func()) fyne.CanvasObject {
		control := &powerButton{Button: widget.Button{Icon: icon, OnTapped: tapped, Importance: widget.LowImportance}, label: label}
		control.ExtendBaseWidget(control)
		return container.NewThemeOverride(control, footerTheme{settings.Theme()})
	}
	trailing := container.NewHBox()
	if minimize != nil {
		trailing.Add(button(frameMinimize, "Minimize window", minimize))
	}
	trailing.Add(button(frameClose, "Close window", closeWindow))
	controls := container.NewBorder(nil, nil, leading, container.NewCenter(trailing))
	bar := canvas.NewRectangle(color.Transparent)
	bar.SetMinSize(fyne.NewSize(0, titleHeight))
	bar.StrokeWidth = 1
	inner := container.New(layout.NewCustomPaddedLayout(0, 0, 13, 10), controls)
	title := container.NewStack(bar, inner)
	outline := canvas.NewRectangle(color.Transparent)
	outline.StrokeWidth = 1
	frame := &clientFrame{
		Container: container.NewStack(container.New(frameLayout{}, title, content), outline),
		title:     bar,
		outline:   outline,
	}
	frame.updateTheme(settings)
	return frame
}

func (f *clientFrame) updateTheme(s fyne.Settings) {
	t, variant := s.Theme(), s.ThemeVariant()
	f.title.FillColor = t.Color(theme.ColorNameInputBackground, variant)
	f.title.StrokeColor = t.Color(theme.ColorNameSeparator, variant)
	f.outline.StrokeColor = t.Color(desktopBorder, variant)
	f.title.Refresh()
	f.outline.Refresh()
}

type frameLayout struct{}

func (frameLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	content := objects[1].MinSize()
	return fyne.NewSize(content.Width, titleHeight+content.Height)
}

func (frameLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	objects[0].Move(fyne.NewPos(0, 0))
	objects[0].Resize(fyne.NewSize(size.Width, titleHeight))
	objects[1].Move(fyne.NewPos(0, titleHeight))
	objects[1].Resize(fyne.NewSize(size.Width, fyne.Max(0, size.Height-titleHeight)))
}
