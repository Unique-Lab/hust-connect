// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/png"
)

func (f face) trayTip() string {
	tip := appTitle + " · " + f.status
	if f.interactive && f.issue != "" {
		return tip + " · " + f.detail
	}
	return tip + " · " + f.mode
}

// Paint the same status lamp as the main window over the app icon.
func trayIcon(lamp uint32) []byte {
	data := resource("icons/app.png")
	src, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return data
	}
	icon := image.NewRGBA(src.Bounds())
	draw.Draw(icon, icon.Bounds(), src, image.Point{}, draw.Src)
	radius := icon.Bounds().Dx() / 5
	center := icon.Bounds().Max.Sub(image.Pt(radius, radius))
	fill := color.RGBA{uint8(lamp >> 16), uint8(lamp >> 8), uint8(lamp), 255}
	for y := -radius; y <= radius; y++ {
		for x := -radius; x <= radius; x++ {
			d := x*x + y*y
			if d <= radius*radius {
				c := fill
				if d > radius*radius*2/3 {
					c = color.RGBA{37, 38, 36, 255}
				}
				icon.SetRGBA(center.X+x, center.Y+y, c)
			}
		}
	}
	var buf bytes.Buffer
	if png.Encode(&buf, icon) != nil {
		return data
	}
	return buf.Bytes()
}
