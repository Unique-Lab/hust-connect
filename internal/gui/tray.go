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
	"math"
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
	radius := float64(icon.Bounds().Dx()) / 5
	innerRadius := radius * math.Sqrt(2.0/3.0)
	cx := float64(icon.Bounds().Max.X) - radius
	cy := float64(icon.Bounds().Max.Y) - radius
	fill := color.RGBA{uint8(lamp >> 16), uint8(lamp >> 8), uint8(lamp), 255}
	ring := color.RGBA{37, 38, 36, 255}
	blend := func(dst, src color.RGBA, a float64) color.RGBA {
		if a <= 0 {
			return dst
		}
		if a >= 1 {
			return src
		}
		da := float64(dst.A) / 255
		outA := a + da*(1-a)
		if outA <= 0 {
			return color.RGBA{}
		}
		ch := func(sc, dc uint8) uint8 {
			v := (float64(sc)*a + float64(dc)*da*(1-a)) / outA
			return uint8(math.Round(v))
		}
		return color.RGBA{ch(src.R, dst.R), ch(src.G, dst.G), ch(src.B, dst.B), uint8(math.Round(outA * 255))}
	}
	minX := max(icon.Bounds().Min.X, int(math.Floor(cx-radius-1)))
	maxX := min(icon.Bounds().Max.X-1, int(math.Ceil(cx+radius+1)))
	minY := max(icon.Bounds().Min.Y, int(math.Floor(cy-radius-1)))
	maxY := min(icon.Bounds().Max.Y-1, int(math.Ceil(cy+radius+1)))
	for y := minY; y <= maxY; y++ {
		for x := minX; x <= maxX; x++ {
			d := math.Hypot(float64(x)-cx, float64(y)-cy)
			outerA := math.Max(0, math.Min(1, radius+0.5-d))
			if outerA <= 0 {
				continue
			}
			innerA := math.Max(0, math.Min(1, innerRadius+0.5-d))
			dot := blend(ring, fill, innerA)
			icon.SetRGBA(x, y, blend(icon.RGBAAt(x, y), dot, outerA))
		}
	}
	var buf bytes.Buffer
	if png.Encode(&buf, icon) != nil {
		return data
	}
	return buf.Bytes()
}
