// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

// Package qrdisplay renders HUST login QR codes for desktop and terminal use.
package qrdisplay

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"

	"github.com/boombuler/barcode"
)

const quietZone = 4 // The white border is measured in QR modules.

// Render scales a QR code and adds a white border four modules wide.
func Render(code barcode.Barcode) (image.Image, error) {
	const pixel = 8
	const margin = quietZone * pixel
	size := code.Bounds().Dx() * pixel
	scaled, err := barcode.Scale(code, size, size)
	if err != nil {
		return nil, fmt.Errorf("scale HUST login QR: %w", err)
	}
	img := image.NewGray(image.Rect(0, 0, size+2*margin, size+2*margin))
	draw.Draw(img, img.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(margin, margin, margin+size, margin+size), scaled, image.Point{}, draw.Src)
	return img, nil
}
