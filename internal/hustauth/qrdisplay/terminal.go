// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package qrdisplay

import (
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"strings"

	"github.com/boombuler/barcode"
)

const (
	qrScanPrompt = "Scan this QR code with WeCom:\n"
	qrWaitPrompt = "Waiting for HUST authorization (Ctrl+C cancels).\n"
)

// PresentTerminal displays a QR code as Unicode half blocks or as a temporary PNG.
// Call the returned cleanup function, if non-nil, when the login attempt ends.
func PresentTerminal(output io.Writer, code barcode.Barcode) (func(), error) {
	file, ok := output.(*os.File)
	if !ok || os.Getenv("TERM") == "dumb" {
		return presentQRFile(output, code)
	}
	cols, rows, restore := prepareTerminal(file)
	if restore != nil {
		defer restore()
	}
	return presentTerminalQR(output, code, cols, rows)
}

// Each row holds two modules. Leave one blank row above and below.
func halfBlockArea(bounds image.Rectangle) image.Rectangle {
	return bounds.Inset(-2)
}

func presentTerminalQR(output io.Writer, code barcode.Barcode, cols, rows int) (func(), error) {
	if cols <= 0 || rows <= 0 {
		return presentQRFile(output, code)
	}

	area := halfBlockArea(code.Bounds())
	width, height := area.Dx(), (area.Dy()+1)/2
	lineWidth := max(cols, width)
	promptRows := func(prompt string) int {
		n := len(strings.TrimSuffix(prompt, "\n"))
		return (n + lineWidth - 1) / lineWidth
	}
	required := height + promptRows(qrScanPrompt) + promptRows(qrWaitPrompt)
	if cols < width || rows < required {
		if _, err := fmt.Fprintf(output, "Terminal too small for QR code (%dx%d). Resize to at least %dx%d and retry, or open the PNG below.\n", cols, rows, lineWidth, required); err != nil {
			return nil, err
		}
		return presentQRFile(output, code)
	}
	return nil, writeHalfBlockQR(output, code)
}

func presentQRFile(output io.Writer, code barcode.Barcode) (func(), error) {
	img, err := Render(code)
	if err != nil {
		return nil, err
	}
	file, err := os.CreateTemp("", "hust-connect-qr-*.png")
	if err != nil {
		return nil, fmt.Errorf("create HUST login QR file: %w", err)
	}
	remove := func() { _ = os.Remove(file.Name()) }
	if err := errors.Join(png.Encode(file, img), file.Close()); err != nil {
		remove()
		return nil, fmt.Errorf("write HUST login QR file: %w", err)
	}
	if _, err := fmt.Fprintf(output, "Open the PNG and scan it with WeCom: %s\n%s", file.Name(), qrWaitPrompt); err != nil {
		remove()
		return nil, fmt.Errorf("display HUST login QR file path: %w", err)
	}
	return remove, nil
}

func writeHalfBlockQR(output io.Writer, code image.Image) error {
	bounds := code.Bounds()
	area := halfBlockArea(bounds)
	isBlack := func(x, y int) bool {
		if !image.Pt(x, y).In(bounds) {
			return false
		}
		gray, _, _, _ := code.At(x, y).RGBA()
		return gray == 0
	}

	var screen strings.Builder
	screen.WriteString(qrScanPrompt)
	for y := area.Min.Y; y < area.Max.Y; y += 2 {
		// Use one background so gaps around block glyphs have the same color.
		screen.WriteString("\x1b[30;107m") // Black on bright white.
		for x := area.Min.X; x < area.Max.X; x++ {
			switch top, bottom := isBlack(x, y), isBlack(x, y+1); {
			case top && bottom:
				screen.WriteRune('█')
			case top:
				screen.WriteRune('▀')
			case bottom:
				screen.WriteRune('▄')
			default:
				screen.WriteByte(' ')
			}
		}
		screen.WriteString("\x1b[0m\n")
	}
	screen.WriteString(qrWaitPrompt)
	if _, err := io.WriteString(output, screen.String()); err != nil {
		return fmt.Errorf("display HUST login QR: %w", err)
	}
	return nil
}
