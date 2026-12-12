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

// PresentTerminal displays a QR code as Unicode Braille or as a temporary PNG.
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

// QR sides are 4n+1 modules. Four dots above and left, three below
// and right make the result fit whole 2x4 Braille cells.
func brailleArea(bounds image.Rectangle) image.Rectangle {
	area := bounds.Inset(-quietZone)
	area.Max = area.Max.Sub(image.Pt(1, 1))
	return area
}

func presentTerminalQR(output io.Writer, code barcode.Barcode, cols, rows int) (func(), error) {
	if cols <= 0 || rows <= 0 {
		return presentQRFile(output, code)
	}

	// Each Braille cell encodes two columns and four rows of QR modules.
	area := brailleArea(code.Bounds())
	width, height := (area.Dx()+1)/2, (area.Dy()+3)/4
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
	return nil, writeBrailleQR(output, code)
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

func writeBrailleQR(output io.Writer, code image.Image) error {
	bounds := code.Bounds()
	area := brailleArea(bounds)
	// Unicode Braille bits 0–2 and 3–5 run down each column. Bits 6 and 7
	// are the bottom pair. Leave dots beyond the quiet zone unlit.
	dots := [8]image.Point{{0, 0}, {0, 1}, {0, 2}, {1, 0}, {1, 1}, {1, 2}, {0, 3}, {1, 3}}
	var screen strings.Builder
	screen.WriteString(qrScanPrompt)
	for y := area.Min.Y; y < area.Max.Y; y += 4 {
		screen.WriteString("\x1b[97;40m")
		for x := area.Min.X; x < area.Max.X; x += 2 {
			cell := rune(0x28ff)
			for bit, offset := range dots {
				p := image.Pt(x, y).Add(offset)
				if !p.In(area) {
					cell &^= 1 << bit
				} else if p.In(bounds) {
					gray, _, _, _ := code.At(p.X, p.Y).RGBA()
					if gray == 0 {
						cell &^= 1 << bit
					}
				}
			}
			screen.WriteRune(cell)
		}
		screen.WriteString("\x1b[0m\n")
	}
	screen.WriteString(qrWaitPrompt)
	if _, err := io.WriteString(output, screen.String()); err != nil {
		return fmt.Errorf("display HUST login QR: %w", err)
	}
	return nil
}
