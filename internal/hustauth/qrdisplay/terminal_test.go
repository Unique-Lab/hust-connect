// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package qrdisplay

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/boombuler/barcode/qr"
)

func TestBrailleDots(t *testing.T) {
	// One white module per cell, in row-major order.
	code := image.NewGray(image.Rect(1, 1, 17, 5))
	for i := range 8 {
		code.SetGray(1+2*i+i%2, 1+i/2, color.Gray{Y: 255})
	}
	var out bytes.Buffer
	if err := writeBrailleQR(&out, code); err != nil {
		t.Fatal(err)
	}
	const border = "\x1b[97;40m⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇\x1b[0m\n"
	want := qrScanPrompt + border + "\x1b[97;40m⣿⣿⠁⠈⠂⠐⠄⠠⡀⢀⣿⡇\x1b[0m\n" + "\x1b[97;40m⠿⠿⠿⠿⠿⠿⠿⠿⠿⠿⠿⠇\x1b[0m\n" + qrWaitPrompt
	if out.String() != want {
		t.Errorf("unexpected Braille layout: %q", out.String())
	}
}

func TestBrailleQuietZone(t *testing.T) {
	// The single dark dot is at (4,4) in an 8x8 grid.
	var out bytes.Buffer
	if err := writeBrailleQR(&out, image.NewGray(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	if len(lines) != 5 {
		t.Fatalf("unexpected output: %q", out.String())
	}
	for i, want := range []string{"⣿⣿⣿⣿", "⣿⣿⣾⣿"} {
		if lines[i+1] != "\x1b[97;40m"+want+"\x1b[0m" {
			t.Errorf("row %d = %q, want %q", i, lines[i+1], want)
		}
	}
}

func TestTerminalQRSelectsPresentation(t *testing.T) {
	// 65 modules plus the quiet zone occupy 36 columns by 18 rows.
	code, err := qr.Encode(strings.Repeat("a", 358), qr.L, qr.Auto)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name       string
		cols, rows int
		png        bool
	}{
		{"large", 113, 40, false}, {"laptop", 113, 31, false}, {"standard", 80, 24, false},
		{"exact height", 80, 20, false}, {"too short", 80, 19, true},
		{"wrapped prompt", 36, 21, false}, {"wrapped prompt clipped", 36, 20, true},
		{"too narrow", 35, 24, true}, {"size unavailable", 0, 0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			dismiss, err := presentTerminalQR(&output, code, tt.cols, tt.rows)
			if err != nil {
				t.Fatal(err)
			}
			if dismiss != nil {
				t.Cleanup(dismiss)
			}
			screen := output.String()
			if !tt.png {
				if dismiss != nil || strings.Count(screen, "\x1b[97;40m") != 18 || !strings.Contains(screen, strings.Repeat("⣿", 36)) {
					t.Fatalf("expected 36x18 Braille QR: %q", screen)
				}
				return
			}
			if strings.Contains(screen, "\x1b") || strings.Contains(screen, "Terminal too small") != (tt.cols > 0) {
				t.Fatalf("unexpected fallback: %q", screen)
			}
			if tt.name == "too short" && !strings.Contains(screen, "(80x19). Resize to at least 80x20") {
				t.Errorf("unexpected resize hint: %s", screen)
			}
			_, rest, _ := strings.Cut(screen, "Open the PNG and scan it with WeCom: ")
			path, _, _ := strings.Cut(rest, "\n")
			if dismiss == nil || path == "" {
				t.Fatal("expected a temporary file path and cleanup function")
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
				t.Errorf("QR image mode = %o", info.Mode().Perm())
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := png.Decode(bytes.NewReader(data)); err != nil {
				t.Fatal(err)
			}
			dismiss()
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary PNG cleanup: %v", err)
			}
		})
	}
}
