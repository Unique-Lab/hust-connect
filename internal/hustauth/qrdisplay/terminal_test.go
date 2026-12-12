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

func TestTerminalQRSelectsPresentation(t *testing.T) {
	// 33 modules occupy 17 rows, plus one blank row on each side.
	code, err := qr.Encode(strings.Repeat("a", 76), qr.L, qr.Auto)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name       string
		cols, rows int
		png        bool
	}{
		{"large", 113, 40, false}, {"laptop", 113, 31, false}, {"standard", 80, 24, false},
		{"exact height", 80, 21, false}, {"too short", 80, 20, true},
		{"wrapped prompt", 37, 22, false}, {"wrapped prompt clipped", 37, 21, true},
		{"too narrow", 36, 24, true}, {"size unavailable", 0, 0, true},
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
				lines := strings.Split(screen, "\n")
				if dismiss != nil || len(lines) != 22 {
					t.Fatalf("expected 19 half-block rows and two prompts: %q", screen)
				}
				for _, line := range lines[1:20] {
					cells := strings.TrimSuffix(strings.TrimPrefix(line, "\x1b[30;107m"), "\x1b[0m")
					if len([]rune(cells)) != 37 {
						t.Fatalf("expected 37 half-block columns: %q", line)
					}
				}
				return
			}
			if strings.Contains(screen, "\x1b") || strings.Contains(screen, "Terminal too small") != (tt.cols > 0) {
				t.Fatalf("unexpected fallback: %q", screen)
			}
			if tt.name == "too short" && !strings.Contains(screen, "(80x20). Resize to at least 80x21") {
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

func TestHalfBlockLayout(t *testing.T) {
	// Exercise all four cells, a nonzero origin and an unpaired last row.
	code := image.NewGray(image.Rect(1, 1, 5, 4))
	code.SetGray(2, 2, color.Gray{Y: 255})
	code.SetGray(3, 1, color.Gray{Y: 255})
	code.SetGray(4, 1, color.Gray{Y: 255})
	code.SetGray(4, 2, color.Gray{Y: 255})
	var out bytes.Buffer
	if err := writeHalfBlockQR(&out, code); err != nil {
		t.Fatal(err)
	}
	want := qrScanPrompt +
		"\x1b[30;107m        \x1b[0m\n" +
		"\x1b[30;107m  █▀▄   \x1b[0m\n" +
		"\x1b[30;107m  ▀▀▀▀  \x1b[0m\n" +
		"\x1b[30;107m        \x1b[0m\n" + qrWaitPrompt
	if out.String() != want {
		t.Errorf("unexpected half-block layout: %q", out.String())
	}
}
