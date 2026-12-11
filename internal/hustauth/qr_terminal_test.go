// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image/png"
	"os"
	"strings"
	"testing"

	"github.com/boombuler/barcode/qr"
)

func TestOSC1337CapabilityReply(t *testing.T) {
	const prefix = "\x1b]1337;Capabilities="
	for _, tt := range []struct {
		name, reply, program string
		want                 bool
	}{
		{"iTerm2", prefix + "T3CwLrMSc7UUw9Ts3BFGsSyHNoSxFP\x07", "iTerm.app", true},
		{"mintty", prefix + "T3LrMSc7UUw17Ts3BFGsGoSyHSxF\x1b\\", "", true},
		{"Apple Terminal", "\x1b[?1;2c", "Apple_Terminal", false},
		{"ambiguous feature", prefix + "TSxFP\x07", "", false},
		{"different feature", prefix + "TFFo\x07", "", false},
		{"incomplete reply", prefix + "TFF", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var features string
			if match := osc1337Capabilities.FindStringSubmatch(tt.reply); match != nil {
				features = match[1]
			}
			if got := reportsInlineQR(features, tt.program); got != tt.want {
				t.Errorf("reportsInlineQR(%q, %q) = %t, want %t", features, tt.program, got, tt.want)
			}
		})
	}
}

func TestTerminalQRSelectsPresentation(t *testing.T) {
	code, err := qr.Encode("https://example.com/qr", qr.L, qr.Auto)
	if err != nil {
		t.Fatal(err)
	}
	width := code.Bounds().Dx() + 2*qrQuietZone
	rows := (width + 1) / 2
	for _, tt := range []struct {
		name       string
		inline     bool
		cols, rows int
		want       string
	}{
		{"image fits", true, rows, (rows+1)/2 + 6, "image"},
		{"text fits", false, width, rows + 3, "text"},
		{"text too narrow", false, width - 1, rows + 3, "file"},
		{"text too short after prompt wraps", false, width, rows + 2, "file"},
		{"image too short", true, width, (rows+1)/2 + 2, "file"},
		{"size unavailable", false, 0, 0, "file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			dismiss, err := presentTerminalQR(&output, code, tt.inline, tt.cols, tt.rows)
			if err != nil {
				t.Fatal(err)
			}
			if dismiss != nil {
				t.Cleanup(dismiss)
			}
			screen := output.String()
			switch tt.want {
			case "image":
				_, sequence, found := strings.Cut(screen, "\x1b]1337;File=inline=1;")
				_, payload, separator := strings.Cut(sequence, ":")
				encoded, _, terminator := strings.Cut(payload, "\x07")
				if dismiss != nil || !found || !separator || !terminator {
					t.Fatal("expected a complete inline image with no temporary file")
				}
				img, err := png.Decode(base64.NewDecoder(base64.StdEncoding, strings.NewReader(encoded)))
				if err != nil || img.Bounds().Dx() != width*8 {
					t.Fatalf("invalid inline PNG: %v", err)
				}
			case "text":
				if dismiss != nil || !strings.Contains(screen, "\x1b[97;40m") || strings.Contains(screen, "\x1b]1337;") {
					t.Fatal("expected terminal text with no temporary file")
				}
			case "file":
				_, rest, _ := strings.Cut(screen, "Open the PNG and scan it with WeCom: ")
				path, _, _ := strings.Cut(rest, "\n")
				if dismiss == nil || path == "" {
					t.Fatal("expected a temporary file path and cleanup function")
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
			}
		})
	}
}
