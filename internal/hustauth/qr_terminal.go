// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/boombuler/barcode"
)

const (
	qrScanPrompt = "Scan this QR code with WeCom:\n"
	qrWaitPrompt = "Waiting for HUST authorization (Ctrl+C cancels).\n"
)

func startTerminalQRProbe(ctx context.Context, output io.Writer) (qrPresenter, func()) {
	file, _ := output.(*os.File)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var inline bool
	go func() {
		defer close(done)
		inline = supportsInlineQR(ctx, file)
	}()

	present := func(ctx context.Context, code barcode.Barcode) (func(), error) {
		<-done
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cols, rows := terminalSize(file)
		return presentTerminalQR(output, code, inline, cols, rows)
	}
	stop := func() {
		cancel()
		<-done // Wait until the probe has restored the terminal settings.
	}
	return present, stop
}

var (
	osc1337Capabilities = regexp.MustCompile(`\x1b\]1337;Capabilities=([a-zA-Z0-9]+)[^\x1b\x07]*(?:\x07|\x1b\\)`)
	terminalFeature     = regexp.MustCompile(`[A-Z][a-z]*[0-9]*`)
)

func supportsInlineQR(ctx context.Context, file *os.File) bool {
	if cols, rows := terminalSize(file); cols == 0 || rows == 0 {
		return false
	}
	term := os.Getenv("TERM")
	if os.Getenv("TMUX") != "" || os.Getenv("STY") != "" || os.Getenv("ZELLIJ") != "" ||
		strings.HasPrefix(term, "tmux") || strings.HasPrefix(term, "screen") {
		return false
	}
	program := os.Getenv("TERM_PROGRAM")
	if program == "WezTerm" {
		// WezTerm documents File= support independently of the capability query.
		return true
	}
	return reportsInlineQR(probeTerminalCapabilities(ctx, file), program)
}

func reportsInlineQR(capabilities, program string) bool {
	fileOrFocus := 0
	for _, feature := range terminalFeature.FindAllString(capabilities, -1) {
		if feature == "F" {
			fileOrFocus++
		}
	}
	// The specification assigns F to both focus reporting and file transfers.
	return fileOrFocus >= 2 || (fileOrFocus == 1 && program == "iTerm.app")
}

func presentTerminalQR(output io.Writer, code barcode.Barcode, inline bool, cols, rows int) (func(), error) {
	if cols <= 0 || rows <= 0 {
		return presentQRFile(output, code)
	}
	promptHeight := func(prompt string) int {
		width := len(strings.TrimSuffix(prompt, "\n"))
		return (width + cols - 1) / cols
	}
	promptRows := promptHeight(qrScanPrompt) + promptHeight(qrWaitPrompt)
	width := code.Bounds().Dx() + 2*qrQuietZone
	height := (code.Bounds().Dy() + 2*qrQuietZone + 1) / 2
	// Terminal cells are usually about twice as tall as they are wide.
	imageCols := (width + 1) / 2
	imageRows := (height + 1) / 2
	if inline && cols >= imageCols && rows >= imageRows+promptRows+1 {
		return nil, writeInlineQR(output, code, imageCols, imageRows)
	}
	if cols >= width && rows >= height+promptRows {
		return nil, presentCLIQR(output, code)
	}
	return presentQRFile(output, code)
}

func writeInlineQR(output io.Writer, code barcode.Barcode, cols, rows int) error {
	img, err := renderHUSTQR(code)
	if err != nil {
		return err
	}
	var data bytes.Buffer
	if err := png.Encode(&data, img); err != nil {
		return fmt.Errorf("encode HUST login QR as PNG: %w", err)
	}
	restore, err := enableTerminalColors(output)
	if err != nil {
		return fmt.Errorf("enable terminal escape sequences for the HUST login QR: %w", err)
	}
	defer restore()
	if _, err := fmt.Fprintf(output, "%s\x1b]1337;File=inline=1;size=%d;width=%d;height=%d;preserveAspectRatio=1:%s\x07\n%s",
		qrScanPrompt, data.Len(), cols, rows, base64.StdEncoding.EncodeToString(data.Bytes()), qrWaitPrompt); err != nil {
		return fmt.Errorf("display HUST login QR image: %w", err)
	}
	return nil
}

func presentQRFile(output io.Writer, code barcode.Barcode) (func(), error) {
	img, err := renderHUSTQR(code)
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

func presentCLIQR(output io.Writer, code image.Image) error {
	restore, err := enableTerminalColors(output)
	if err != nil {
		return fmt.Errorf("enable terminal colors for the HUST login QR: %w", err)
	}
	defer restore()

	bounds := code.Bounds()
	area := bounds.Inset(-qrQuietZone)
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
		screen.WriteString("\x1b[97;40m") // Bright white on black.
		for x := area.Min.X; x < area.Max.X; x++ {
			switch top, bottom := !isBlack(x, y), !isBlack(x, y+1); {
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
