// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package log

import (
	"fmt"
	"io"
	"log"
	"strings"
	"time"
)

type Level string

const (
	Debug Level = "DEBUG"
	Info  Level = "INFO"
	Warn  Level = "WARN"
	Error Level = "ERROR"
)

// Timestamp uses the same precision for event times and refresh fields.
func Timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// Line formats a single record. The caller supplies a fixed component name
// and must redact sensitive data before sending a message to a shared sink.
func Line(level Level, component, message string) string {
	var b strings.Builder
	b.Grow(len(message) + len(component) + 40)
	b.WriteString(string(level))
	b.WriteByte(' ')
	b.WriteString(Timestamp(time.Now()))
	b.WriteString(" [")
	b.WriteString(component)
	b.WriteString("] ")
	for _, r := range message {
		switch r {
		case '\n':
			b.WriteString("\\n")
		case '\r':
			b.WriteString("\\r")
		case '\u2028', '\u2029':
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			if r < 32 || (r >= 127 && r <= 159) {
				fmt.Fprintf(&b, "\\x%02x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// Follow the runtime's current destination (including Android's io.Discard)
// without modifying the host application's global logger or its flags.
type defaultWriter struct{}

func (defaultWriter) Write(p []byte) (int, error) { return log.Writer().Write(p) }

var runtimeLog = log.New(defaultWriter{}, "", 0)

func Infof(component, format string, args ...any) {
	runtimeLog.Print(Line(Info, component, fmt.Sprintf(format, args...)))
}
func Warnf(component, format string, args ...any) {
	runtimeLog.Print(Line(Warn, component, fmt.Sprintf(format, args...)))
}
func Errorf(component, format string, args ...any) {
	runtimeLog.Print(Line(Error, component, fmt.Sprintf(format, args...)))
}
func Fatal(component string, err any) { runtimeLog.Fatal(Line(Error, component, fmt.Sprint(err))) }

// New adapts consumers of *log.Logger, including net/http. A nil writer
// selects the same serialized runtime log as Infof.
func New(out io.Writer, level Level, component string) *log.Logger {
	if out == io.Discard {
		return log.New(io.Discard, "", 0)
	}
	return log.New(recordWriter{out, level, component}, "", 0)
}

type recordWriter struct {
	out       io.Writer
	level     Level
	component string
}

func (w recordWriter) Write(p []byte) (int, error) {
	line := Line(w.level, w.component, strings.TrimSuffix(string(p), "\n"))
	if w.out == nil {
		return len(p), runtimeLog.Output(1, line)
	}
	_, err := io.WriteString(w.out, line+"\n")
	return len(p), err
}
