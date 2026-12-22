package logging

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const timeLayout = "[2006-01-02 15:04:05]"

var zone = time.FixedZone("UTC+8", 8*60*60)

// Configure routes both slog and the standard logger through the same formatter.
func Configure(out io.Writer, level *slog.LevelVar) {
	log.SetFlags(log.Lshortfile)
	slog.SetDefault(slog.New(&handler{out: out, level: level}))
}

type handler struct {
	out   io.Writer
	level *slog.LevelVar
	attrs string
	group string
}

func (h *handler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *handler) Handle(_ context.Context, record slog.Record) error {
	var line strings.Builder
	line.WriteString(Prefix(record.Time, levelName(record.Level)))
	if h.level.Level() == slog.LevelDebug && record.PC != 0 {
		frame, _ := runtime.CallersFrames([]uintptr{record.PC}).Next()
		if frame.File != "" {
			fmt.Fprintf(&line, "[%s:%d]", filepath.Base(frame.File), frame.Line)
		}
	}
	line.WriteByte(' ')
	line.WriteString(singleLine(record.Message))
	line.WriteString(h.attrs)
	record.Attrs(func(attr slog.Attr) bool {
		appendAttr(&line, h.group, attr)
		return true
	})
	line.WriteByte('\n')
	_, err := io.WriteString(h.out, line.String())
	return err
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	copy := *h
	var text strings.Builder
	text.WriteString(h.attrs)
	for _, attr := range attrs {
		appendAttr(&text, h.group, attr)
	}
	copy.attrs = text.String()
	return &copy
}

func (h *handler) WithGroup(name string) slog.Handler {
	copy := *h
	if name != "" {
		copy.group += name + "."
	}
	return &copy
}

func appendAttr(out *strings.Builder, group string, attr slog.Attr) {
	value := attr.Value.Resolve()
	if value.Kind() == slog.KindGroup {
		if attr.Key != "" {
			group += attr.Key + "."
		}
		for _, child := range value.Group() {
			appendAttr(out, group, child)
		}
	} else if !attr.Equal(slog.Attr{}) {
		fmt.Fprintf(out, " %q=%q", group+attr.Key, value.String())
	}
}

var lineEscaper = strings.NewReplacer("\r", "\\r", "\n", "\\n")

func singleLine(message string) string {
	return lineEscaper.Replace(message)
}

func levelName(level slog.Level) string {
	if level == slog.LevelWarn {
		return "warning"
	}
	return strings.ToLower(level.String())
}

func Prefix(stamp time.Time, level string) string {
	if level == "warn" {
		level = "warning"
	}
	return stamp.In(zone).Format(timeLayout) + " [" + level + "]"
}

// RecordLevel returns the filter level from current and existing service logs.
func RecordLevel(line string) string {
	var level string
	if len(line) > len(timeLayout)+2 && line[len(timeLayout):len(timeLayout)+2] == " [" {
		if _, err := time.Parse(timeLayout, line[:len(timeLayout)]); err != nil {
			return ""
		}
		level, _, _ = strings.Cut(line[len(timeLayout)+2:], "]")
	} else if strings.HasPrefix(line, "time=") {
		_, rest, _ := strings.Cut(line, " ")
		field, _, _ := strings.Cut(rest, " ")
		level = strings.ToLower(strings.TrimPrefix(field, "level="))
	}
	switch level {
	case "warning", "warn":
		return "warn"
	case "debug", "info", "error":
		return level
	default:
		return ""
	}
}
