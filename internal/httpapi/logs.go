package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"kbgo/internal/logging"
	"kbgo/internal/store"
)

type cappedLogOutput struct{ bytes.Buffer }

func (b *cappedLogOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 2<<20 {
		return 0, fmt.Errorf("log output exceeds limit")
	}
	return b.Buffer.Write(p)
}

func (a *API) getLogs(w http.ResponseWriter, r *http.Request, _ store.Client) {
	level, source := r.URL.Query().Get("level"), r.URL.Query().Get("source")
	if source == "" {
		source = "service"
	}
	if (level != "" && level != "debug" && level != "info" && level != "warn" && level != "error") || (source != "service" && source != "snapshot") {
		writeError(w, 400, "INVALID_ARGUMENT", "invalid log filter")
		return
	}
	limit := 200
	w.Header().Set("Cache-Control", "no-store")
	var lines []string
	var err error
	if source == "service" && a.runtime != nil {
		lines, err = a.runtime.Logs(level, limit)
	} else if _, lookupErr := exec.LookPath("journalctl"); lookupErr == nil {
		unit := "kb-studio.service"
		if source == "snapshot" {
			unit = "kb-studio-git-snapshot.service"
		}
		args := []string{"--user", "--unit=" + unit, "--no-pager", "--quiet", "--output=json", "--lines=1000"}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "journalctl", args...)
		var output cappedLogOutput
		cmd.Stdout = &output
		err = cmd.Run()
		if err == nil {
			lines = []string{}
			for _, raw := range bytes.Split(output.Bytes(), []byte("\n")) {
				var row struct {
					Message   string `json:"MESSAGE"`
					Timestamp string `json:"__REALTIME_TIMESTAMP"`
					Priority  string `json:"PRIORITY"`
				}
				if json.Unmarshal(raw, &row) != nil {
					continue
				}
				message := row.Message
				// Application records carry their own severity even when the journal assigns a default priority.
				recordLevel := logging.RecordLevel(message)
				if recordLevel == "" {
					recordLevel = journalLevel(row.Priority)
					micros, _ := strconv.ParseInt(row.Timestamp, 10, 64)
					message = logging.Prefix(time.UnixMicro(micros), recordLevel) + " " + message
				}
				if level == "" || level == recordLevel {
					lines = append(lines, message)
				}
			}
			if len(lines) > limit {
				lines = lines[len(lines)-limit:]
			}
		}
	} else if source == "service" && a.runtime != nil {
		lines, err = a.runtime.Logs(level, limit)
	} else {
		writeError(w, 409, "LOGS_UNAVAILABLE", "snapshot service logs are unavailable on this host")
		return
	}
	if err != nil {
		writeError(w, 503, "LOGS_UNAVAILABLE", "unable to read service logs")
		return
	}
	if lines == nil {
		lines = []string{}
	}
	for i, line := range lines {
		if !strings.HasPrefix(line, "time=") {
			continue
		}
		field, message, found := strings.Cut(line, " ")
		stamp, err := time.Parse(time.RFC3339Nano, strings.TrimPrefix(field, "time="))
		if recordLevel := logging.RecordLevel(line); found && err == nil && recordLevel != "" {
			_, body, _ := strings.Cut(message, " ")
			lines[i] = logging.Prefix(stamp, recordLevel) + " " + strings.TrimPrefix(body, "msg=")
		}
	}
	writeJSON(w, 200, map[string]any{"lines": lines})
}

func journalLevel(priority string) string {
	switch priority {
	case "0", "1", "2", "3":
		return "error"
	case "4":
		return "warn"
	case "7":
		return "debug"
	default:
		return "info"
	}
}
