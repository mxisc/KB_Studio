package runtime

import (
	"bufio"
	"bytes"
	"io"
	"kbgo/internal/logging"
	"os"
	"path/filepath"
	"sync"
)

// logWriter keeps two bounded files alongside application data.
type logWriter struct {
	mu    sync.Mutex
	path  string
	limit int64
}

func (w *logWriter) configure(maxMB int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.limit = int64(maxMB) << 19
	for _, name := range []string{w.path + ".1", w.path} {
		info, err := os.Stat(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Size() <= w.limit {
			continue
		}
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		_, err = f.Seek(info.Size()-w.limit, io.SeekStart)
		var tail []byte
		if err == nil {
			tail, err = io.ReadAll(io.LimitReader(f, w.limit))
		}
		f.Close()
		if err != nil {
			return err
		}
		if i := bytes.IndexByte(tail, '\n'); i >= 0 {
			tail = tail[i+1:]
		} else {
			tail = nil
		}
		if err := os.WriteFile(name, tail, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	original := len(p)
	if int64(len(p)) > w.limit {
		p = p[len(p)-int(w.limit):]
		if i := bytes.IndexByte(p, '\n'); i >= 0 {
			p = p[i+1:]
		} else {
			p = nil
		}
	}
	if info, err := os.Stat(w.path); err == nil && info.Size()+int64(len(p)) > w.limit {
		if err := os.Rename(w.path, w.path+".1"); err != nil {
			return 0, err
		}
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := f.Write(p)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil && n == len(p) {
		return original, nil
	}
	return n, err
}

// Logs returns the newest matching application records, in time order.
func (m *Manager) Logs(level string, limit int) ([]string, error) {
	if limit <= 0 {
		return []string{}, nil
	}
	path := filepath.Join(m.opts.DataDir, "service.log")
	m.logWriter.mu.Lock()
	var files []*os.File
	for _, name := range []string{path + ".1", path} {
		f, err := os.Open(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			for _, opened := range files {
				_ = opened.Close()
			}
			m.logWriter.mu.Unlock()
			return nil, err
		}
		files = append(files, f)
	}
	m.logWriter.mu.Unlock()
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	ring := make([]string, limit)
	pos, count := 0, 0
	for _, f := range files {
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 4096), 1<<20)
		for scanner.Scan() {
			line := scanner.Text()
			if level != "" && logging.RecordLevel(line) != level {
				continue
			}
			ring[pos] = line
			pos = (pos + 1) % limit
			if count < limit {
				count++
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	lines := make([]string, 0, count)
	start := 0
	if count == limit {
		start = pos
	}
	for i := 0; i < count; i++ {
		lines = append(lines, ring[(start+i)%limit])
	}
	return lines, nil
}
