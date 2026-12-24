package monitor

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const LogLimit = 2 * 1024 * 1024
const logChunkLimit = 64 * 1024

func trimLog(file string) error {
	stat, e := os.Stat(file)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if stat.Size() <= LogLimit {
		return nil
	}
	f, e := os.Open(file)
	if e != nil {
		return e
	}
	tail := make([]byte, LogLimit)
	_, e = f.ReadAt(tail, stat.Size()-LogLimit)
	_ = f.Close()
	if e != nil {
		return e
	}
	return os.WriteFile(file, tail, 0600)
}
func AppendBoundedLog(file string, p []byte) error {
	if e := os.MkdirAll(filepath.Dir(file), 0700); e != nil {
		return e
	}
	if len(p) > logChunkLimit {
		p = p[len(p)-logChunkLimit:]
	}
	for _, suffix := range []string{"", ".1", ".2", ".3"} {
		if e := trimLog(file + suffix); e != nil {
			return e
		}
	}
	if stat, e := os.Stat(file); e == nil && stat.Size()+int64(len(p)) > LogLimit {
		for _, pair := range [][2]string{{".2", ".3"}, {".1", ".2"}, {"", ".1"}} {
			if e = os.Rename(file+pair[0], file+pair[1]); e != nil && !os.IsNotExist(e) {
				return e
			}
		}
	}
	f, e := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer func() { _ = f.Close() }()
	_, e = f.Write(p)
	return e
}

type logWriter struct {
	file string
	mu   sync.Mutex
	buf  []byte
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	if e := w.flushLocked(false); e != nil {
		return 0, e
	}
	return len(p), nil
}
func (w *logWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.flushLocked(true)
}
func (w *logWriter) flushLocked(final bool) error {
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := RedactBytes(w.buf[:i+1])
		if e := AppendBoundedLog(w.file, line); e != nil {
			return e
		}
		w.buf = w.buf[i+1:]
	}
	if len(w.buf) > logChunkLimit || (final && len(w.buf) > 0) {
		chunk := w.buf
		if len(chunk) > logChunkLimit {
			chunk = chunk[len(chunk)-logChunkLimit:]
		}
		if e := AppendBoundedLog(w.file, RedactBytes(chunk)); e != nil {
			return e
		}
		w.buf = w.buf[:0]
	}
	return nil
}
func copyLogs(file string, r *os.File, done chan<- struct{}) {
	defer close(done)
	defer Recover("managed-log-copy")
	defer func() { _ = r.Close() }()
	w := &logWriter{file: file}
	_, _ = io.CopyBuffer(w, r, make([]byte, 32*1024))
	_ = w.Flush()
}
