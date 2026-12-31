package daemon

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/redact"
)

const (
	DefaultLogMaxBytes = 10 * 1024 * 1024 // 10 MB
	DefaultLogBackups  = 5
)

// RotatingWriter is a pure-Go thread-safe size-based rotating file writer.
// It keeps up to MaxBackups rotated files (<path>.1 .. <path>.N).
type RotatingWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	size       int64
	file       *os.File
}

// NewRotatingWriter opens (or creates) path with 0600 permissions for size-based log rotation.
func NewRotatingWriter(path string, maxBytes int64, maxBackups int) (*RotatingWriter, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultLogMaxBytes
	}
	if maxBackups <= 0 {
		maxBackups = DefaultLogBackups
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	fi, err := f.Stat()
	var size int64
	if err == nil {
		size = fi.Size()
	}
	return &RotatingWriter{
		path:       path,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
		size:       size,
		file:       f,
	}, nil
}

// Write appends p, rotating the file first if writing p would exceed maxBytes.
func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, os.ErrClosed
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

// Close closes the active log file.
func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *RotatingWriter) rotateLocked() error {
	_ = w.file.Close()
	w.file = nil

	// Remove oldest backup if present.
	oldest := fmt.Sprintf("%s.%d", w.path, w.maxBackups)
	_ = os.Remove(oldest)

	// Shift backups: .(N-1) -> .N
	for i := w.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		dst := fmt.Sprintf("%s.%d", w.path, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	// Move current log to .1
	_ = os.Rename(w.path, fmt.Sprintf("%s.1", w.path))

	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	return nil
}

// RedactingWriter wraps any io.Writer and scrubs secrets using redact.Redactor before writing.
type RedactingWriter struct {
	dst      interface{ Write([]byte) (int, error) }
	redactor *redact.Redactor
}

// Write redacts p and forwards the scrubbed bytes to the underlying writer.
func (rw *RedactingWriter) Write(p []byte) (int, error) {
	scrubbed := rw.redactor.RedactString(string(p))
	_, err := rw.dst.Write([]byte(scrubbed))
	if err != nil {
		return 0, err
	}
	// Return len(p) to satisfy io.Writer contract when redaction changes byte length.
	return len(p), nil
}

// DefaultLogPath returns <TELESENSE_HOME>/logs/telesense.log.
func DefaultLogPath() (string, error) {
	home, err := core.ResolveHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "logs", "telesense.log"), nil
}

// NewLogger creates a JSON slog.Logger backed by a rotating file writer (10 MB, 5 backups)
// wrapped with redact.Redactor so secrets never leak to disk.
func NewLogger(logPath string, redactor *redact.Redactor, level slog.Level) (*slog.Logger, *RotatingWriter, error) {
	if logPath == "" {
		p, err := DefaultLogPath()
		if err != nil {
			return nil, nil, err
		}
		logPath = p
	}
	if redactor == nil {
		redactor = redact.NewRedactor()
	}
	rot, err := NewRotatingWriter(logPath, DefaultLogMaxBytes, DefaultLogBackups)
	if err != nil {
		return nil, nil, err
	}
	rw := &RedactingWriter{dst: rot, redactor: redactor}
	handler := slog.NewJSONHandler(rw, &slog.HandlerOptions{Level: level})
	return slog.New(handler), rot, nil
}
