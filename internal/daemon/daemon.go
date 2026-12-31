package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"time"

	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/hostctx"
	"github.com/lustresense/telesense/internal/redact"
	"github.com/lustresense/telesense/internal/secrets"
	"github.com/lustresense/telesense/internal/store"
)

// GatewayRunner abstracts the Telegram gateway / Hub loop so internal/daemon
// compiles cleanly without importing internal/hub, internal/policy, or internal/mcpserver.
type GatewayRunner interface {
	Run(ctx context.Context) error
}

// Config configures the TeleSense background daemon.
type Config struct {
	HomeDir  string
	Version  string
	LogLevel slog.Level
	Redactor *redact.Redactor
	Gateway  GatewayRunner
	OnShowUI func()
	SkipLock bool
}

// Daemon coordinates the single-instance lock, rotating redacted logger,
// SQLite hub store, secrets store, and optional gateway runner.
type Daemon struct {
	HomeDir   string
	Version   string
	Host      hostctx.Info
	Redactor  *redact.Redactor
	Logger    *slog.Logger
	DB        *store.DB
	Secrets   *secrets.Store
	logWriter *RotatingWriter
	lock      *hostctx.Lock
	gateway   GatewayRunner
	startedAt time.Time
}

// New initializes the daemon directory layout, lock, logger, SQLite store, and secrets store.
func New(cfg Config) (*Daemon, error) {
	home := cfg.HomeDir
	if home == "" {
		resolved, err := core.ResolveHomeDir()
		if err != nil {
			return nil, fmt.Errorf("daemon resolve home dir: %w", err)
		}
		home = resolved
	}
	if err := core.EnsureHomeLayout(home); err != nil {
		return nil, err
	}

	var lock *hostctx.Lock
	if !cfg.SkipLock {
		l, err := hostctx.Acquire(home)
		if err != nil {
			return nil, err
		}
		lock = l
	}

	red := cfg.Redactor
	if red == nil {
		red = redact.NewRedactor()
	}
	logPath := filepath.Join(home, "logs", "telesense.log")
	logger, rot, err := NewLogger(logPath, red, cfg.LogLevel)
	if err != nil {
		if lock != nil {
			_ = lock.Release()
		}
		return nil, err
	}

	db, err := store.Open(filepath.Join(home, "hub.db"))
	if err != nil {
		_ = rot.Close()
		if lock != nil {
			_ = lock.Release()
		}
		return nil, err
	}

	secStore := secrets.NewStore(filepath.Join(home, "secrets"))
	if bundle, loadErr := secStore.Load(); loadErr == nil && bundle != nil {
		red.RegisterSecret(bundle.TelegramBotToken)
		red.RegisterSecret(bundle.MCPBearerToken)
	}

	ver := cfg.Version
	if ver == "" {
		ver = "0.0.1"
	}

	return &Daemon{
		HomeDir:   home,
		Version:   ver,
		Host:      hostctx.Detect(),
		Redactor:  red,
		Logger:    logger,
		DB:        db,
		Secrets:   secStore,
		logWriter: rot,
		lock:      lock,
		gateway:   cfg.Gateway,
		startedAt: time.Now(),
	}, nil
}

// Run starts the daemon gateway runner (if supplied) and blocks until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	d.Logger.Info("daemon starting", "version", d.Version, "host", string(d.Host.Kind))
	if d.gateway != nil {
		if err := d.gateway.Run(ctx); err != nil && ctx.Err() == nil {
			d.Logger.Error("gateway exited with error", "error", err.Error())
			return err
		}
		return nil
	}
	<-ctx.Done()
	return nil
}

// Close releases the database, rotating log file, and single-instance lock.
func (d *Daemon) Close() error {
	if d == nil {
		return nil
	}
	if d.Logger != nil {
		d.Logger.Info("daemon stopping")
	}
	var firstErr error
	if d.DB != nil {
		if err := d.DB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if d.logWriter != nil {
		if err := d.logWriter.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if d.lock != nil {
		if err := d.lock.Release(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CurrentRAMMB returns current Go heap allocation in MiB.
func CurrentRAMMB() float64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.Alloc) / (1024 * 1024)
}

// Uptime returns how long the daemon has been running.
func (d *Daemon) Uptime() time.Duration {
	if d == nil || d.startedAt.IsZero() {
		return 0
	}
	return time.Since(d.startedAt)
}
