package daemon

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lustresense/telesense/internal/redact"
	"github.com/lustresense/telesense/internal/secrets"
	"github.com/lustresense/telesense/internal/store"
)

func TestRotatingRedactedLogger(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "telesense.log")

	secretVal := "SUPER_SECRET_CUSTOM_TOKEN_987654"
	botToken := "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"

	red := redact.NewRedactor()
	red.RegisterSecret(secretVal)

	// Use tiny maxBytes to verify rotation + backup creation.
	rot, err := NewRotatingWriter(logPath, 250, 5)
	if err != nil {
		t.Fatalf("NewRotatingWriter: %v", err)
	}
	defer rot.Close()

	rw := &RedactingWriter{dst: rot, redactor: red}
	logger := slog.New(slog.NewJSONHandler(rw, &slog.HandlerOptions{Level: slog.LevelInfo}))

	for i := 0; i < 8; i++ {
		logger.Info("testing secret redaction",
			"custom", secretVal,
			"telegram_url", "https://api.telegram.org/bot"+botToken+"/getMe",
			"idx", i,
		)
	}

	// Verify rotated backup file exists.
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup %s.1 to exist: %v", logPath, err)
	}

	// Verify zero secret leaks across active log and all rotated backups.
	matches, _ := filepath.Glob(logPath + "*")
	if len(matches) == 0 {
		t.Fatalf("expected log files")
	}
	for _, p := range matches {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		text := string(b)
		if strings.Contains(text, secretVal) {
			t.Fatalf("secret leaked in %s: %s", p, text)
		}
		if strings.Contains(text, botToken) {
			t.Fatalf("telegram bot token leaked in %s: %s", p, text)
		}
		if !strings.Contains(text, "REDACTED") {
			t.Fatalf("expected redaction marker in %s", p)
		}
	}
}

func TestRunDoctorChecks(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "hub.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	_ = db.Close()

	secDir := filepath.Join(tmp, "secrets")
	st := secrets.NewStore(secDir)
	if err := st.Save(&secrets.Bundle{TelegramBotToken: "123456789:testtoken"}); err != nil {
		t.Fatalf("secrets.Save: %v", err)
	}

	activeDir := filepath.Join(tmp, "active")
	if err := os.MkdirAll(activeDir, 0o700); err != nil {
		t.Fatalf("mkdir active: %v", err)
	}

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer mcpSrv.Close()

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	results := RunDoctor(context.Background(), DoctorOptions{
		HomeDir:        tmp,
		DBPath:         dbPath,
		SecretsDir:     secDir,
		MCPHealthURL:   mcpSrv.URL,
		TelegramAPIURL: tgSrv.URL,
	})

	byName := make(map[string]CheckResult, len(results))
	for _, r := range results {
		byName[r.Name] = r
	}

	for _, name := range []string{"hub.db", "secrets", "telegram_api", "mcp_health", "junctions"} {
		r, ok := byName[name]
		if !ok {
			t.Fatalf("missing doctor check %q", name)
		}
		if r.Status != "ok" {
			t.Fatalf("expected %s status=ok, got %q (%s)", name, r.Status, r.Detail)
		}
	}
	if _, ok := byName["loginctl_linger"]; !ok {
		t.Fatalf("expected loginctl_linger check in results")
	}
	if _, ok := byName["clis"]; !ok {
		t.Fatalf("expected clis check in results")
	}
}

func TestRunDoctor_Telegram5xx(t *testing.T) {
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer tgSrv.Close()

	res := checkHTTPReachable(context.Background(), tgSrv.Client(), "telegram_api", tgSrv.URL, false)
	if res.Status != "fail" {
		t.Fatalf("expected telegram_api 500 status=fail, got %q (%s)", res.Status, res.Detail)
	}
}

func TestDoctorCheckHubDBReadOnlyFile(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "hub.db")
	// Create a rollback-journal SQLite database directly so we can prove
	// checkHubDB does not switch journal_mode=WAL or create a -wal sidecar.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := rawDB.Exec("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT);"); err != nil {
		_ = rawDB.Close()
		t.Fatalf("create table: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("rawDB.Close: %v", err)
	}

	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatalf("chmod 0444: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dbPath, 0o600)
	})

	beforeInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat before: %v", err)
	}

	res := checkHubDB(context.Background(), dbPath)
	if res.Status != "ok" {
		t.Fatalf("expected hub.db read-only check status=ok, got %q (%s)", res.Status, res.Detail)
	}

	afterInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat after: %v", err)
	}
	if !afterInfo.ModTime().Equal(beforeInfo.ModTime()) {
		t.Fatalf("hub.db mtime changed: before=%v after=%v", beforeInfo.ModTime(), afterInfo.ModTime())
	}
	if _, err := os.Stat(dbPath + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("expected no -wal sidecar file, stat err=%v", err)
	}
}
