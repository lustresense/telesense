package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/driver"
	"github.com/lustresense/telesense/internal/secrets"
	"github.com/lustresense/telesense/internal/store"
)

// CheckResult reports the outcome of a single RunDoctor check.
type CheckResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok", "warn", "fail", "skip"
	Detail string `json:"detail"`
}

// DoctorOptions configures paths and endpoints inspected by RunDoctor.
type DoctorOptions struct {
	HomeDir        string
	DBPath         string
	SecretsDir     string
	MCPHealthURL   string
	TelegramAPIURL string
	KnownCLIs      []string
	HTTPClient     *http.Client
}

func (o DoctorOptions) withDefaults() DoctorOptions {
	if o.HomeDir == "" {
		if h, err := core.ResolveHomeDir(); err == nil {
			o.HomeDir = h
		}
	}
	if o.DBPath == "" && o.HomeDir != "" {
		o.DBPath = filepath.Join(o.HomeDir, "hub.db")
	}
	if o.SecretsDir == "" && o.HomeDir != "" {
		o.SecretsDir = filepath.Join(o.HomeDir, "secrets")
	}
	if o.MCPHealthURL == "" {
		o.MCPHealthURL = "http://127.0.0.1:7420/health"
	}
	if o.TelegramAPIURL == "" {
		o.TelegramAPIURL = "https://api.telegram.org"
	}
	if len(o.KnownCLIs) == 0 {
		o.KnownCLIs = []string{"claude", "codex", "gemini", "agy", "omp"}
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 3 * time.Second}
	}
	return o
}

// RunDoctor executes health checks across hub.db, secrets store, Telegram API reachability,
// MCP loopback /health, junctions, detected CLIs, and Linux loginctl linger.
func RunDoctor(ctx context.Context, opts DoctorOptions) []CheckResult {
	opts = opts.withDefaults()
	results := make([]CheckResult, 0, 7)

	results = append(results, checkHubDB(ctx, opts.DBPath))
	results = append(results, checkSecrets(opts.SecretsDir))
	results = append(results, checkHTTPReachable(ctx, opts.HTTPClient, "telegram_api", opts.TelegramAPIURL, false))
	results = append(results, checkHTTPReachable(ctx, opts.HTTPClient, "mcp_health", opts.MCPHealthURL, true))
	results = append(results, checkJunctions(opts.HomeDir))
	results = append(results, checkDetectedCLIs(opts.KnownCLIs))
	results = append(results, checkLinuxLinger(ctx))

	return results
}

func checkHubDB(ctx context.Context, dbPath string) CheckResult {
	if dbPath == "" {
		return CheckResult{Name: "hub.db", Status: "warn", Detail: "db path not configured"}
	}
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return CheckResult{Name: "hub.db", Status: "warn", Detail: fmt.Sprintf("missing at %s", dbPath)}
	}
	db, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return CheckResult{Name: "hub.db", Status: "fail", Detail: fmt.Sprintf("open failed: %v", err)}
	}
	defer db.Close()

	var check string
	if err := db.SQL().QueryRowContext(ctx, "PRAGMA quick_check;").Scan(&check); err != nil {
		return CheckResult{Name: "hub.db", Status: "fail", Detail: fmt.Sprintf("quick_check error: %v", err)}
	}
	if check != "ok" {
		return CheckResult{Name: "hub.db", Status: "fail", Detail: fmt.Sprintf("quick_check failed: %s", check)}
	}
	return CheckResult{Name: "hub.db", Status: "ok", Detail: "PRAGMA quick_check ok"}
}

func checkSecrets(secretsDir string) CheckResult {
	if secretsDir == "" {
		return CheckResult{Name: "secrets", Status: "warn", Detail: "secrets dir not configured"}
	}
	st := secrets.NewStore(secretsDir)
	b, err := st.Load()
	if errors.Is(err, os.ErrNotExist) {
		return CheckResult{Name: "secrets", Status: "warn", Detail: "no secrets saved yet"}
	}
	if err != nil {
		return CheckResult{Name: "secrets", Status: "fail", Detail: fmt.Sprintf("load failed: %v", err)}
	}
	if strings.TrimSpace(b.TelegramBotToken) == "" {
		return CheckResult{Name: "secrets", Status: "warn", Detail: "store readable, telegram_bot_token empty"}
	}
	return CheckResult{Name: "secrets", Status: "ok", Detail: "store encrypted & readable (token present)"}
}

func checkHTTPReachable(ctx context.Context, client *http.Client, name, targetURL string, require2xx bool) CheckResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return CheckResult{Name: name, Status: "fail", Detail: fmt.Sprintf("invalid url: %v", err)}
	}
	resp, err := client.Do(req)
	if err != nil {
		return CheckResult{Name: name, Status: "warn", Detail: fmt.Sprintf("unreachable: %v", err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return CheckResult{Name: name, Status: "fail", Detail: fmt.Sprintf("HTTP %d from %s", resp.StatusCode, targetURL)}
	}
	if require2xx && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		return CheckResult{Name: name, Status: "warn", Detail: fmt.Sprintf("HTTP %d from %s", resp.StatusCode, targetURL)}
	}
	return CheckResult{Name: name, Status: "ok", Detail: fmt.Sprintf("reachable (HTTP %d)", resp.StatusCode)}
}

func checkJunctions(homeDir string) CheckResult {
	if homeDir == "" {
		return CheckResult{Name: "junctions", Status: "skip", Detail: "home dir not set"}
	}
	activeDir := filepath.Join(homeDir, "active")
	entries, err := os.ReadDir(activeDir)
	if os.IsNotExist(err) {
		return CheckResult{Name: "junctions", Status: "warn", Detail: "active/ directory not created yet"}
	}
	if err != nil {
		return CheckResult{Name: "junctions", Status: "fail", Detail: fmt.Sprintf("read active/: %v", err)}
	}
	broken := 0
	for _, e := range entries {
		p := filepath.Join(activeDir, e.Name())
		if _, err := os.Stat(p); err != nil {
			broken++
		}
	}
	if broken > 0 {
		return CheckResult{Name: "junctions", Status: "fail", Detail: fmt.Sprintf("%d broken link(s) in active/", broken)}
	}
	return CheckResult{Name: "junctions", Status: "ok", Detail: fmt.Sprintf("%d active link(s) healthy", len(entries))}
}

func checkDetectedCLIs(clis []string) CheckResult {
	var found []string
	for _, name := range clis {
		if _, err := driver.ResolveBinary("", name); err == nil {
			found = append(found, name)
		}
	}
	if len(found) == 0 {
		return CheckResult{Name: "clis", Status: "warn", Detail: "no supported agent CLIs found on PATH"}
	}
	return CheckResult{Name: "clis", Status: "ok", Detail: fmt.Sprintf("detected: %s", strings.Join(found, ", "))}
}

func checkLinuxLinger(ctx context.Context) CheckResult {
	if runtime.GOOS != "linux" {
		return CheckResult{Name: "loginctl_linger", Status: "skip", Detail: "not applicable on " + runtime.GOOS}
	}
	user := os.Getenv("USER")
	if user == "" {
		return CheckResult{Name: "loginctl_linger", Status: "warn", Detail: "$USER not set"}
	}
	out, err := exec.CommandContext(ctx, "loginctl", "show-user", user, "--property=Linger").Output()
	if err != nil {
		return CheckResult{Name: "loginctl_linger", Status: "warn", Detail: fmt.Sprintf("loginctl unavailable: %v", err)}
	}
	val := strings.TrimSpace(string(out))
	if strings.EqualFold(val, "Linger=yes") {
		return CheckResult{Name: "loginctl_linger", Status: "ok", Detail: "Linger=yes"}
	}
	return CheckResult{Name: "loginctl_linger", Status: "warn", Detail: fmt.Sprintf("%s (run: loginctl enable-linger %s)", val, user)}
}
