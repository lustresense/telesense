package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lustresense/telesense/internal/app"
	"github.com/lustresense/telesense/internal/telegram"
	"github.com/lustresense/telesense/internal/ui/web"
)

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	code := fn()
	_ = w.Close()
	os.Stdout = orig
	data, _ := io.ReadAll(r)
	_ = r.Close()
	return code, string(data)
}

func TestCLIVersion(t *testing.T) {
	code, out := captureStdout(t, func() int {
		return run([]string{"--version"})
	})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if !strings.Contains(out, "telesense v0.0.1") {
		t.Fatalf("unexpected version output: %q", out)
	}
}

func TestCLIDoctor(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("TELESENSE_HOME", filepath.Join(tmpHome, ".telesense"))
	code, out := captureStdout(t, func() int {
		return run([]string{"doctor"})
	})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if !strings.Contains(out, "hub.db") {
		t.Fatalf("expected doctor output to include hub.db check, got: %q", out)
	}
}

func TestCLIHookSessionStartAndFailClosedDeny(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("TELESENSE_HOME", filepath.Join(tmpHome, ".telesense"))
	// 1. session-start returns exit 0 and valid JSON.
	origStdin := os.Stdin
	r1, w1, _ := os.Pipe()
	_, _ = w1.WriteString(`{"event":"session-start"}`)
	_ = w1.Close()
	os.Stdin = r1
	code, out := captureStdout(t, func() int {
		return run([]string{"hook", "agy", "session-start"})
	})
	os.Stdin = origStdin
	_ = r1.Close()
	if code != 0 {
		t.Fatalf("session-start expected exit 0, got %d", code)
	}
	if !json.Valid([]byte(strings.TrimSpace(out))) {
		t.Fatalf("session-start output is not valid JSON: %q", out)
	}

	// 2. pre-tool-use with destructive `rm -rf /` returns exit 0 with deny decision.
	r2, w2, _ := os.Pipe()
	_, _ = w2.WriteString(`{"tool_name":"bash","tool_input":{"command":"rm -rf /"}}`)
	_ = w2.Close()
	os.Stdin = r2
	code2, out2 := captureStdout(t, func() int {
		return run([]string{"hook", "agy", "pre-tool-use"})
	})
	os.Stdin = origStdin
	_ = r2.Close()
	if code2 != 0 {
		t.Fatalf("pre-tool-use expected exit 0, got %d", code2)
	}
	lower := strings.ToLower(out2)
	if !strings.Contains(lower, "deny") && !strings.Contains(lower, "block") {
		t.Fatalf("expected fail-closed deny JSON for rm -rf /, got: %q", out2)
	}
}

func TestCLICalibrateAndUncalibrate(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	code, out := captureStdout(t, func() int {
		return run([]string{"calibrate"})
	})
	if code != 0 {
		t.Fatalf("calibrate expected exit 0, got %d (out=%q)", code, out)
	}
	if !strings.Contains(out, "Calibrated") {
		t.Fatalf("unexpected calibrate output: %q", out)
	}

	code2, out2 := captureStdout(t, func() int {
		return run([]string{"uncalibrate"})
	})
	if code2 != 0 {
		t.Fatalf("uncalibrate expected exit 0, got %d (out=%q)", code2, out2)
	}
	if !strings.Contains(out2, "Uncalibrated") {
		t.Fatalf("unexpected uncalibrate output: %q", out2)
	}

	// Verify sentinel file exists check or clean revert succeeded.
	if _, err := os.Stat(filepath.Join(tmpHome, ".telesense", "capabilities.json")); err != nil {
		t.Fatalf("expected capabilities.json after calibrate: %v", err)
	}
}

func TestAppFullBootWebMCPAndMockTelegramPairing(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	tsHome := filepath.Join(tmpHome, ".telesense")

	// Mock Telegram Bot API server.
	var (
		mu       sync.Mutex
		sentMsgs []string
		nextUpds []telegram.Update
		updIdx   int
	)
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			mu.Lock()
			var batch []telegram.Update
			if updIdx < len(nextUpds) {
				batch = nextUpds[updIdx:]
				updIdx = len(nextUpds)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": batch})
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if txt, ok := body["text"].(string); ok {
				mu.Lock()
				sentMsgs = append(sentMsgs, txt)
				mu.Unlock()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	defer tgSrv.Close()

	a, err := app.New(app.Config{
		HomeDir:         tsHome,
		WorkDir:         tmpHome,
		SkipLock:        true,
		TelegramBaseURL: tgSrv.URL,
		HTTPClient:      tgSrv.Client(),
		PollTimeoutSec:  1,
		PollRetryDelay:  50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.Start(ctx); err != nil {
		t.Fatalf("app.Start: %v", err)
	}
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = a.Close(sctx)
	}()

	// 1. runtime.json exists with mode 0600 and valid fields.
	rtInfo, err := os.Stat(a.RuntimeJSONPath())
	if err != nil {
		t.Fatalf("runtime.json missing: %v", err)
	}
	if rtInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("runtime.json permissions too open: %o", rtInfo.Mode().Perm())
	}
	rtRaw, err := os.ReadFile(a.RuntimeJSONPath())
	if err != nil {
		t.Fatalf("read runtime.json: %v", err)
	}
	var rf app.RuntimeFile
	if err := json.Unmarshal(rtRaw, &rf); err != nil {
		t.Fatalf("unmarshal runtime.json: %v", err)
	}
	if rf.MCPAddr == "" || rf.WebURL == "" || rf.PID <= 0 {
		t.Fatalf("incomplete runtime.json: %+v", rf)
	}

	// 2. Web UI bootstrap token -> cookie -> GET /api/status.
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	bootURL, err := a.Web.BootstrapURL()
	if err != nil {
		t.Fatalf("BootstrapURL: %v", err)
	}
	resp, err := hc.Get(bootURL)
	if err != nil {
		t.Fatalf("GET bootURL: %v", err)
	}
	_ = resp.Body.Close()

	statusResp, err := hc.Get(rf.WebURL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	defer statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("/api/status returned %d", statusResp.StatusCode)
	}
	var snap web.StatusSnapshot
	if err := json.NewDecoder(statusResp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if snap.Version != app.Version {
		t.Fatalf("expected version %s, got %s", app.Version, snap.Version)
	}

	// 3. MCP /mcp and /mcp-ro loopback endpoints accept tools/list with Bearer token.
	for _, path := range []string{"/mcp", "/mcp-ro"} {
		payload := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
		req, _ := http.NewRequest(http.MethodPost, "http://"+rf.MCPAddr+path, bytes.NewBufferString(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+a.MCPBearerToken())
		mresp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		body, _ := io.ReadAll(mresp.Body)
		_ = mresp.Body.Close()
		if mresp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status=%d body=%s", path, mresp.StatusCode, string(body))
		}
		if !strings.Contains(string(body), "memory_search") {
			t.Fatalf("POST %s missing memory_search tool: %s", path, string(body))
		}
	}

	// 4. Mock Telegram Bot API pairing (/start <code>) + /new staying on active engine.
	if err := a.SaveToken(ctx, "123456:MOCK_TOKEN"); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}
	pairResp, err := a.Pair(ctx, web.PairRequest{})
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}
	if len(pairResp.PairingCode) != 6 {
		t.Fatalf("expected 6-digit pairing code, got %q", pairResp.PairingCode)
	}

	if err := a.SwitchEngine(ctx, "claude"); err != nil {
		t.Fatalf("SwitchEngine(claude): %v", err)
	}

	// Feed /start <code> and /new through the live Gateway directly.
	a.Gateway.ProcessUpdate(ctx, telegram.Update{
		UpdateID: 1,
		Message: &telegram.Message{
			MessageID: 1,
			From:      &telegram.User{ID: 424242},
			Chat:      telegram.Chat{ID: 424242},
			Text:      fmt.Sprintf("/start %s", pairResp.PairingCode),
		},
	})
	if a.Admission.OwnerID() != 424242 {
		t.Fatalf("expected owner 424242 after pairing, got %d", a.Admission.OwnerID())
	}

	a.Gateway.ProcessUpdate(ctx, telegram.Update{
		UpdateID: 2,
		Message: &telegram.Message{
			MessageID: 2,
			From:      &telegram.User{ID: 424242},
			Chat:      telegram.Chat{ID: 424242},
			Text:      "/new",
		},
	})

	mu.Lock()
	joined := strings.Join(sentMsgs, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "claude") {
		t.Fatalf("expected /new reply to stay on active engine 'claude', got: %q", joined)
	}
}

func TestTelesenseHomeHonorsEnv(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom-ts")
	t.Setenv("TELESENSE_HOME", "  "+custom+"  ")
	userHome, tsHome, err := telesenseHome()
	if err != nil {
		t.Fatalf("telesenseHome: %v", err)
	}
	if tsHome != custom {
		t.Fatalf("expected tsHome=%q, got %q", custom, tsHome)
	}
	if userHome == "" {
		t.Fatal("expected non-empty userHome")
	}

	t.Setenv("TELESENSE_HOME", "   ")
	userHome2, tsHome2, err := telesenseHome()
	if err != nil {
		t.Fatalf("telesenseHome fallback: %v", err)
	}
	want := filepath.Join(userHome2, ".telesense")
	if tsHome2 != want {
		t.Fatalf("expected fallback tsHome=%q, got %q", want, tsHome2)
	}
}
