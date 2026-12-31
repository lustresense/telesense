package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeAPI struct {
	engine string
	token  string
}

func (f *fakeAPI) Status(context.Context) (StatusSnapshot, error) {
	return StatusSnapshot{
		FirstRun:      false,
		ActiveEngine:  f.engine,
		SessionID:     "sess-123",
		RAMMB:         18.5,
		GatewayStatus: "connected",
		Paired:        true,
		AvailableCLIs: []string{"claude", "codex"},
		Version:       "0.0.1",
	}, nil
}

func (f *fakeAPI) Pair(_ context.Context, req PairRequest) (PairResponse, error) {
	return PairResponse{PairingCode: "482910", Imported: req.ImportFromHermes}, nil
}

func (f *fakeAPI) Calibrate(context.Context, CalibrateRequest) (CalibrateResponse, error) {
	return CalibrateResponse{PatchedFiles: []string{"mcp.json"}}, nil
}

func (f *fakeAPI) AutoRakit(context.Context, AutoRakitRequest) (AutoRakitResponse, error) {
	return AutoRakitResponse{Name: "custom", TOMLPath: "custom.toml"}, nil
}

func (f *fakeAPI) Doctor(context.Context) ([]DoctorCheck, error) {
	return []DoctorCheck{{Name: "hub.db", Status: "ok", Detail: "ok"}}, nil
}

func (f *fakeAPI) SwitchEngine(_ context.Context, engine string) error {
	f.engine = engine
	return nil
}

func (f *fakeAPI) SaveToken(_ context.Context, token string) error {
	f.token = token
	return nil
}

func TestBootstrapTokenSingleUseAndReplayRejected(t *testing.T) {
	api := &fakeAPI{engine: "claude"}
	srv := NewServer(api)

	now := time.Now()
	srv.nowFunc = func() time.Time { return now }

	tok, err := srv.MintBootstrapToken()
	if err != nil {
		t.Fatalf("MintBootstrapToken: %v", err)
	}

	// First exchange succeeds with 302 redirect and HttpOnly SameSite=Strict cookie.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/ui?token="+tok, nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d (%s)", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/ui" {
		t.Fatalf("expected redirect to /ui, got %q", loc)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 session cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if !c.HttpOnly {
		t.Fatalf("expected HttpOnly cookie")
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected SameSite=Strict, got %v", c.SameSite)
	}

	// Replay of the exact same token MUST be rejected with 403.
	replayReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/ui?token="+tok, nil)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on token replay, got %d", replayRec.Code)
	}

	// Using the valid session cookie succeeds on GET /ui and GET /api/status.
	uiReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/ui", nil)
	uiReq.AddCookie(c)
	uiRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "1-Click AI Auto-Rakit") {
		t.Fatalf("expected 200 HTML UI, got %d", uiRec.Code)
	}

	statusReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/api/status", nil)
	statusReq.AddCookie(c)
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("expected 200 /api/status, got %d", statusRec.Code)
	}
}

func TestBootstrapTokenExpiry(t *testing.T) {
	srv := NewServer(&fakeAPI{})
	now := time.Now()
	srv.nowFunc = func() time.Time { return now }

	tok, err := srv.MintBootstrapToken()
	if err != nil {
		t.Fatalf("MintBootstrapToken: %v", err)
	}
	now = now.Add(61 * time.Second)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/ui?token="+tok, nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on expired token, got %d", rec.Code)
	}
}

func TestCrossOriginAndHostValidation(t *testing.T) {
	api := &fakeAPI{engine: "claude"}
	srv := NewServer(api)

	// Mint & exchange session cookie.
	tok, _ := srv.MintBootstrapToken()
	exReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/ui?token="+tok, nil)
	exRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(exRec, exReq)
	cookie := exRec.Result().Cookies()[0]

	// Non-loopback Host header rejected with 403.
	hostReq := httptest.NewRequest(http.MethodGet, "http://evil.example.com/api/status", nil)
	hostReq.Host = "evil.example.com"
	hostReq.AddCookie(cookie)
	hostRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(hostRec, hostReq)
	if hostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", hostRec.Code)
	}

	// Missing Origin on mutating POST rejected with 403.
	noOriginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:12345/api/switch", bytes.NewBufferString(`{"engine":"codex"}`))
	noOriginReq.AddCookie(cookie)
	noOriginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noOriginRec, noOriginReq)
	if noOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing Origin, got %d", noOriginRec.Code)
	}

	// Cross-origin POST rejected with 403.
	crossReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:12345/api/switch", bytes.NewBufferString(`{"engine":"codex"}`))
	crossReq.Header.Set("Origin", "http://evil.example.com")
	crossReq.AddCookie(cookie)
	crossRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", crossRec.Code)
	}

	// Same-origin POST succeeds.
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:12345/api/switch", bytes.NewBufferString(`{"engine":"codex"}`))
	okReq.Header.Set("Origin", "http://127.0.0.1:12345")
	okReq.AddCookie(cookie)
	okRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-origin POST, got %d (%s)", okRec.Code, okRec.Body.String())
	}
	if api.engine != "codex" {
		t.Fatalf("expected engine switched to codex, got %q", api.engine)
	}

	// Save-token same-origin without cookie rejected with 401.
	unauthReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:12345/api/save-token", bytes.NewBufferString(`{"token":"abc"}`))
	unauthReq.Header.Set("Origin", "http://127.0.0.1:12345")
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session cookie, got %d", unauthRec.Code)
	}
}

func TestStartEphemeralLoopback(t *testing.T) {
	srv := NewServer(&fakeAPI{engine: "gemini"})
	base, err := srv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close(context.Background())

	if !strings.HasPrefix(base, "http://127.0.0.1:") {
		t.Fatalf("expected loopback base URL, got %q", base)
	}
	launchURL, err := srv.BootstrapURL()
	if err != nil {
		t.Fatalf("BootstrapURL: %v", err)
	}
	if !strings.Contains(launchURL, "/ui?token=") {
		t.Fatalf("unexpected launch URL: %q", launchURL)
	}

	// Confirm unauthenticated JSON error response format.
	resp, err := http.Get(base + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	var errBody map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&errBody)
	if errBody["error"] == "" {
		t.Fatalf("expected JSON error message")
	}
}

func TestWebUI_CSPAndTrailingJSONRejected(t *testing.T) {
	srv := NewServer(&fakeAPI{engine: "claude"})
	tok, _ := srv.MintBootstrapToken()
	exReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/ui?token="+tok, nil)
	exRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(exRec, exReq)

	csp := exRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("expected restrictive CSP header, got %q", csp)
	}
	cookie := exRec.Result().Cookies()[0]

	badReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:12345/api/switch", bytes.NewBufferString(`{"engine":"codex"}{"extra":true}`))
	badReq.Header.Set("Origin", "http://127.0.0.1:12345")
	badReq.AddCookie(cookie)
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON token, got %d (%s)", badRec.Code, badRec.Body.String())
	}

	if strings.Contains(string(indexHTML), "innerHTML") {
		t.Fatal("index.html must not use innerHTML")
	}
}

func TestWebUI_UXAndFirstRunFixes(t *testing.T) {
	html := string(indexHTML)

	// Binary Path input must be at main level of Auto-Rakit modal (before <details id="autorakit-advanced">).
	binIdx := strings.Index(html, `id="ar-binary"`)
	advIdx := strings.Index(html, `id="autorakit-advanced"`)
	if binIdx == -1 || advIdx == -1 {
		t.Fatalf("expected ar-binary and autorakit-advanced elements in index.html")
	}
	if binIdx > advIdx {
		t.Fatalf("Binary Path input (id=ar-binary at %d) must NOT be hidden inside <details id=autorakit-advanced> (at %d)", binIdx, advIdx)
	}

	// Copy for Hermes import must clarify SOUL / Memory / Skills and not promise importing pairing.
	if !strings.Contains(html, "Import SOUL / Memory / Skills from Hermes") {
		t.Fatalf("expected clarified Hermes import button label in index.html")
	}
	if strings.Contains(strings.ToLower(html), "import an existing pairing") {
		t.Fatalf("index.html must not contain misleading 'import an existing pairing' copy")
	}

	// Lightweight Prefix / Brain Health dashboard card must exist with fail-safe optional field handling.
	if !strings.Contains(html, "Prefix / Brain Health") {
		t.Fatalf("expected Prefix / Brain Health section on dashboard")
	}
	if !strings.Contains(html, "prefix_hash") || !strings.Contains(html, "rules_count") {
		t.Fatalf("expected optional prefix_hash and rules_count handling in index.html")
	}

	// Updated Switch Engine copy.
	wantSwitch := "Switch default engine for new sessions; active topics keep their current engine until /new."
	if !strings.Contains(html, wantSwitch) {
		t.Fatalf("expected updated Switch Engine copy in index.html")
	}
	if strings.Contains(html, "Hot-switch the active harness driver") {
		t.Fatalf("stale Switch Engine copy must be removed")
	}

	// Hermes import copy mentions RULES.md and project-notes and renders report.
	if !strings.Contains(html, "RULES.md") || !strings.Contains(html, "project-notes") {
		t.Fatalf("expected Hermes import copy to mention RULES.md and project-notes")
	}
	if !strings.Contains(html, "import-report") || !strings.Contains(html, "No new files imported from Hermes.") {
		t.Fatalf("expected import report rendering and empty-copy guard in index.html")
	}

	// Auto-Rakit modal must avoid TOML jargon.
	if strings.Contains(html, "commits a TOML driver automatically") {
		t.Fatalf("Auto-Rakit modal must not contain TOML jargon")
	}
	if !strings.Contains(html, "configures and verifies this CLI automatically") {
		t.Fatalf("expected plain Auto-Rakit copy in index.html")
	}

	// Uncalibrated CLI label and 3s pairing poll.
	if !strings.Contains(html, "(not calibrated)") {
		t.Fatalf("expected (not calibrated) label in #engine-select")
	}
	if !strings.Contains(html, "setInterval(") || !strings.Contains(html, "3000") || !strings.Contains(html, "stopPairPolling") {
		t.Fatalf("expected 3s pairing poll with auto-stop in index.html")
	}
}

func TestStatusAndPairJSONOptionalFields(t *testing.T) {
	emptyStatus, err := json.Marshal(StatusSnapshot{ActiveEngine: "claude"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"prefix_hash", "rules_count", "prefix_bytes", "prefix_max_bytes"} {
		if strings.Contains(string(emptyStatus), key) {
			t.Fatalf("expected %s omitted when empty, got %s", key, emptyStatus)
		}
	}

	fullStatus, err := json.Marshal(StatusSnapshot{
		ActiveEngine:   "claude",
		PrefixHash:     "abc123",
		RulesCount:     4,
		PrefixBytes:    900,
		PrefixMaxBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"prefix_hash":"abc123"`, `"rules_count":4`, `"prefix_bytes":900`, `"prefix_max_bytes":4096`} {
		if !strings.Contains(string(fullStatus), key) {
			t.Fatalf("expected %s in %s", key, fullStatus)
		}
	}

	emptyPair, err := json.Marshal(PairResponse{Paired: false})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"copied", "skipped", "warnings"} {
		if strings.Contains(string(emptyPair), key) {
			t.Fatalf("expected %s omitted when empty, got %s", key, emptyPair)
		}
	}

	fullPair, err := json.Marshal(PairResponse{
		PairingCode: "123456",
		Imported:    true,
		Copied:      []string{"RULES.md"},
		Skipped:     []string{"SOUL.md"},
		Warnings:    []string{"MEMORY.md oversized"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"copied":["RULES.md"]`, `"skipped":["SOUL.md"]`, `"warnings":["MEMORY.md oversized"]`} {
		if !strings.Contains(string(fullPair), key) {
			t.Fatalf("expected %s in %s", key, fullPair)
		}
	}
}

func TestWebUI_GlobalPasswordAuthFlow(t *testing.T) {
	if strings.Contains(authPageHTML, "innerHTML") {
		t.Fatal("authPageHTML must not use innerHTML")
	}

	srv := NewServer(&fakeAPI{engine: "omp"})
	authFile := filepath.Join(t.TempDir(), "web_auth.json")
	srv.SetAuthFile(authFile)

	// 1. Unauthenticated GET /ui serves the HTML Setup/Login page directly.
	uiReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18790/ui", nil)
	uiRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected 200 HTML auth page, got %d (%s)", uiRec.Code, uiRec.Header().Get("Content-Type"))
	}

	// 2. GET /api/auth/state reports configured=false before setup.
	stateReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18790/api/auth/state", nil)
	stateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(stateRec, stateReq)
	if stateRec.Code != http.StatusOK || !strings.Contains(stateRec.Body.String(), `"configured":false`) {
		t.Fatalf("expected configured=false, got %d %s", stateRec.Code, stateRec.Body.String())
	}

	// 3. POST /api/auth/setup saves salted hash and sets HttpOnly session cookie.
	setupReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18790/api/auth/setup", bytes.NewBufferString(`{"password":"secret-pass-123"}`))
	setupReq.Header.Set("Origin", "http://127.0.0.1:18790")
	setupReq.Header.Set("Content-Type", "application/json")
	setupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(setupRec, setupReq)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on setup, got %d (%s)", setupRec.Code, setupRec.Body.String())
	}
	if len(setupRec.Result().Cookies()) == 0 {
		t.Fatal("expected session cookie after setup")
	}
	rawAuth, err := os.ReadFile(authFile)
	if err != nil {
		t.Fatalf("expected web_auth.json saved: %v", err)
	}
	if strings.Contains(string(rawAuth), "secret-pass-123") {
		t.Fatal("web_auth.json must not contain plaintext password")
	}

	// 4. Second POST /api/auth/setup is rejected with 409 Conflict.
	setupAgain := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18790/api/auth/setup", bytes.NewBufferString(`{"password":"another-pass"}`))
	setupAgain.Header.Set("Origin", "http://127.0.0.1:18790")
	setupAgain.Header.Set("Content-Type", "application/json")
	setupAgainRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(setupAgainRec, setupAgain)
	if setupAgainRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate setup, got %d", setupAgainRec.Code)
	}

	// 5. Wrong password login returns 401.
	badLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18790/api/auth/login", bytes.NewBufferString(`{"password":"wrong-pass"}`))
	badLogin.Header.Set("Origin", "http://127.0.0.1:18790")
	badLogin.Header.Set("Content-Type", "application/json")
	badLoginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badLoginRec, badLogin)
	if badLoginRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", badLoginRec.Code)
	}

	// 6. Correct password login returns 200 + session cookie that unlocks /api/status.
	okLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18790/api/auth/login", bytes.NewBufferString(`{"password":"secret-pass-123"}`))
	okLogin.Header.Set("Origin", "http://127.0.0.1:18790")
	okLogin.Header.Set("Content-Type", "application/json")
	okLoginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okLoginRec, okLogin)
	if okLoginRec.Code != http.StatusOK || len(okLoginRec.Result().Cookies()) == 0 {
		t.Fatalf("expected 200 + cookie on valid login, got %d", okLoginRec.Code)
	}

	statusReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18790/api/status", nil)
	statusReq.AddCookie(okLoginRec.Result().Cookies()[0])
	statusRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/status with login cookie, got %d (%s)", statusRec.Code, statusRec.Body.String())
	}

	// 7. Sliding idle autolock: background polls do NOT extend expiry, so after 31m session locks automatically.
	now := time.Now()
	srv.nowFunc = func() time.Time { return now }
	reLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18790/api/auth/login", bytes.NewBufferString(`{"password":"secret-pass-123"}`))
	reLogin.Header.Set("Origin", "http://127.0.0.1:18790")
	reLoginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(reLoginRec, reLogin)
	sessCookie := reLoginRec.Result().Cookies()[0]

	now = now.Add(20 * time.Minute)
	bgPoll := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18790/api/status", nil)
	bgPoll.Header.Set("X-TS-Background", "1")
	bgPoll.AddCookie(sessCookie)
	bgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bgRec, bgPoll)
	if bgRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on background poll at 20m, got %d", bgRec.Code)
	}

	now = now.Add(11 * time.Minute) // 31m total idle despite background poll at 20m
	expiredPoll := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18790/api/status", nil)
	expiredPoll.Header.Set("X-TS-Background", "1")
	expiredPoll.AddCookie(sessCookie)
	expiredRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(expiredRec, expiredPoll)
	if expiredRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after 31m idle autolock, got %d", expiredRec.Code)
	}

	// 8. Brute-force throttle: 5 failed logins lock out the 6th attempt with 429 Too Many Requests.
	for i := 0; i < maxLoginFailures; i++ {
		bad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18790/api/auth/login", bytes.NewBufferString(`{"password":"wrong"}`))
		bad.Header.Set("Origin", "http://127.0.0.1:18790")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, bad)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on fail %d, got %d", i+1, rec.Code)
		}
	}
	lockedReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18790/api/auth/login", bytes.NewBufferString(`{"password":"secret-pass-123"}`))
	lockedReq.Header.Set("Origin", "http://127.0.0.1:18790")
	lockedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(lockedRec, lockedReq)
	if lockedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 5 failed logins, got %d", lockedRec.Code)
	}

	// 9. Oversized password (>256 bytes) is rejected with 400 before hashing (CPU DoS guard).
	now = now.Add(2 * time.Minute)
	huge := `{"password":"` + strings.Repeat("a", 300) + `"}`
	hugeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18790/api/auth/login", bytes.NewBufferString(huge))
	hugeReq.Header.Set("Origin", "http://127.0.0.1:18790")
	hugeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(hugeRec, hugeReq)
	if hugeRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on >256 byte password, got %d", hugeRec.Code)
	}
}
