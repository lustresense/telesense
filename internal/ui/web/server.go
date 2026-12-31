package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var indexHTML []byte

const (
	sessionCookieName  = "telesense_session"
	bootstrapTokenTTL  = 60 * time.Second
	sessionCookieTTL   = 24 * time.Hour
	sessionIdleTTL     = 30 * time.Minute
	sessionAbsoluteTTL = 24 * time.Hour
	maxActiveSessions  = 64
	maxJSONBodyBytes   = 1 << 20 // 1 MiB
)

type sessionRecord struct {
	idleExp time.Time
	absExp  time.Time
}

// SessionItem describes a live child agent process shown in the Dashboard.
type SessionItem struct {
	ID      string `json:"id"`
	Engine  string `json:"engine"`
	Working bool   `json:"working"`
	IdleSec int64  `json:"idle_sec"`
}

// StatusSnapshot is returned by GET /api/status.
type StatusSnapshot struct {
	FirstRun       bool          `json:"first_run"`
	ActiveEngine   string        `json:"active_engine"`
	SessionID      string        `json:"session_id"`
	RAMMB          float64       `json:"ram_mb"`
	GatewayStatus  string        `json:"gateway_status"`
	Paired         bool          `json:"paired"`
	PairingCode    string        `json:"pairing_code,omitempty"`
	BotConfigured  bool          `json:"bot_configured"`
	AvailableCLIs  []string      `json:"available_clis"`
	CalibratedCLIs []string      `json:"calibrated_clis"`
	RecentLogs     []string      `json:"recent_logs"`
	UptimeSeconds  int64         `json:"uptime_seconds"`
	Version        string        `json:"version"`
	PrefixHash     string        `json:"prefix_hash,omitempty"`
	RulesCount     int           `json:"rules_count,omitempty"`
	PrefixBytes    int           `json:"prefix_bytes,omitempty"`
	PrefixMaxBytes int           `json:"prefix_max_bytes,omitempty"`
	RunMode        string        `json:"run_mode,omitempty"`
	WebAddr        string        `json:"web_addr,omitempty"`
	ActiveSessions []SessionItem `json:"active_sessions,omitempty"`
}

// MemoryFiles holds the 4 core markdown files mirrored in Config -> Memory.
type MemoryFiles struct {
	Soul   string `json:"soul"`
	User   string `json:"user"`
	Memory string `json:"memory"`
	Rules  string `json:"rules"`
}

// ModeRequest is the payload for POST /api/mode.
type ModeRequest struct {
	Mode string `json:"mode"` // "remote" or "on_device"
}

// ReapResponse is returned by POST /api/reap.
type ReapResponse struct {
	Reaped  int    `json:"reaped"`
	Message string `json:"message,omitempty"`
}

// MemoryAPI is an optional extension implemented by ControlAPI for live 4-file memory editing.
type MemoryAPI interface {
	GetMemoryFiles(ctx context.Context) (MemoryFiles, error)
	SaveMemoryFiles(ctx context.Context, files MemoryFiles) error
}

// RuntimeControlAPI is an optional extension implemented by ControlAPI for mode switching and idle reaping.
type RuntimeControlAPI interface {
	SetRunMode(ctx context.Context, mode string) error
	ReapIdleNow(ctx context.Context) (ReapResponse, error)
}

// PairRequest is the payload for POST /api/pair.
type PairRequest struct {
	ImportFromHermes bool `json:"import_from_hermes,omitempty"`
}

// PairResponse is returned by POST /api/pair.
type PairResponse struct {
	PairingCode string   `json:"pairing_code,omitempty"`
	Paired      bool     `json:"paired"`
	Imported    bool     `json:"imported,omitempty"`
	Message     string   `json:"message,omitempty"`
	Copied      []string `json:"copied,omitempty"`
	Skipped     []string `json:"skipped,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
}

// CalibrateRequest is the payload for POST /api/calibrate.
type CalibrateRequest struct {
	CLIs []string `json:"clis,omitempty"`
}

// CalibrateResponse is returned by POST /api/calibrate.
type CalibrateResponse struct {
	PatchedFiles []string `json:"patched_files"`
	BackupsMade  []string `json:"backups_made"`
	Message      string   `json:"message,omitempty"`
}

// AutoRakitRequest is the payload for POST /api/autorakit.
type AutoRakitRequest struct {
	BinaryPath string   `json:"binary_path,omitempty"`
	Mode       string   `json:"mode,omitempty"`
	Args       []string `json:"args,omitempty"`
	SmokeArgs  []string `json:"smoke_args,omitempty"`
}

// AutoRakitResponse is returned by POST /api/autorakit.
type AutoRakitResponse struct {
	Name        string `json:"name"`
	TOMLPath    string `json:"toml_path"`
	SmokeOutput string `json:"smoke_output,omitempty"`
	Message     string `json:"message,omitempty"`
}

// DoctorCheck represents a single health check item.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail, skip
	Detail string `json:"detail"`
}

// SwitchEngineRequest is the payload for POST /api/switch.
type SwitchEngineRequest struct {
	Engine string `json:"engine"`
}

// SaveTokenRequest is the payload for POST /api/save-token.
type SaveTokenRequest struct {
	Token string `json:"token"`
}

// ControlAPI decouples the Web UI server from concrete hub/policy/mcpserver implementations.
type ControlAPI interface {
	Status(ctx context.Context) (StatusSnapshot, error)
	Pair(ctx context.Context, req PairRequest) (PairResponse, error)
	Calibrate(ctx context.Context, req CalibrateRequest) (CalibrateResponse, error)
	AutoRakit(ctx context.Context, req AutoRakitRequest) (AutoRakitResponse, error)
	Doctor(ctx context.Context) ([]DoctorCheck, error)
	SwitchEngine(ctx context.Context, engine string) error
	SaveToken(ctx context.Context, token string) error
}

// Server serves the embedded Terima-Jadi Web UI and JSON control API strictly on 127.0.0.1.
type Server struct {
	api      ControlAPI
	httpSrv  *http.Server
	listener net.Listener
	addr     string
	nowFunc  func() time.Time

	mu          sync.Mutex
	authMu      sync.Mutex
	authFile    string
	loginFails  int
	loginLocked time.Time
	bootstrap   map[string]time.Time     // single-use token -> expiry
	sessions    map[string]sessionRecord // session id -> sliding + absolute expiry
}

// NewServer constructs a Web UI Server backed by api.
// Call Start to bind strictly to loopback (127.0.0.1:18790..18799).
func NewServer(api ControlAPI) *Server {
	s := &Server{
		api:       api,
		nowFunc:   time.Now,
		bootstrap: make(map[string]time.Time),
		sessions:  make(map[string]sessionRecord),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleRoot)
	mux.HandleFunc("GET /ui", s.handleUI)
	mux.HandleFunc("GET /api/auth/state", s.handleAuthState)
	mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("GET /api/status", s.withAuth(s.handleStatus))
	mux.HandleFunc("POST /api/pair", s.withAuthMutate(s.handlePair))
	mux.HandleFunc("POST /api/calibrate", s.withAuthMutate(s.handleCalibrate))
	mux.HandleFunc("POST /api/autorakit", s.withAuthMutate(s.handleAutoRakit))
	mux.HandleFunc("GET /api/doctor", s.withAuth(s.handleDoctor))
	mux.HandleFunc("POST /api/doctor", s.withAuthMutate(s.handleDoctor))
	mux.HandleFunc("POST /api/switch", s.withAuthMutate(s.handleSwitch))
	mux.HandleFunc("POST /api/save-token", s.withAuthMutate(s.handleSaveToken))
	mux.HandleFunc("GET /api/memory", s.withAuth(s.handleGetMemory))
	mux.HandleFunc("POST /api/memory", s.withAuthMutate(s.handleSaveMemory))
	mux.HandleFunc("POST /api/mode", s.withAuthMutate(s.handleSetMode))
	mux.HandleFunc("POST /api/reap", s.withAuthMutate(s.handleReap))

	s.httpSrv = &http.Server{
		Handler:           s.hostGuard(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s
}

// Handler returns the HTTP handler with Host/Origin/auth middleware applied (useful for tests).
func (s *Server) Handler() http.Handler {
	return s.httpSrv.Handler
}

// DefaultWebPort is the preferred loopback port for the TeleSense Web UI.
const (
	DefaultWebPort     = 18790
	DefaultWebPortSpan = 10 // tries 18790..18799 sequentially before ephemeral fallback
	DefaultWebAddr     = "127.0.0.1:18790"
)

// Start binds strictly to loopback, preferring sequential ports 18790..18799
// (never jumping to a random port unless all 10 are occupied), and begins serving.
func (s *Server) Start() (string, error) {
	var ln net.Listener
	var err error
	for offset := 0; offset < DefaultWebPortSpan; offset++ {
		addr := fmt.Sprintf("127.0.0.1:%d", DefaultWebPort+offset)
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
	}
	if ln == nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", fmt.Errorf("web ui listen 127.0.0.1:0: %w", err)
		}
	}
	s.mu.Lock()
	s.listener = ln
	s.addr = ln.Addr().String()
	s.mu.Unlock()

	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// Best-effort loopback server; shutdown errors are handled by Close.
		}
	}()
	return s.BaseURL(), nil
}

// BaseURL returns the http://127.0.0.1:<port> base URL of the running server.
func (s *Server) BaseURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr == "" {
		return ""
	}
	return "http://" + s.addr
}

// MintBootstrapToken generates a cryptographically random 60-second single-use token.
func (s *Server) MintBootstrapToken() (string, error) {
	tok, err := randomHexToken(32)
	if err != nil {
		return "", err
	}
	now := s.nowFunc()
	s.mu.Lock()
	s.pruneLocked(now)
	s.bootstrap[tok] = now.Add(bootstrapTokenTTL)
	s.mu.Unlock()
	return tok, nil
}

// BootstrapURL mints a fresh single-use token and returns the full launch URL.
func (s *Server) BootstrapURL() (string, error) {
	base := s.BaseURL()
	if base == "" {
		return "", errors.New("web ui server is not started")
	}
	tok, err := s.MintBootstrapToken()
	if err != nil {
		return "", err
	}
	return base + "/ui?token=" + url.QueryEscape(tok), nil
}

// Close gracefully shuts down the HTTP server.
func (s *Server) Close(ctx context.Context) error {
	if s == nil || s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) pruneLocked(now time.Time) {
	for tok, exp := range s.bootstrap {
		if !now.Before(exp) {
			delete(s.bootstrap, tok)
		}
	}
	for sid, rec := range s.sessions {
		if !now.Before(rec.idleExp) || !now.Before(rec.absExp) {
			delete(s.sessions, sid)
		}
	}
}

func (s *Server) consumeBootstrapToken(tok string) bool {
	if tok == "" {
		return false
	}
	now := s.nowFunc()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)

	var matched string
	for candidate, exp := range s.bootstrap {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(tok)) == 1 && now.Before(exp) {
			matched = candidate
			break
		}
	}
	if matched == "" {
		return false
	}
	// Single-use: delete immediately on consumption.
	delete(s.bootstrap, matched)
	return true
}

func (s *Server) createSession() (string, error) {
	sid, err := randomHexToken(32)
	if err != nil {
		return "", err
	}
	now := s.nowFunc()
	s.mu.Lock()
	s.pruneLocked(now)
	for len(s.sessions) >= maxActiveSessions {
		var oldestID string
		var oldestExp time.Time
		for id, rec := range s.sessions {
			if oldestID == "" || rec.idleExp.Before(oldestExp) {
				oldestID = id
				oldestExp = rec.idleExp
			}
		}
		if oldestID == "" {
			break
		}
		delete(s.sessions, oldestID)
	}
	s.sessions[sid] = sessionRecord{
		idleExp: now.Add(sessionIdleTTL),
		absExp:  now.Add(sessionAbsoluteTTL),
	}
	s.mu.Unlock()
	return sid, nil
}

func (s *Server) hasValidSession(r *http.Request) bool {
	return s.checkSession(r, r.Header.Get("X-TS-Background") != "1")
}

func (s *Server) checkSession(r *http.Request, extend bool) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	now := s.nowFunc()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)

	for candidate, rec := range s.sessions {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(c.Value)) == 1 && now.Before(rec.idleExp) && now.Before(rec.absExp) {
			if extend {
				rec.idleExp = now.Add(sessionIdleTTL)
				if rec.idleExp.After(rec.absExp) {
					rec.idleExp = rec.absExp
				}
				s.sessions[candidate] = rec
			}
			return true
		}
	}
	return false
}

func (s *Server) hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) {
			writeJSONError(w, http.StatusForbidden, "forbidden host")
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.hasValidSession(r) {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (s *Server) withAuthMutate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || !isSameLoopbackOrigin(origin, r.Host) {
			writeJSONError(w, http.StatusForbidden, "forbidden origin")
			return
		}
		if !s.hasValidSession(r) {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	target := "/ui"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if tok := r.URL.Query().Get("token"); tok != "" {
		if !s.consumeBootstrapToken(tok) {
			writeJSONError(w, http.StatusForbidden, "invalid or expired bootstrap token")
			return
		}
		sid, err := s.createSession()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to create session")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    sid,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(sessionCookieTTL.Seconds()),
		})
		http.Redirect(w, r, "/ui", http.StatusFound)
		return
	}

	if !s.hasValidSession(r) {
		if s.getAuthFilePath() != "" {
			_ = s.serveAuthPage(w)
			return
		}
		writeJSONError(w, http.StatusUnauthorized, "authentication required: open via telesense ui link")
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(indexHTML)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.api == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control api unavailable")
		return
	}
	snap, err := s.api.Status(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	if s.api == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control api unavailable")
		return
	}
	var req PairRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	resp, err := s.api.Pair(r.Context(), req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCalibrate(w http.ResponseWriter, r *http.Request) {
	if s.api == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control api unavailable")
		return
	}
	var req CalibrateRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	resp, err := s.api.Calibrate(r.Context(), req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAutoRakit(w http.ResponseWriter, r *http.Request) {
	if s.api == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control api unavailable")
		return
	}
	var req AutoRakitRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := s.api.AutoRakit(r.Context(), req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	if s.api == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control api unavailable")
		return
	}
	checks, err := s.api.Doctor(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"checks": checks})
}

func (s *Server) handleSwitch(w http.ResponseWriter, r *http.Request) {
	if s.api == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control api unavailable")
		return
	}
	var req SwitchEngineRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	engine := strings.TrimSpace(req.Engine)
	if engine == "" {
		writeJSONError(w, http.StatusBadRequest, "engine is required")
		return
	}
	if err := s.api.SwitchEngine(r.Context(), engine); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active_engine": engine})
}

func (s *Server) handleSaveToken(w http.ResponseWriter, r *http.Request) {
	if s.api == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control api unavailable")
		return
	}
	var req SaveTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		writeJSONError(w, http.StatusBadRequest, "token is required")
		return
	}
	if err := s.api.SaveToken(r.Context(), tok); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetMemory(w http.ResponseWriter, r *http.Request) {
	memAPI, ok := s.api.(MemoryAPI)
	if !ok || memAPI == nil {
		writeJSONError(w, http.StatusNotImplemented, "memory api unavailable")
		return
	}
	files, err := memAPI.GetMemoryFiles(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (s *Server) handleSaveMemory(w http.ResponseWriter, r *http.Request) {
	memAPI, ok := s.api.(MemoryAPI)
	if !ok || memAPI == nil {
		writeJSONError(w, http.StatusNotImplemented, "memory api unavailable")
		return
	}
	var req MemoryFiles
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := memAPI.SaveMemoryFiles(r.Context(), req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSetMode(w http.ResponseWriter, r *http.Request) {
	rtAPI, ok := s.api.(RuntimeControlAPI)
	if !ok || rtAPI == nil {
		writeJSONError(w, http.StatusNotImplemented, "runtime control api unavailable")
		return
	}
	var req ModeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := strings.TrimSpace(strings.ToLower(req.Mode))
	if mode != "remote" && mode != "on_device" {
		writeJSONError(w, http.StatusBadRequest, "mode must be 'remote' or 'on_device'")
		return
	}
	if err := rtAPI.SetRunMode(r.Context(), mode); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": mode})
}

func (s *Server) handleReap(w http.ResponseWriter, r *http.Request) {
	rtAPI, ok := s.api.(RuntimeControlAPI)
	if !ok || rtAPI == nil {
		writeJSONError(w, http.StatusNotImplemented, "runtime control api unavailable")
		return
	}
	resp, err := rtAPI.ReapIdleNow(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	h := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		h = parsedHost
	} else {
		h = strings.Trim(host, "[]")
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isSameLoopbackOrigin(origin, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if !isLoopbackHost(u.Host) {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid json: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("invalid json: trailing data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func randomHexToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
