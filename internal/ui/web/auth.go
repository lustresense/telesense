package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	passwordHashRounds   = 100000
	maxPasswordBytes     = 256
	maxLoginFailures     = 5
	loginLockoutDuration = 60 * time.Second
)

type webAuthFile struct {
	SaltHex string `json:"salt_hex"`
	HashHex string `json:"hash_hex"`
}

// SetAuthFile enables persistent global password setup & login stored in path
// (e.g. ~/.telesense/web_auth.json). When enabled, unauthenticated GET /ui
// renders the glass Setup/Login page instead of requiring a one-time CLI link.
func (s *Server) SetAuthFile(path string) {
	s.mu.Lock()
	s.authFile = strings.TrimSpace(path)
	s.mu.Unlock()
}

func (s *Server) getAuthFilePath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authFile
}

func derivePasswordHash(password string, salt []byte) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(password))
	sum := h.Sum(nil)
	for i := 1; i < passwordHashRounds; i++ {
		h.Reset()
		h.Write(sum)
		h.Write(salt)
		sum = h.Sum(sum[:0])
	}
	return sum
}

func loadWebAuth(path string) (*webAuthFile, bool, error) {
	if path == "" {
		return nil, false, nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, false, errors.New("refusing to read non-regular auth file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	var cfg webAuthFile
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(cfg.SaltHex) == "" || strings.TrimSpace(cfg.HashHex) == "" {
		return nil, false, nil
	}
	return &cfg, true, nil
}

func saveWebAuth(path, password string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to overwrite symlink auth file")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash := derivePasswordHash(password, salt)
	cfg := webAuthFile{
		SaltHex: hex.EncodeToString(salt),
		HashHex: hex.EncodeToString(hash),
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".web_auth-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func verifyWebAuth(cfg *webAuthFile, password string) bool {
	if cfg == nil {
		return false
	}
	salt, err := hex.DecodeString(cfg.SaltHex)
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := hex.DecodeString(cfg.HashHex)
	if err != nil || len(want) == 0 {
		return false
	}
	got := derivePasswordHash(password, salt)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (s *Server) setSessionCookie(w http.ResponseWriter, sid string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionCookieTTL.Seconds()),
	})
}

func (s *Server) handleAuthState(w http.ResponseWriter, r *http.Request) {
	authPath := s.getAuthFilePath()
	_, configured, err := loadWebAuth(authPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read auth config")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":    configured,
		"authenticated": s.checkSession(r, false),
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" || !isSameLoopbackOrigin(origin, r.Host) {
		writeJSONError(w, http.StatusForbidden, "forbidden origin")
		return
	}
	authPath := s.getAuthFilePath()
	if authPath == "" {
		writeJSONError(w, http.StatusBadRequest, "password auth not enabled")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	pw := strings.TrimSpace(req.Password)
	if len(pw) < 6 {
		writeJSONError(w, http.StatusBadRequest, "password minimal 6 karakter")
		return
	}
	if len(pw) > maxPasswordBytes {
		writeJSONError(w, http.StatusBadRequest, "password maksimal 256 karakter")
		return
	}

	// Serialize check-and-write to eliminate TOCTOU race on concurrent setup calls.
	s.authMu.Lock()
	_, configured, err := loadWebAuth(authPath)
	if err != nil {
		s.authMu.Unlock()
		writeJSONError(w, http.StatusInternalServerError, "failed to check auth config")
		return
	}
	if configured {
		s.authMu.Unlock()
		writeJSONError(w, http.StatusConflict, "password already configured; please log in")
		return
	}
	if err := saveWebAuth(authPath, pw); err != nil {
		s.authMu.Unlock()
		writeJSONError(w, http.StatusInternalServerError, "gagal menyimpan password")
		return
	}
	s.authMu.Unlock()

	sid, err := s.createSession()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, sid)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" || !isSameLoopbackOrigin(origin, r.Host) {
		writeJSONError(w, http.StatusForbidden, "forbidden origin")
		return
	}

	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	pw := strings.TrimSpace(req.Password)
	if len(pw) > maxPasswordBytes {
		writeJSONError(w, http.StatusBadRequest, "password maksimal 256 karakter")
		return
	}

	// Serialize login verification to prevent parallel burst bypass of lockout and CPU DoS.
	s.authMu.Lock()
	defer s.authMu.Unlock()

	now := s.nowFunc()
	s.mu.Lock()
	if now.Before(s.loginLocked) {
		waitSec := int(s.loginLocked.Sub(now).Seconds()) + 1
		s.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(waitSec))
		writeJSONError(w, http.StatusTooManyRequests, "terlalu banyak percobaan salah; coba lagi sebentar lagi")
		return
	}
	s.mu.Unlock()

	authPath := s.getAuthFilePath()
	cfg, configured, err := loadWebAuth(authPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read auth config")
		return
	}
	if !configured {
		writeJSONError(w, http.StatusBadRequest, "password belum diset; silakan setup password dulu")
		return
	}
	if !verifyWebAuth(cfg, pw) {
		s.mu.Lock()
		s.loginFails++
		if s.loginFails >= maxLoginFailures {
			s.loginLocked = s.nowFunc().Add(loginLockoutDuration)
			s.loginFails = 0
		}
		s.mu.Unlock()
		writeJSONError(w, http.StatusUnauthorized, "password salah")
		return
	}
	s.mu.Lock()
	s.loginFails = 0
	s.loginLocked = time.Time{}
	s.mu.Unlock()

	sid, err := s.createSession()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, sid)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" || !isSameLoopbackOrigin(origin, r.Host) {
		writeJSONError(w, http.StatusForbidden, "forbidden origin")
		return
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) serveAuthPage(w http.ResponseWriter) error {
	if s.getAuthFilePath() == "" {
		return errors.New("auth file not configured")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write([]byte(authPageHTML))
	return err
}

const authPageHTML = `<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>TeleSense · Login</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #050608;
    --text: #f5f5f7;
    --dim: rgba(245, 245, 247, 0.66);
    --faint: rgba(245, 245, 247, 0.42);
    --blue: #0a84ff;
    --red: #ff6961;
    --font: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Inter", "Segoe UI", sans-serif;
  }
  *, *::before, *::after { box-sizing: border-box; }
  html, body {
    margin: 0; height: 100%; background: var(--bg); color: var(--text);
    font-family: var(--font); font-size: 14px; -webkit-font-smoothing: antialiased;
    display: grid; place-items: center; padding: 20px;
  }
  body::before {
    content: ""; position: fixed; inset: 0; z-index: -1;
    background:
      radial-gradient(60% 45% at 25% 10%, rgba(255,255,255,0.06) 0%, transparent 65%),
      radial-gradient(50% 45% at 80% 15%, rgba(10,132,255,0.10) 0%, transparent 65%);
  }
  .card {
    width: min(400px, 100%);
    background: linear-gradient(180deg, rgba(32,35,44,0.68) 0%, rgba(20,22,29,0.62) 100%);
    backdrop-filter: blur(28px) saturate(165%);
    -webkit-backdrop-filter: blur(28px) saturate(165%);
    border: 1px solid rgba(255,255,255,0.09);
    border-top-color: rgba(255,255,255,0.16);
    border-radius: 22px;
    padding: 28px 26px;
    box-shadow: 0 20px 44px rgba(0,0,0,0.55), inset 0 1px 0 rgba(255,255,255,0.14);
  }
  .brand { display: flex; align-items: center; gap: 10px; margin-bottom: 18px; font-weight: 600; font-size: 16px; }
  .mark {
    width: 34px; height: 34px; border-radius: 10px;
    background: linear-gradient(180deg, rgba(255,255,255,0.15), rgba(255,255,255,0.04));
    border: 1px solid rgba(255,255,255,0.14);
    display: grid; place-items: center; padding: 6px;
  }
  h1 { margin: 0 0 6px; font-size: 20px; font-weight: 600; letter-spacing: -0.02em; }
  p { margin: 0 0 20px; color: var(--dim); font-size: 13px; line-height: 1.5; }
  label { display: block; font-size: 12px; color: var(--dim); margin-bottom: 6px; }
  input {
    width: 100%; padding: 11px 13px; border-radius: 11px;
    background: rgba(10,11,16,0.72); color: var(--text);
    border: 1px solid rgba(255,255,255,0.09); font: inherit; margin-bottom: 14px;
    box-shadow: inset 0 2px 5px rgba(0,0,0,0.45);
  }
  input:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }
  button {
    width: 100%; padding: 11px 16px; border-radius: 11px; border: 1px solid rgba(120,195,255,0.35);
    background: linear-gradient(180deg, #1e92ff 0%, #0a84ff 100%);
    color: #fff; font: inherit; font-weight: 600; cursor: pointer;
    box-shadow: 0 10px 24px rgba(10,132,255,0.26), inset 0 1px 0 rgba(255,255,255,0.25);
  }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .err { color: var(--red); font-size: 12.5px; margin-top: 12px; min-height: 18px; }
  .hidden { display: none; }
</style>
</head>
<body>
  <div class="card">
    <div class="brand">
      <div class="mark">
        <svg viewBox="0 0 64 64" width="22" height="22" fill="none" xmlns="http://www.w3.org/2000/svg">
          <path d="M56 10C42 17 24 23 11 25C16 30 22 33 27 33L52 15L31 37C31 44 35 51 42 56C44 43 49 26 56 10Z" fill="#FFFFFF"/>
          <path d="M25 35L23 47L31 41L27 37L25 35Z" fill="#FFFFFF"/>
          <path d="M21 41C16 46 11 49 6 50C12 51 18 48 22 44L21 41Z" fill="#FFFFFF" opacity="0.92"/>
          <path d="M25 48C20 53 14 56 9 57C16 58 22 55 27 50L25 48Z" fill="#FFFFFF" opacity="0.82"/>
        </svg>
      </div>
      TeleSense
    </div>
    <h1 id="title">Memuat...</h1>
    <p id="desc">Memeriksa status password lokal...</p>
    <form id="auth-form">
      <label for="pw" id="lbl-pw">Password</label>
      <input type="password" id="pw" maxlength="256" autocomplete="current-password" placeholder="Masukkan password" required>
      <div id="confirm-wrap" class="hidden">
        <label for="pw2" id="lbl-pw2">Konfirmasi Password</label>
        <input type="password" id="pw2" maxlength="256" autocomplete="new-password" placeholder="Ulangi password">
      </div>
      <button type="submit" id="submit-btn">Lanjut</button>
    </form>
    <div class="err" id="err"></div>
  </div>
<script>
let isSetup = false;
const lang = localStorage.getItem('telesense_lang') === 'en' ? 'en' : 'id';
document.documentElement.lang = lang;
async function init() {
  try {
    const res = await fetch('/api/auth/state', { credentials: 'same-origin' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      document.getElementById('title').textContent = lang === 'en' ? 'Auth Config Error' : 'Error Konfigurasi Auth';
      document.getElementById('desc').textContent = data.error || ('HTTP ' + res.status);
      document.getElementById('submit-btn').disabled = true;
      return;
    }
    if (data.authenticated) { window.location.replace('/ui'); return; }
    isSetup = !data.configured;
    if (lang === 'en') {
      document.getElementById('pw').placeholder = 'Enter password';
      document.getElementById('lbl-pw2').textContent = 'Confirm Password';
      document.getElementById('pw2').placeholder = 'Repeat password';
    }
    if (isSetup) {
      document.getElementById('title').textContent = lang === 'en' ? 'Create Web UI Password' : 'Buat Password Web UI';
      document.getElementById('desc').textContent = lang === 'en'
        ? 'Saved securely in ~/.telesense/web_auth.json and shared globally across all devices.'
        : 'Password ini disimpan aman di ~/.telesense/web_auth.json dan berlaku global untuk semua akses Web UI.';
      document.getElementById('confirm-wrap').classList.remove('hidden');
      document.getElementById('submit-btn').textContent = lang === 'en' ? 'Save Password & Enter' : 'Simpan Password & Masuk';
    } else {
      document.getElementById('title').textContent = lang === 'en' ? 'Sign in to TeleSense' : 'Masuk ke TeleSense';
      document.getElementById('desc').textContent = lang === 'en'
        ? 'Enter your global Web UI password to unlock the console.'
        : 'Masukkan password Web UI yang sudah kamu set sebelumnya.';
      document.getElementById('submit-btn').textContent = lang === 'en' ? 'Sign In' : 'Masuk';
    }
  } catch (e) {
    document.getElementById('err').textContent = lang === 'en' ? 'Failed to reach local server.' : 'Gagal terhubung ke server lokal.';
  }
}
document.getElementById('auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('err');
  errEl.textContent = '';
  const pw = document.getElementById('pw').value.trim();
  if (isSetup) {
    const pw2 = document.getElementById('pw2').value.trim();
    if (pw.length < 6) { errEl.textContent = lang === 'en' ? 'Password must be at least 6 characters.' : 'Password minimal 6 karakter.'; return; }
    if (pw !== pw2) { errEl.textContent = lang === 'en' ? 'Password confirmation does not match.' : 'Konfirmasi password tidak cocok.'; return; }
  }
  const btn = document.getElementById('submit-btn');
  btn.disabled = true;
  try {
    const res = await fetch(isSetup ? '/api/auth/setup' : '/api/auth/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pw }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (res.status === 429) {
        const wait = res.headers.get('Retry-After') || '60';
        errEl.textContent = lang === 'en'
          ? ('Too many failed attempts. Try again in ' + wait + 's.')
          : ('Terlalu banyak percobaan salah. Coba lagi dalam ' + wait + ' detik.');
      } else {
        errEl.textContent = data.error || (lang === 'en' ? 'Login failed.' : 'Gagal login.');
      }
      btn.disabled = false;
      return;
    }
    window.location.replace('/ui');
  } catch {
    errEl.textContent = lang === 'en' ? 'Connection lost.' : 'Koneksi terputus.';
    btn.disabled = false;
  }
});
init();
</script>
</body>
</html>
`
