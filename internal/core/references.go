package core

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lustresense/telesense/internal/redact"
)

const (
	DefaultMaxRefBytes = 32 * 1024
	DefaultMaxURLBytes = 32 * 1024
	maxRedirects       = 5
)

var (
	// ErrBlockedPath indicates a path violated traversal, symlink, denylist, or host-boundary rules.
	ErrBlockedPath = errors.New("blocked reference path")
	// ErrBlockedSSRF indicates a URL resolved to a prohibited IP range.
	ErrBlockedSSRF = errors.New("blocked SSRF destination")

	refTokenRe         = regexp.MustCompile(`@(file:[^\s]+|folder:[^\s]+|git:[0-9]+|url:https?://[^\s]+|diff\b|staged\b)`)
	lineRangeRe        = regexp.MustCompile(`^(.*):([0-9]+)(?:-([0-9]+))?$`)
	neutralizeRefTagRe = regexp.MustCompile(`(?i)</\s*reference\s*>`)

	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("2001:0000::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}

	windowsDeviceNames = map[string]bool{
		"con": true, "prn": true, "aux": true, "nul": true,
		"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
		"com6": true, "com7": true, "com8": true, "com9": true,
		"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
		"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
	}

	exactSecretFiles = map[string]bool{
		".env":             true,
		"secrets.bin":      true,
		"master.key":       true,
		"credentials.json": true,
		"id_rsa":           true,
		"id_ed25519":       true,
		"id_ecdsa":         true,
		"id_dsa":           true,
		".npmrc":           true,
		".netrc":           true,
		"shadow":           true,
	}
)

// ExpandConfig configures @reference expansion.
type ExpandConfig struct {
	WorkDir        string
	Redactor       *redact.Redactor
	MaxBytesPerRef int
	MaxURLBytes    int
	HTTPClient     *http.Client
}

// ExpandReferences expands @file, @folder, @diff, @staged, @git:N, and @url references
// outside fenced code blocks and inline code, ignoring emails and @usernames.
// Every expanded payload is universally redacted BEFORE truncation.
func ExpandReferences(ctx context.Context, msg string, cfg ExpandConfig) (string, error) {
	if cfg.MaxBytesPerRef <= 0 {
		cfg.MaxBytesPerRef = DefaultMaxRefBytes
	}
	if cfg.MaxURLBytes <= 0 {
		cfg.MaxURLBytes = DefaultMaxURLBytes
	}

	red := cfg.Redactor
	if red == nil {
		red = redact.NewRedactor()
	}

	var expansions []string
	tokens := scanReferenceTokens(msg)
	for _, tok := range tokens {
		content, err := resolveToken(ctx, tok, cfg)
		if err != nil {
			return "", fmt.Errorf("expand @%s: %w", tok, err)
		}
		// Universal Redactor BEFORE truncation!
		redacted := red.RedactString(content)
		limit := cfg.MaxBytesPerRef
		if strings.HasPrefix(tok, "url:") {
			limit = cfg.MaxURLBytes
		}
		if len(redacted) > limit {
			redacted = redacted[:limit] + "\n...[truncated]"
		}
		redacted = neutralizeRefTagRe.ReplaceAllString(redacted, `<\/reference>`)
		expansions = append(expansions, fmt.Sprintf("<reference name=%q>\n%s\n</reference>", "@"+tok, redacted))
	}

	if len(expansions) == 0 {
		return msg, nil
	}
	return msg + "\n\n" + strings.Join(expansions, "\n\n"), nil
}

// scanReferenceTokens is a two-stage lexer:
// stage 1 skips fenced code blocks (```) and inline code (`);
// stage 2 finds valid @reference tokens while ignoring emails and @usernames.
func scanReferenceTokens(msg string) []string {
	var out []string
	var plain strings.Builder

	n := len(msg)
	i := 0
	inFence := false
	inInline := false

	for i < n {
		if !inInline && i+2 < n && msg[i:i+3] == "```" {
			inFence = !inFence
			plain.WriteByte(' ')
			i += 3
			continue
		}
		if !inFence && msg[i] == '`' {
			inInline = !inInline
			plain.WriteByte(' ')
			i++
			continue
		}
		if inFence || inInline {
			i++
			continue
		}
		plain.WriteByte(msg[i])
		i++
	}

	text := plain.String()
	matches := refTokenRe.FindAllStringSubmatchIndex(text, -1)
	for _, m := range matches {
		start := m[0]
		if start > 0 {
			prev := text[start-1]
			if isEmailPrefixChar(prev) {
				continue
			}
		}
		tok := text[m[2]:m[3]]
		// Trim trailing punctuation commonly attached in prose
		tok = strings.TrimRight(tok, ".,);]")
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func isEmailPrefixChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-'
}

func resolveToken(ctx context.Context, tok string, cfg ExpandConfig) (string, error) {
	switch {
	case strings.HasPrefix(tok, "file:"):
		spec := strings.TrimPrefix(tok, "file:")
		return expandFile(cfg.WorkDir, spec)
	case strings.HasPrefix(tok, "folder:"):
		spec := strings.TrimPrefix(tok, "folder:")
		return expandFolder(cfg.WorkDir, spec)
	case tok == "diff":
		return runGit(ctx, cfg.WorkDir, "diff")
	case tok == "staged":
		return runGit(ctx, cfg.WorkDir, "diff", "--cached")
	case strings.HasPrefix(tok, "git:"):
		nStr := strings.TrimPrefix(tok, "git:")
		n, err := strconv.Atoi(nStr)
		if err != nil || n < 1 || n > 10 {
			return "", fmt.Errorf("invalid @git count %q (must be 1..10)", nStr)
		}
		return runGit(ctx, cfg.WorkDir, "log", fmt.Sprintf("-n%d", n), "--stat", "--oneline")
	case strings.HasPrefix(tok, "url:"):
		rawURL := strings.TrimPrefix(tok, "url:")
		return expandURL(ctx, rawURL, cfg)
	default:
		return "", fmt.Errorf("unsupported reference %q", tok)
	}
}

// ValidateReferencePath enforces traversal, UNC, device-name, trailing-dot,
// host-boundary, and secret denylist rules before any filesystem call.
func ValidateReferencePath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty path", ErrBlockedPath)
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("%w: null byte", ErrBlockedPath)
	}
	if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, "//") {
		return "", fmt.Errorf("%w: UNC path", ErrBlockedPath)
	}
	// Reject Windows drive prefixes (e.g. C:\...)
	if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
		return "", fmt.Errorf("%w: drive-letter absolute path", ErrBlockedPath)
	}

	slash := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasPrefix(slash, "/") {
		return "", fmt.Errorf("%w: absolute path", ErrBlockedPath)
	}

	rawSegs := strings.Split(slash, "/")
	for _, seg := range rawSegs {
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal", ErrBlockedPath)
		}
		if seg == "" || seg == "." {
			continue
		}
		// Reject ':' in any path segment (blocks Windows ADS like .env::$DATA after lineRangeRe stripping).
		if strings.ContainsRune(seg, ':') {
			return "", fmt.Errorf("%w: colon/ADS rejected in %q", ErrBlockedPath, seg)
		}
		// Reject Windows device names (with or without extension/trailing dots)
		norm := strings.ToLower(strings.TrimRight(seg, ". "))
		base := norm
		if dot := strings.IndexByte(norm, '.'); dot >= 0 {
			base = norm[:dot]
		}
		if windowsDeviceNames[base] {
			return "", fmt.Errorf("%w: reserved device name %q", ErrBlockedPath, seg)
		}
		// Secret denylist (trailing dots/spaces stripped to catch `.env.`, `.env..`, etc.)
		if isDeniedSecretName(norm) {
			return "", fmt.Errorf("%w: denied secret file %q", ErrBlockedPath, seg)
		}
	}

	cleaned := path.Clean(slash)
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "..") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: invalid cleaned path %q", ErrBlockedPath, cleaned)
	}

	lower := strings.ToLower(cleaned)
	for _, hb := range []string{"mnt/", "proc/", "sys/", "dev/"} {
		if strings.HasPrefix(lower, hb) {
			return "", fmt.Errorf("%w: host boundary path %q", ErrBlockedPath, cleaned)
		}
	}
	if lower == ".git" || strings.HasPrefix(lower, ".git/") || strings.Contains(lower, "/.git/") || strings.HasSuffix(lower, "/.git") {
		return "", fmt.Errorf("%w: denied git metadata path %q", ErrBlockedPath, cleaned)
	}

	return cleaned, nil
}

func isDeniedSecretName(normLower string) bool {
	if exactSecretFiles[normLower] {
		return true
	}
	if strings.HasPrefix(normLower, ".env.") {
		return true
	}
	if strings.HasSuffix(normLower, ".pem") || strings.HasSuffix(normLower, ".key") || strings.HasSuffix(normLower, ".p12") || strings.HasSuffix(normLower, ".pfx") {
		return true
	}
	return false
}

func expandFile(workDir, spec string) (string, error) {
	filePart := spec
	startLine, endLine := 0, 0

	if m := lineRangeRe.FindStringSubmatch(spec); m != nil {
		filePart = m[1]
		s, err := strconv.Atoi(m[2])
		if err != nil || s < 1 {
			return "", fmt.Errorf("invalid start line in %q", spec)
		}
		startLine = s
		if m[3] != "" {
			e, err := strconv.Atoi(m[3])
			if err != nil || e < startLine {
				return "", fmt.Errorf("invalid end line in %q", spec)
			}
			endLine = e
		} else {
			endLine = startLine
		}
	}

	rel, err := ValidateReferencePath(filePart)
	if err != nil {
		return "", err
	}

	root, err := os.OpenRoot(workDir)
	if err != nil {
		return "", fmt.Errorf("open root %s: %w", workDir, err)
	}
	defer func() { _ = root.Close() }()

	// Anti-#84122: Lstat every intermediate prefix BEFORE Open/Lstat to reject symlinks.
	if err := checkNoSymlinkPrefixes(root, rel); err != nil {
		return "", err
	}
	info, err := root.Lstat(rel)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink rejected %q", ErrBlockedPath, rel)
	}
	if info.IsDir() {
		return "", fmt.Errorf("%w: path is a directory %q", ErrBlockedPath, rel)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: non-regular file rejected %q", ErrBlockedPath, rel)
	}

	f, err := root.Open(rel)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	// Read bounded buffer (allow extra headroom so redaction runs before truncation).
	data, err := io.ReadAll(io.LimitReader(f, 512*1024))
	if err != nil {
		return "", err
	}
	text := string(data)
	if startLine > 0 {
		lines := strings.Split(text, "\n")
		if startLine > len(lines) {
			return "", nil
		}
		if endLine > len(lines) {
			endLine = len(lines)
		}
		text = strings.Join(lines[startLine-1:endLine], "\n")
	}
	return text, nil
}

func checkNoSymlinkPrefixes(root *os.Root, rel string) error {
	prefix := ""
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if prefix == "" {
			prefix = seg
		} else {
			prefix = prefix + "/" + seg
		}
		fi, err := root.Lstat(prefix)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink rejected %q", ErrBlockedPath, prefix)
		}
	}
	return nil
}

func expandFolder(workDir, spec string) (string, error) {
	rel, err := ValidateReferencePath(spec)
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return "", fmt.Errorf("open root %s: %w", workDir, err)
	}
	defer func() { _ = root.Close() }()

	if err := checkNoSymlinkPrefixes(root, rel); err != nil {
		return "", err
	}
	info, err := root.Lstat(rel)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink rejected %q", ErrBlockedPath, rel)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: not a directory %q", ErrBlockedPath, rel)
	}

	f, err := root.Open(rel)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	entries, err := f.ReadDir(-1)
	if err != nil {
		return "", err
	}
	var lines []string
	for _, e := range entries {
		name := e.Name()
		norm := strings.ToLower(strings.TrimRight(name, ". "))
		if e.Type()&os.ModeSymlink != 0 || isDeniedSecretName(norm) {
			continue
		}
		if e.IsDir() {
			lines = append(lines, name+"/")
		} else {
			lines = append(lines, name)
		}
	}
	return strings.Join(lines, "\n"), nil
}

func runGit(ctx context.Context, workDir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// IsBlockedIP reports whether ip falls into any prohibited SSRF range,
// including loopback, RFC1918, link-local, CGNAT, IPv4-mapped IPv6, and NAT64.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// Check raw address first (catches ::ffff:0:0/96 and 64:ff9b::/96 directly).
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	// Also unmap IPv4-in-IPv6 just in case.
	if addr.Is4In6() {
		v4 := addr.Unmap()
		for _, p := range blockedPrefixes {
			if p.Contains(v4) {
				return true
			}
		}
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified()
}

func ssrfBlockControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid dial address %q", ErrBlockedSSRF, address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: non-literal IP %q", ErrBlockedSSRF, host)
	}
	if IsBlockedIP(addr) {
		return fmt.Errorf("%w: %s", ErrBlockedSSRF, addr)
	}
	return nil
}

func defaultSSRFHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   ssrfBlockControl,
	}
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        10,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("%w: blocked redirect scheme %q", ErrBlockedSSRF, scheme)
			}
			return nil
		},
	}
}

func expandURL(ctx context.Context, rawURL string, cfg ExpandConfig) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid url %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: disallowed scheme %q", ErrBlockedSSRF, u.Scheme)
	}
	// Pre-check literal IPs immediately before dialing.
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		if IsBlockedIP(addr) {
			return "", fmt.Errorf("%w: %s", ErrBlockedSSRF, addr)
		}
	}

	client := cfg.HTTPClient
	if client == nil {
		client = defaultSSRFHTTPClient()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "TeleSense/0.0.1")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("http %d", resp.StatusCode)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "html") {
		return stripHTMLStream(resp.Body, cfg.MaxURLBytes*4), nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(cfg.MaxURLBytes*4)))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// stripHTMLStream extracts readable text from an HTML stream using only stdlib,
// skipping script/style/noscript/svg bodies and stopping once maxOut bytes are buffered.
func stripHTMLStream(r io.Reader, maxOut int) string {
	if maxOut <= 0 {
		maxOut = DefaultMaxURLBytes
	}
	raw, err := io.ReadAll(io.LimitReader(r, 256*1024))
	if err != nil && len(raw) == 0 {
		return ""
	}
	s := string(raw)
	var out strings.Builder
	var tagBuf strings.Builder
	inTag := false
	skipTag := ""
	lastSpace := true

	i := 0
	for i < len(s) && out.Len() < maxOut {
		ch := s[i]
		if inTag {
			if ch == '>' {
				inTag = false
				tag := strings.TrimSpace(strings.ToLower(tagBuf.String()))
				tagBuf.Reset()
				isClose := strings.HasPrefix(tag, "/")
				if isClose {
					tag = strings.TrimPrefix(tag, "/")
				}
				name := tag
				if sp := strings.IndexAny(tag, " \t\r\n/"); sp >= 0 {
					name = tag[:sp]
				}
				if skipTag == "" && !isClose && (name == "script" || name == "style" || name == "noscript" || name == "svg") {
					skipTag = name
				} else if skipTag != "" && isClose && name == skipTag {
					skipTag = ""
				}
				if !lastSpace && out.Len() > 0 && skipTag == "" {
					out.WriteByte(' ')
					lastSpace = true
				}
			} else {
				tagBuf.WriteByte(ch)
			}
			i++
			continue
		}
		if ch == '<' {
			inTag = true
			tagBuf.Reset()
			i++
			continue
		}
		if skipTag != "" {
			i++
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if !lastSpace {
				out.WriteByte(' ')
				lastSpace = true
			}
			i++
			continue
		}
		out.WriteByte(ch)
		lastSpace = false
		i++
	}
	return strings.TrimSpace(html.UnescapeString(out.String()))
}
