package autorakit

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lustresense/telesense/internal/driver"
	"github.com/lustresense/telesense/internal/driver/manifest"
)

var (
	placeholderRe = regexp.MustCompile(`\{\{[^}]*\}\}`)

	allowedPlaceholders = map[string]struct{}{
		"{{prompt}}":     {},
		"{{session_id}}": {},
		"{{workdir}}":    {},
		"{{model}}":      {},
		"{{mcp_config}}": {},
	}

	forbiddenShellBinaries = map[string]struct{}{
		"sh":             {},
		"bash":           {},
		"zsh":            {},
		"fish":           {},
		"dash":           {},
		"csh":            {},
		"ksh":            {},
		"cmd":            {},
		"cmd.exe":        {},
		"powershell":     {},
		"powershell.exe": {},
		"pwsh":           {},
		"pwsh.exe":       {},
		"python":         {},
		"python.exe":     {},
		"python3":        {},
		"python3.exe":    {},
		"node":           {},
		"node.exe":       {},
		"perl":           {},
		"perl.exe":       {},
		"ruby":           {},
		"ruby.exe":       {},
		"env":            {},
		"xargs":          {},
		"find":           {},
		"busybox":        {},
		"wsl":            {},
		"wsl.exe":        {},
		"cscript.exe":    {},
		"wscript.exe":    {},
		"mshta.exe":      {},
		"rundll32.exe":   {},
	}

	forbiddenEnvPrefixes = []string{
		"LD_",
		"DYLD_",
		"BASH_FUNC_",
	}

	forbiddenEnvKeys = map[string]struct{}{
		"LD_PRELOAD":            {},
		"LD_LIBRARY_PATH":       {},
		"DYLD_INSERT_LIBRARIES": {},
		"PATH":                  {},
		"IFS":                   {},
		"BASH_ENV":              {},
		"ENV":                   {},
		"NODE_OPTIONS":          {},
		"NODE_PATH":             {},
		"PYTHONSTARTUP":         {},
		"PYTHONPATH":            {},
		"PYTHONHOME":            {},
		"RUBYOPT":               {},
		"PERL5OPT":              {},
		"GCONV_PATH":            {},
		"COMSPEC":               {},
		"PROMPT_COMMAND":        {},
		"SHELLOPTS":             {},
		"BASHOPTS":              {},
	}

	forbiddenMetachars = []string{
		";", "|", "&", "`", "$(", "${", ">", "<", "\n", "\r", "\x00",
	}

	destructiveFlags = map[string]struct{}{
		"--rm":               {},
		"-rf":                {},
		"-rfv":               {},
		"-fr":                {},
		"--delete-all":       {},
		"--purge-all":        {},
		"--force-reset":      {},
		"--no-preserve-root": {},
		"--exec":             {},
		"-exec":              {},
		"-c":                 {},
		"/c":                 {},
		"-command":           {},
		"--command":          {},
		"-encodedcommand":    {},
		"-enc":               {},
	}

	safeNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// ValidateManifest enforces the hard Go security policy on an AI-generated manifest
// before any smoke-test execution or disk commit.
func ValidateManifest(m *manifest.Manifest, pinnedBinary string) error {
	if m == nil {
		return fmt.Errorf("validator: manifest is nil")
	}

	name := strings.ToLower(strings.TrimSpace(m.Name))
	if !safeNameRe.MatchString(name) {
		return fmt.Errorf("validator: invalid harness name %q", m.Name)
	}

	if err := validateBinary(m.Binary, pinnedBinary); err != nil {
		return err
	}

	if m.Mode != "" && m.Mode != string(driver.ModePersistentStream) && m.Mode != string(driver.ModeTurnPerProcess) {
		return fmt.Errorf("validator: unsupported mode %q", m.Mode)
	}
	if m.OutputMode != "" && m.OutputMode != "jsonl" && m.OutputMode != "plain" {
		return fmt.Errorf("validator: unsupported output_mode %q", m.OutputMode)
	}

	if err := validateArgs("args", m.Args); err != nil {
		return err
	}
	if err := validateArgs("resume_args", m.ResumeArgs); err != nil {
		return err
	}
	if err := validateArgs("smoke_args", m.SmokeArgs); err != nil {
		return err
	}

	for k, v := range m.Env {
		upper := strings.ToUpper(strings.TrimSpace(k))
		if upper == "" {
			return fmt.Errorf("validator: empty env key")
		}
		if _, banned := forbiddenEnvKeys[upper]; banned {
			return fmt.Errorf("validator: forbidden env var %q", k)
		}
		for _, prefix := range forbiddenEnvPrefixes {
			if strings.HasPrefix(upper, prefix) {
				return fmt.Errorf("validator: forbidden env prefix on %q", k)
			}
		}
		if hasMetachar(k) || hasMetachar(v) {
			return fmt.Errorf("validator: shell metacharacter in env %q", k)
		}
		if err := validatePlaceholders(v); err != nil {
			return fmt.Errorf("validator: env %q: %w", k, err)
		}
	}

	return nil
}

func validateBinary(bin, pinnedBinary string) error {
	bin = strings.TrimSpace(bin)
	if bin == "" {
		return fmt.Errorf("validator: binary must not be empty")
	}
	if hasMetachar(bin) {
		return fmt.Errorf("validator: shell metacharacter in binary %q", bin)
	}
	if strings.Contains(bin, "..") {
		return fmt.Errorf("validator: path traversal rejected in binary %q", bin)
	}
	base := strings.ToLower(filepath.Base(bin))
	if _, isShell := forbiddenShellBinaries[base]; isShell {
		return fmt.Errorf("validator: shell binary %q is forbidden", bin)
	}
	if pinnedBinary != "" {
		if !matchesPinnedBinary(bin, pinnedBinary) {
			return fmt.Errorf("validator: binary %q does not match pinned binary %q", bin, pinnedBinary)
		}
	}
	return nil
}

func matchesPinnedBinary(bin, pinned string) bool {
	if filepath.Clean(bin) == filepath.Clean(pinned) {
		return true
	}
	// Only allow a bare binary name (no path separator) when it equals the pinned basename.
	if !strings.ContainsAny(bin, `/\`) && bin == filepath.Base(pinned) {
		return true
	}
	evalBin, errBin := filepath.EvalSymlinks(bin)
	evalPinned, errPinned := filepath.EvalSymlinks(pinned)
	if errBin == nil && errPinned == nil && evalBin == evalPinned {
		return true
	}
	return false
}

func validateArgs(field string, args []string) error {
	for i, arg := range args {
		if hasMetachar(arg) {
			return fmt.Errorf("validator: %s[%d] contains forbidden shell metacharacter: %q", field, i, arg)
		}
		for _, seg := range strings.FieldsFunc(arg, func(r rune) bool { return r == '/' || r == '\\' }) {
			if seg == ".." {
				return fmt.Errorf("validator: %s[%d] contains forbidden path traversal: %q", field, i, arg)
			}
		}
		lower := strings.ToLower(strings.TrimSpace(arg))
		flagName, _, _ := strings.Cut(lower, "=")
		if _, banned := destructiveFlags[flagName]; banned || strings.HasPrefix(lower, "--exec=") {
			return fmt.Errorf("validator: %s[%d] contains forbidden flag %q", field, i, arg)
		}
		if strings.HasPrefix(lower, "rm ") || lower == "rm" {
			return fmt.Errorf("validator: %s[%d] contains forbidden destructive command %q", field, i, arg)
		}
		if err := validatePlaceholders(arg); err != nil {
			return fmt.Errorf("validator: %s[%d]: %w", field, i, err)
		}
	}
	return nil
}

func validatePlaceholders(s string) error {
	matches := placeholderRe.FindAllString(s, -1)
	for _, m := range matches {
		if _, ok := allowedPlaceholders[m]; !ok {
			return fmt.Errorf("disallowed template placeholder %q", m)
		}
	}
	stripped := placeholderRe.ReplaceAllString(s, "")
	if strings.ContainsAny(stripped, "{}") {
		return fmt.Errorf("stray template brace in %q", s)
	}
	return nil
}

func hasMetachar(s string) bool {
	for _, tok := range forbiddenMetachars {
		if strings.Contains(s, tok) {
			return true
		}
	}
	return false
}
