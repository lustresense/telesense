package core

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	dotEnvKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

	forbiddenDotEnvPrefixes = []string{
		"LD_",
		"DYLD_",
	}

	forbiddenDotEnvKeys = map[string]struct{}{
		"PATH":           {},
		"IFS":            {},
		"BASH_ENV":       {},
		"ENV":            {},
		"NODE_OPTIONS":   {},
		"PYTHONPATH":     {},
		"PYTHONHOME":     {},
		"NODE_PATH":      {},
		"COMSPEC":        {},
		"PROMPT_COMMAND": {},
		"SHELLOPTS":      {},
	}
)

func isForbiddenDotEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, p := range forbiddenDotEnvPrefixes {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	_, banned := forbiddenDotEnvKeys[upper]
	return banned
}

// ExpandTilde expands a leading "~", "~/", or "~\" against home.
// If home is empty, it falls back to resolving the user's home directory.
func ExpandTilde(p, home string) string {
	if p == "" {
		return p
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home == "" {
			home = resolveHomeDirRaw()
		}
		if home == "" {
			return p
		}
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
}

// LoadDotEnvDefaults loads missing environment variables from the first existing
// standalone `.env` file (`TELESENSE_ENV_FILE`, `<exeDir>/.env`, or `<homeDir>/.telesense/.env`).
// Existing environment variables (even if explicitly set empty) are never overwritten.
func LoadDotEnvDefaults() {
	for _, path := range dotEnvCandidatePaths() {
		if path == "" {
			continue
		}
		if LoadDotEnvFile(path) {
			return
		}
	}
}

func dotEnvCandidatePaths() []string {
	var paths []string
	home := resolveHomeDirRaw()
	if explicit := strings.TrimSpace(os.Getenv("TELESENSE_ENV_FILE")); explicit != "" {
		paths = append(paths, ExpandTilde(explicit, home))
	}
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		paths = append(paths, filepath.Join(filepath.Dir(exe), ".env"))
	}
	if tsHome, err := ResolveHomeDir(); err == nil && strings.TrimSpace(tsHome) != "" {
		paths = append(paths, filepath.Join(tsHome, ".env"))
	} else if home != "" {
		paths = append(paths, filepath.Join(home, ".telesense", ".env"))
	}
	return paths
}

func resolveHomeDirRaw() string {
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	if h := strings.TrimSpace(os.Getenv("USERPROFILE")); h != "" {
		return h
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return ""
}

// LoadDotEnvFile reads key=value pairs from path into the process environment
// without overwriting variables that are already set.
// It returns true if the file was opened and parsed.
func LoadDotEnvFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	firstLine := true
	for sc.Scan() {
		line := sc.Text()
		if firstLine {
			line = strings.TrimPrefix(line, "\ufeff")
			firstLine = false
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
			line = strings.TrimSpace(line[len("export"):])
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key == "" || !dotEnvKeyRe.MatchString(key) || isForbiddenDotEnvKey(key) {
			continue
		}
		val := strings.TrimSpace(v)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
	if err := sc.Err(); err != nil {
		return false
	}
	return true
}
