package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lustresense/telesense/internal/driver"
	"github.com/lustresense/telesense/internal/store"
)

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

const (
	modelCatalogMetaPrefix = "model_catalog_v1:"
	modelCatalogTTL        = 15 * time.Minute
	maxModelCLIOutputBytes = 1024 * 1024
	maxDiscoveredModels    = 2000
	maxModelLabelRunes     = 24
)

// DiscoveredModel represents a model discovered from a CLI or local config file.
type DiscoveredModel struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Aliases []string `json:"aliases,omitempty"`
}

// ModelCatalog holds the discovered models for a specific engine.
type ModelCatalog struct {
	Engine    string            `json:"engine"`
	Models    []DiscoveredModel `json:"models"`
	Source    string            `json:"source"`
	FetchedAt int64             `json:"fetched_at"`
}

// ValidModelName validates raw model IDs across engines, including provider-prefixed IDs
// such as `anthropic/claude-sonnet-4-5`, `openai/gpt-5.2-codex`, and version-pinned IDs
// such as `claude-sonnet-4-5@20250929`.
// Rejects `..`, `@@`, leading `-`/`/`/`.`/`@`, trailing `/` or `@`, spaces, and shell metacharacters.
func ValidModelName(model string) bool {
	if len(model) < 2 || len(model) > 100 {
		return false
	}
	if strings.Contains(model, "..") || strings.Contains(model, "@@") || model[len(model)-1] == '/' || model[len(model)-1] == '@' {
		return false
	}
	for i := 0; i < len(model); i++ {
		c := model[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlphaNum {
				return false
			}
			continue
		}
		if !isAlphaNum && c != '.' && c != '_' && c != ':' && c != '-' && c != '/' && c != '@' {
			return false
		}
	}
	return true
}

func runCLIBounded(ctx context.Context, bin, dir string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	driver.ConfigureProcess(cmd)
	cmd.Cancel = func() error { return driver.KillProcessTree(cmd) }
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = driver.SanitizeEnv(os.Environ(), nil)

	stdout := &limitedBuffer{limit: maxModelCLIOutputBytes}
	stderr := &limitedBuffer{limit: maxModelCLIOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func hasASCIILetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func hasModelIDChar(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == '-' || c == '/' || c == '.' || c == ':' || c == '@' {
			return true
		}
	}
	return false
}

func isModelNoiseToken(tok string) bool {
	lower := strings.ToLower(strings.TrimSpace(tok))
	switch lower {
	case "", "fetching", "available", "models", "model", "usage", "error",
		"warning", "warn", "note", "notes", "provider", "providers",
		"id", "ids", "name", "names", "list", "total", "loading",
		"default", "alias", "aliases", "description", "context", "tier",
		"select", "found", "showing", "options", "option", "command", "commands",
		"unknown", "see", "help", "choose", "pick", "please", "try", "run", "use",
		"tip", "tips", "none", "installed", "supported", "configured", "active",
		"current", "status", "version", "info":
		return true
	}
	return false
}

func isModelHeaderLine(lowerLine string) bool {
	if strings.HasSuffix(lowerLine, ":") {
		return true
	}
	prefixes := []string{
		"fetching",
		"available models",
		"models:",
		"usage:",
		"select ",
		"found ",
		"showing ",
		"choose ",
		"pick ",
		"please ",
		"options",
		"command",
		"unknown",
		"see ",
		"help",
		"tip:",
		"note:",
		"warning:",
		"error:",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lowerLine, p) {
			return true
		}
	}
	return false
}

func parseDiscoveredModelIDs(raw []byte) []string {
	var ids []string
	seen := make(map[string]struct{})
	add := func(candidate string) {
		cand := strings.TrimSpace(candidate)
		if cand == "" || strings.HasSuffix(cand, ":") {
			return
		}
		cand = strings.Trim(cand, ",;()[]\"'`")
		if !ValidModelName(cand) || !hasASCIILetter(cand) || !hasModelIDChar(cand) || isModelNoiseToken(cand) {
			return
		}
		key := strings.ToLower(cand)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		ids = append(ids, cand)
	}

	cleaned := ansiEscapeRe.ReplaceAllString(string(raw), "")
	for _, line := range strings.Split(cleaned, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "===") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lowerLine := strings.ToLower(trimmed)
		if isModelHeaderLine(lowerLine) {
			continue
		}
		// Skip Unicode box-drawing table borders (e.g. `omp models` output).
		if strings.HasPrefix(trimmed, "┌") || strings.HasPrefix(trimmed, "├") || strings.HasPrefix(trimmed, "└") || strings.HasPrefix(trimmed, "─") || strings.HasPrefix(trimmed, "═") {
			continue
		}
		// Strip leading table cell border (`│ model-id │ ...` or `| model-id | ...`).
		if strings.HasPrefix(trimmed, "│") {
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "│"))
		} else if strings.HasPrefix(trimmed, "|") {
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "|"))
		}
		// Strip bullet marker when listing models as "- model-id" or "* model-id".
		if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
			trimmed = strings.TrimSpace(trimmed[2:])
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		// Skip provider section header lines like "9router (729)" or "NVIDIA (188)".
		if len(fields) == 2 && strings.HasPrefix(fields[1], "(") && strings.HasSuffix(fields[1], ")") {
			continue
		}
		add(fields[0])
	}
	return ids
}

func readSafeRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, err := openNoFollowRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func extractOMPConfigModelIDs(userHome string) ([]string, string) {
	if strings.TrimSpace(userHome) == "" {
		return nil, ""
	}
	jsonPath := filepath.Join(userHome, ".omp", "agent", "models.json")
	if data, err := readSafeRegularFile(jsonPath, maxModelCLIOutputBytes); err == nil {
		var parsed any
		if json.Unmarshal(data, &parsed) == nil {
			ids := extractModelIDsFromJSON(parsed)
			if len(ids) > 0 {
				return ids, "config:models.json"
			}
		}
	}
	ymlPath := filepath.Join(userHome, ".omp", "agent", "models.yml")
	if data, err := readSafeRegularFile(ymlPath, maxModelCLIOutputBytes); err == nil {
		ids := extractModelIDsFromYAML(data)
		if len(ids) > 0 {
			return ids, "config:models.yml"
		}
	}
	return nil, ""
}

func extractModelIDsFromJSON(v any) []string {
	var ids []string
	seen := make(map[string]struct{})
	add := func(cand string) {
		cand = strings.TrimSpace(cand)
		if !ValidModelName(cand) || !hasASCIILetter(cand) || isModelNoiseToken(cand) {
			return
		}
		k := strings.ToLower(cand)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		ids = append(ids, cand)
	}
	var walk func(node any, key string)
	walk = func(node any, key string) {
		switch t := node.(type) {
		case map[string]any:
			for k, val := range t {
				lk := strings.ToLower(k)
				if lk == "models" {
					if m, ok := val.(map[string]any); ok {
						for mk, mv := range m {
							if strings.Contains(mk, "/") || strings.Contains(mk, "-") {
								add(mk)
							}
							walk(mv, mk)
						}
						continue
					}
				}
				if lk == "id" || lk == "model" {
					if s, ok := val.(string); ok {
						add(s)
						continue
					}
				}
				if lk == "providers" {
					walk(val, lk)
					continue
				}
				walk(val, k)
			}
		case []any:
			for _, item := range t {
				if s, ok := item.(string); ok {
					add(s)
				} else {
					walk(item, key)
				}
			}
		}
	}
	walk(v, "")
	return ids
}

func extractModelIDsFromYAML(data []byte) []string {
	var ids []string
	seen := make(map[string]struct{})
	add := func(cand string) {
		cand = strings.TrimSpace(strings.Trim(cand, "\"'"))
		if !ValidModelName(cand) || !hasASCIILetter(cand) || isModelNoiseToken(cand) {
			return
		}
		k := strings.ToLower(cand)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		ids = append(ids, cand)
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "- ") {
			item := strings.TrimSpace(line[2:])
			if strings.HasPrefix(item, "id:") {
				add(strings.TrimPrefix(item, "id:"))
				continue
			}
			if strings.HasPrefix(item, "model:") {
				add(strings.TrimPrefix(item, "model:"))
				continue
			}
			add(item)
			continue
		}
		if strings.HasPrefix(line, "id:") {
			add(strings.TrimPrefix(line, "id:"))
		} else if strings.HasPrefix(line, "model:") {
			add(strings.TrimPrefix(line, "model:"))
		}
	}
	return ids
}

// DiscoverModelsForEngine discovers available models for an engine via its CLI or local config.
func DiscoverModelsForEngine(ctx context.Context, engine, binPath, workDir, userHome string) ModelCatalog {
	eng := strings.ToLower(strings.TrimSpace(engine))
	catalog := ModelCatalog{
		Engine:    eng,
		FetchedAt: time.Now().Unix(),
	}
	bin := strings.TrimSpace(binPath)
	if bin == "" {
		bin = eng
	}

	tryCLI := func(timeout time.Duration, args ...string) []string {
		if bin == "" {
			return nil
		}
		tctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		out, _, err := runCLIBounded(tctx, bin, workDir, args...)
		if err != nil {
			return nil
		}
		return parseDiscoveredModelIDs(out)
	}

	var ids []string
	var source string

	switch eng {
	case "agy":
		ids = tryCLI(8*time.Second, "models")
		if len(ids) > 0 {
			source = "cli:models"
		}
	case "omp":
		ids = tryCLI(6*time.Second, "models")
		if len(ids) > 0 {
			source = "cli:models"
		} else {
			ids = tryCLI(6*time.Second, "--list-models")
			if len(ids) > 0 {
				source = "cli:--list-models"
			}
		}
		if len(ids) == 0 {
			ids, source = extractOMPConfigModelIDs(userHome)
		}
	default:
		// Do not run blind generic CLI probes (`models` / `--list-models`) for engines
		// that do not support a known model-listing format (e.g. claude, codex, gemini, manifest).
		return catalog
	}

	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		key := strings.ToLower(id)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		label, aliases := GenerateModelAliases(id)
		catalog.Models = append(catalog.Models, DiscoveredModel{
			ID:      id,
			Label:   label,
			Aliases: aliases,
		})
		if len(catalog.Models) >= maxDiscoveredModels {
			break
		}
	}
	if len(catalog.Models) > 0 {
		catalog.Source = source
	}
	return catalog
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isVendorToken(tok string) bool {
	switch strings.ToLower(tok) {
	case "gemini", "claude", "anthropic", "openai", "google", "meta", "mistral", "deepseek", "qwen", "xai", "cohere":
		return true
	}
	return false
}

func isTierToken(tok string) bool {
	switch strings.ToLower(tok) {
	case "low", "med", "medium", "high", "xhigh", "mini", "nano", "pro", "flash", "lite", "turbo", "preview", "codex", "max", "fast":
		return true
	}
	return false
}

func formatLabelToken(tok string) string {
	switch strings.ToLower(tok) {
	case "gpt":
		return "GPT"
	case "ai":
		return "AI"
	case "api":
		return "API"
	case "xhigh":
		return "XHigh"
	case "o1", "o3", "o4":
		return tok
	}
	r, size := utf8.DecodeRuneInString(tok)
	if r == utf8.RuneError {
		return tok
	}
	return string(unicode.ToUpper(r)) + tok[size:]
}

func normalizeModelText(s string) string {
	repl := strings.NewReplacer("-", " ", "_", " ", ".", " ", "/", " ", ":", " ")
	return strings.Join(strings.Fields(strings.ToLower(repl.Replace(s))), " ")
}

// GenerateModelAliases generates a human-friendly button label (<= 24 runes) and normalized
// space-separated aliases for any discovered model ID.
func GenerateModelAliases(id string) (string, []string) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return "", nil
	}

	withoutProvider := trimmed
	if idx := strings.LastIndex(trimmed, "/"); idx >= 0 && idx+1 < len(trimmed) {
		withoutProvider = trimmed[idx+1:]
	}

	// Build display label preserving dots inside version numbers (e.g., 5.2, 5.5).
	rawParts := strings.Fields(strings.NewReplacer("-", " ", "_", " ").Replace(withoutProvider))
	// Strip leading vendor name if followed by more tokens (e.g., gemini-5-nova-high -> 5 nova high).
	labelParts := rawParts
	if len(labelParts) > 1 && isVendorToken(labelParts[0]) {
		labelParts = labelParts[1:]
	}
	// If it starts with vendor then version then family name (e.g. "5 nova high"), drop leading version for cleaner label.
	if len(labelParts) > 1 && isDigitsOnly(labelParts[0]) {
		if len(labelParts) > 2 || !isTierToken(labelParts[1]) {
			labelParts = labelParts[1:]
		}
	}
	// Join adjacent single-digit version tokens like ["opus", "5", "5", "high"] -> ["opus", "5.5", "high"].
	var merged []string
	for i := 0; i < len(labelParts); i++ {
		if isDigitsOnly(labelParts[i]) && i+1 < len(labelParts) && isDigitsOnly(labelParts[i+1]) && len(labelParts[i]) <= 2 && len(labelParts[i+1]) <= 2 {
			merged = append(merged, labelParts[i]+"."+labelParts[i+1])
			i++
			continue
		}
		merged = append(merged, labelParts[i])
	}
	for i := range merged {
		merged[i] = formatLabelToken(merged[i])
	}
	label := truncateRunes(strings.Join(merged, " "), maxModelLabelRunes)

	// Build normalized aliases.
	var aliases []string
	seen := make(map[string]struct{})
	addAlias := func(a string) {
		n := normalizeModelText(a)
		if n == "" {
			return
		}
		if _, ok := seen[n]; ok {
			return
		}
		seen[n] = struct{}{}
		aliases = append(aliases, n)
	}

	fullNorm := normalizeModelText(trimmed)
	noProvNorm := normalizeModelText(withoutProvider)
	addAlias(fullNorm)
	addAlias(noProvNorm)

	tokens := strings.Fields(noProvNorm)
	// Strip leading vendor and version tokens (e.g., gemini 5 nova high -> nova high).
	stripped := tokens
	if len(stripped) > 1 && isVendorToken(stripped[0]) {
		stripped = stripped[1:]
	}
	for len(stripped) > 1 && isDigitsOnly(stripped[0]) {
		stripped = stripped[1:]
	}
	if len(stripped) > 0 {
		addAlias(strings.Join(stripped, " "))
		// Also strip embedded numeric version tokens (e.g., opus 5 5 high -> opus high, gpt 5 2 codex -> gpt codex).
		var noVer []string
		for _, tok := range stripped {
			if !isDigitsOnly(tok) {
				noVer = append(noVer, tok)
			}
		}
		if len(noVer) > 0 {
			addAlias(strings.Join(noVer, " "))
			// Base family token (e.g., nova, opus, sonnet, gpt).
			addAlias(noVer[0])
		}
	}

	return label, aliases
}

// GetModelCatalog returns a cached ModelCatalog from kv_meta (15m TTL) or refreshes via discovery.
func GetModelCatalog(ctx context.Context, db *store.DB, engine, binPath, workDir, userHome string, forceRefresh bool) ModelCatalog {
	eng := strings.ToLower(strings.TrimSpace(engine))
	metaKey := modelCatalogMetaPrefix + eng
	var cached ModelCatalog
	hasCached := false
	if db != nil && eng != "" {
		if raw, ok, err := db.GetMeta(ctx, metaKey); err == nil && ok && strings.TrimSpace(raw) != "" {
			if json.Unmarshal([]byte(raw), &cached) == nil && len(cached.Models) > 0 {
				hasCached = true
			}
		}
	}
	if !forceRefresh && hasCached {
		age := time.Since(time.Unix(cached.FetchedAt, 0))
		if age >= 0 && age < modelCatalogTTL {
			return cached
		}
	}

	fresh := DiscoverModelsForEngine(ctx, eng, binPath, workDir, userHome)
	if len(fresh.Models) > 0 {
		if db != nil && eng != "" {
			if b, err := json.Marshal(fresh); err == nil {
				_ = db.SetMeta(ctx, metaKey, string(b))
			}
		}
		return fresh
	}
	if !forceRefresh && hasCached {
		return cached
	}
	return fresh
}

func modelTierRank(id string) int {
	toks := strings.Fields(normalizeModelText(id))
	for _, t := range toks {
		switch t {
		case "high":
			return 3
		case "medium", "med":
			return 2
		}
	}
	return 1
}

func pickBestModelMatch(matches []DiscoveredModel) DiscoveredModel {
	best := matches[0]
	bestRank := modelTierRank(best.ID)
	bestLen := len(strings.Fields(normalizeModelText(best.ID)))
	for _, m := range matches[1:] {
		r := modelTierRank(m.ID)
		l := len(strings.Fields(normalizeModelText(m.ID)))
		if r > bestRank || (r == bestRank && l < bestLen) {
			best = m
			bestRank = r
			bestLen = l
		}
	}
	return best
}

func allTokensPresent(need []string, have map[string]struct{}) bool {
	if len(need) == 0 {
		return false
	}
	for _, tok := range need {
		if _, ok := have[tok]; !ok {
			return false
		}
	}
	return true
}

// ResolveModelForEngine resolves a user model input (reset keyword, exact ID, dynamic alias,
// token subset, built-in AGY fallback, or valid raw ID) against the engine's catalog.
// Returns (resolvedID, matchedKnownOrAlias, error).
func ResolveModelForEngine(input, engine string, catalog ModelCatalog) (*string, bool, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, false, errors.New("Nama model kosong.")
	}
	norm := normalizeModelText(trimmed)
	switch norm {
	case "default", "reset", "off", "auto":
		return nil, true, nil
	}

	// 1. Exact ID match (case-insensitive).
	for _, m := range catalog.Models {
		if strings.EqualFold(m.ID, trimmed) {
			id := m.ID
			return &id, true, nil
		}
	}

	// 2. Exact alias match (prefer high > medium > first discovered).
	var exactAliasMatches []DiscoveredModel
	for _, m := range catalog.Models {
		for _, a := range m.Aliases {
			if a == norm {
				exactAliasMatches = append(exactAliasMatches, m)
				break
			}
		}
	}
	if len(exactAliasMatches) > 0 {
		best := pickBestModelMatch(exactAliasMatches)
		id := best.ID
		return &id, true, nil
	}

	// 3. Token-subset match across normalized ID + alias tokens.
	inputTokens := strings.Fields(norm)
	if len(inputTokens) > 0 {
		var subsetMatches []DiscoveredModel
		for _, m := range catalog.Models {
			tokenSet := make(map[string]struct{})
			for _, t := range strings.Fields(normalizeModelText(m.ID)) {
				tokenSet[t] = struct{}{}
			}
			for _, a := range m.Aliases {
				for _, t := range strings.Fields(a) {
					tokenSet[t] = struct{}{}
				}
			}
			if allTokensPresent(inputTokens, tokenSet) {
				subsetMatches = append(subsetMatches, m)
			}
		}
		if len(subsetMatches) > 0 {
			best := pickBestModelMatch(subsetMatches)
			id := best.ID
			return &id, true, nil
		}
	}

	// 4. Built-in AGY alias fallback.
	if strings.EqualFold(strings.TrimSpace(engine), "agy") {
		if resolved, isAlias, err := resolveModelWithMeta(trimmed); err == nil && isAlias {
			return resolved, true, nil
		}
	}

	// 5. Raw valid model ID fallback.
	if ValidModelName(trimmed) {
		return &trimmed, false, nil
	}
	return nil, false, errors.New("Nama/alias model tidak valid. Contoh: neon high, hydrogen high, carbon high, opus high, sonnet high, default, atau /model list.")
}

// FormatModelCatalogText formats discovered models and their top short aliases for Telegram.
func FormatModelCatalogText(engine string, catalog ModelCatalog) string {
	return FormatModelCatalogTextFiltered(engine, catalog, "")
}

// FormatModelCatalogTextFiltered formats discovered models (optionally filtered by keywords)
// for Telegram, capping display lines to keep messages readable.
func FormatModelCatalogTextFiltered(engine string, catalog ModelCatalog, filter string) string {
	eng := strings.TrimSpace(engine)
	if eng == "" {
		eng = catalog.Engine
	}
	if eng == "" {
		eng = "unknown"
	}
	if len(catalog.Models) == 0 {
		return fmt.Sprintf("CLI untuk engine %s tidak mempublikasikan daftar model otomatis.\nAnda tetap dapat mengetik `/model <model-id>` secara langsung atau `/model default` untuk reset.", eng)
	}
	filterTrim := strings.TrimSpace(filter)
	filterTokens := strings.Fields(strings.ToLower(filterTrim))
	matched := make([]DiscoveredModel, 0, len(catalog.Models))
	for _, m := range catalog.Models {
		if len(filterTokens) == 0 {
			matched = append(matched, m)
			continue
		}
		hay := strings.ToLower(m.ID + " " + m.Label + " " + strings.Join(m.Aliases, " "))
		ok := true
		for _, tok := range filterTokens {
			if !strings.Contains(hay, tok) {
				ok = false
				break
			}
		}
		if ok {
			matched = append(matched, m)
		}
	}
	if len(matched) == 0 {
		return fmt.Sprintf("Tidak ada model %s yang cocok dengan `%s` (dari %d model tersedia).", eng, filterTrim, len(catalog.Models))
	}
	var b strings.Builder
	src := strings.TrimSpace(catalog.Source)
	if filterTrim != "" {
		fmt.Fprintf(&b, "Model %s cocok `%s` (%d dari %d model):\n", eng, filterTrim, len(matched), len(catalog.Models))
	} else if src != "" {
		fmt.Fprintf(&b, "Model %s tersedia (%d, sumber: %s):\n", eng, len(catalog.Models), src)
	} else {
		fmt.Fprintf(&b, "Model %s tersedia (%d):\n", eng, len(catalog.Models))
	}
	const maxDisplay = 40
	limit := len(matched)
	if limit > maxDisplay {
		limit = maxDisplay
	}
	for _, m := range matched[:limit] {
		var shortAliases []string
		fullNorm := normalizeModelText(m.ID)
		for _, a := range m.Aliases {
			if a == fullNorm {
				continue
			}
			shortAliases = append(shortAliases, a)
			if len(shortAliases) >= 2 {
				break
			}
		}
		if len(shortAliases) > 0 {
			fmt.Fprintf(&b, "• %s (alias: %s)\n", m.ID, strings.Join(shortAliases, ", "))
		} else {
			fmt.Fprintf(&b, "• %s\n", m.ID)
		}
	}
	if len(matched) > maxDisplay {
		fmt.Fprintf(&b, "... dan %d model lainnya. Cari pakai: /model list <kata> (contoh: /model list sail)", len(matched)-maxDisplay)
	}
	return strings.TrimSpace(b.String())
}

// ResolveModelAlias resolves human-friendly aliases across all 20 official AGY CLI models
// (Neon, Carbon/Karbon, Hydrogen/Hidrogen, Orchestrator, Claude Opus 5.5, Claude Sonnet 5.5,
// plus raw model IDs and "default"). Returns (nil, nil) when resetting to default.
func ResolveModelAlias(input string) (*string, error) {
	resolved, _, err := resolveModelWithMeta(input)
	return resolved, err
}

// ResolveModelWithMeta resolves human-friendly aliases and also reports whether the input
// matched a built-in alias (true) vs a raw model ID (false).
func ResolveModelWithMeta(input string) (*string, bool, error) {
	return resolveModelWithMeta(input)
}

func resolveModelWithMeta(input string) (*string, bool, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, false, errors.New("Nama model kosong.")
	}
	repl := strings.NewReplacer("-", " ", "_", " ", ".", " ")
	norm := strings.Join(strings.Fields(strings.ToLower(repl.Replace(trimmed))), " ")

	set := func(m string) (*string, bool, error) { return &m, true, nil }

	switch norm {
	case "default", "reset", "off", "auto":
		return nil, true, nil

	// Gemini 4 Hydrogen (4)
	case "low", "hydrogen low", "hidrogen low", "gemini 4 hydrogen low", "g4 low":
		return set("gemini-4-hydrogen-low")
	case "medium", "med", "hydrogen medium", "hydrogen med", "hidrogen medium", "hidrogen med", "gemini 4 hydrogen medium", "g4 medium", "g4 med":
		return set("gemini-4-hydrogen-medium")
	case "high", "hydrogen", "hidrogen", "hydrogen high", "hidrogen high", "gemini 4 hydrogen high", "g4 high":
		return set("gemini-4-hydrogen-high")
	case "xhigh", "x high", "extra high", "hydrogen xhigh", "hidrogen xhigh", "hydrogen x high", "hidrogen x high", "gemini 4 hydrogen xhigh", "g4 xhigh":
		return set("gemini-4-hydrogen-xhigh")

	// Gemini 4 Neon (4)
	case "neon low", "gemini 4 neon low", "g4 neon low":
		return set("gemini-4-neon-low")
	case "neon medium", "neon med", "gemini 4 neon medium", "g4 neon med":
		return set("gemini-4-neon-medium")
	case "neon", "neon high", "gemini 4 neon high", "g4 neon high":
		return set("gemini-4-neon-high")
	case "neon xhigh", "neon x high", "gemini 4 neon xhigh", "g4 neon xhigh":
		return set("gemini-4-neon-xhigh")

	// Gemini 4 Carbon (3)
	case "carbon low", "karbon low", "gemini 4 carbon low":
		return set("gemini-4-carbon-low")
	case "carbon medium", "carbon med", "karbon medium", "karbon med", "gemini 4 carbon medium":
		return set("gemini-4-carbon-medium")
	case "carbon", "karbon", "carbon high", "karbon high", "gemini 4 carbon high":
		return set("gemini-4-carbon-high")

	// Orchestrator (3)
	case "orchestrator", "orchestrator carbon", "pro orchestrator":
		return set("gemini-pro-orchestrator")
	case "orchestrator neon", "pro orchestrator neon":
		return set("gemini-pro-orchestrator-neon")
	case "orchestrator argon", "pro orchestrator argon":
		return set("gemini-pro-orchestrator-argon")

	// Claude Opus 5.5 (3)
	case "opus low", "claude opus low", "opus 5 5 low", "claude opus 5 5 low":
		return set("claude-opus-5-5-low")
	case "opus medium", "opus med", "claude opus medium", "claude opus med", "opus 5 5 medium", "claude opus 5 5 medium":
		return set("claude-opus-5-5-medium")
	case "opus", "claude opus", "opus high", "claude opus high", "opus 5 5 high", "claude opus 5 5 high":
		return set("claude-opus-5-5-high")

	// Claude Sonnet 5.5 (3)
	case "sonnet low", "claude sonnet low", "sonnet 5 5 low", "claude sonnet 5 5 low":
		return set("claude-sonnet-5-5-low")
	case "sonnet medium", "sonnet med", "claude sonnet medium", "claude sonnet med", "sonnet 5 5 medium", "claude sonnet 5 5 medium":
		return set("claude-sonnet-5-5-medium")
	case "sonnet", "claude sonnet", "sonnet high", "claude sonnet high", "sonnet 5 5 high", "claude sonnet 5 5 high":
		return set("claude-sonnet-5-5-high")
	}

	if ValidModelName(trimmed) {
		return &trimmed, false, nil
	}
	return nil, false, errors.New("Nama/alias model tidak valid. Contoh: neon high, hydrogen high, carbon high, opus high, sonnet high, default, atau /model list.")
}

// ValidateRawModelAgainstCLI checks a non-alias model ID against live `agy models`
// when available. If `agy models` fails or returns no parseable IDs, it allows the
// regex-validated ID so offline/mocked tests remain resilient.
func ValidateRawModelAgainstCLI(ctx context.Context, agyBin, homeDir, modelID string) error {
	tctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, _, err := runCLIBounded(tctx, agyBin, homeDir, "models")
	if err != nil {
		return nil
	}
	ids := parseDiscoveredModelIDs(out)
	if len(ids) == 0 {
		return nil
	}
	for _, id := range ids {
		if id == modelID {
			return nil
		}
	}
	return errors.New("Model \"" + modelID + "\" tidak ditemukan di /model list.")
}

// ListModels runs `agy models` and returns the cleaned available model list.
func ListModels(ctx context.Context, agyBin, homeDir string) (string, error) {
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, _, err := runCLIBounded(tctx, agyBin, homeDir, "models")
	if err != nil {
		return "", errors.New("Gagal mengambil daftar model AGY.")
	}
	ids := parseDiscoveredModelIDs(out)
	if len(ids) == 0 {
		return "Daftar model kosong.", nil
	}
	return "Model AGY tersedia:\n" + strings.Join(ids, "\n"), nil
}
