package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxLockedRulesBytes is the hard budget for the rendered L0 locked rules block.
	MaxLockedRulesBytes = 4096
	// MaxSingleRuleBytes is the hard limit for a single rule body.
	MaxSingleRuleBytes = 512
	// MaxInlineSkillBytes is the hard limit for an inlined skill body.
	MaxInlineSkillBytes = 1024

	rulesFileName = "RULES.md"
)

// RuleScope defines where a locked rule applies.
type RuleScope string

const (
	ScopeResponseOnly RuleScope = "response_only"
	ScopeCodeOnly     RuleScope = "code_only"
	ScopeFileWrite    RuleScope = "file_write"
	ScopeToolUse      RuleScope = "tool_use"
	ScopeAlways       RuleScope = "always"
)

// LockedRule represents a single pinned rule or skill in ~/.telesense/RULES.md.
type LockedRule struct {
	ID            string    `json:"id"`
	Kind          string    `json:"kind"` // "rule" | "skill"
	Source        string    `json:"source,omitempty"`
	SHA256        string    `json:"sha256,omitempty"`
	Mode          string    `json:"mode,omitempty"` // "pointer" | "inline"
	Scope         RuleScope `json:"scope,omitempty"`
	Exclude       []string  `json:"exclude,omitempty"`
	ConflictGroup string    `json:"conflict_group,omitempty"`
	Priority      int       `json:"priority,omitempty"`
	PinnedAt      string    `json:"pinned_at,omitempty"`
	PinnedBy      string    `json:"pinned_by,omitempty"`
	Rule          string    `json:"rule,omitempty"`
}

func isValidRuleScope(s RuleScope) bool {
	switch s {
	case ScopeResponseOnly, ScopeCodeOnly, ScopeFileWrite, ScopeToolUse, ScopeAlways:
		return true
	default:
		return false
	}
}

func scopePrecedence(s RuleScope) int {
	switch s {
	case ScopeCodeOnly, ScopeFileWrite, ScopeToolUse:
		return 3
	case ScopeResponseOnly:
		return 2
	case ScopeAlways:
		return 1
	default:
		return 0
	}
}

func sortLockedRules(rules []LockedRule) {
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority > rules[j].Priority
		}
		pi, pj := scopePrecedence(rules[i].Scope), scopePrecedence(rules[j].Scope)
		if pi != pj {
			return pi > pj
		}
		return rules[i].ID < rules[j].ID
	})
}

var (
	rulesLocksMu sync.Mutex
	rulesLocks   = make(map[string]*sync.Mutex)
)

func rulesLock(homeDir string) *sync.Mutex {
	key := filepath.Clean(homeDir)
	rulesLocksMu.Lock()
	defer rulesLocksMu.Unlock()
	mu, ok := rulesLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		rulesLocks[key] = mu
	}
	return mu
}

func rulesPath(homeDir string) string {
	return filepath.Join(homeDir, rulesFileName)
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("symlink rejected: %s", path)
	}
	return nil
}

func validateNoSymlinkPath(root, relSlash string) (string, error) {
	if root == "" {
		return "", errors.New("empty root directory")
	}
	if strings.Contains(relSlash, "\\") || strings.HasPrefix(relSlash, "/") {
		return "", fmt.Errorf("invalid path: %s", relSlash)
	}
	clean := filepath.ToSlash(filepath.Clean(relSlash))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains("/"+clean+"/", "/../") {
		return "", fmt.Errorf("path traversal rejected: %s", relSlash)
	}
	if err := rejectSymlink(root); err != nil {
		return "", err
	}
	cur := root
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." {
			continue
		}
		if strings.HasPrefix(part, ".") {
			return "", fmt.Errorf("hidden path segment rejected: %s", relSlash)
		}
		cur = filepath.Join(cur, part)
		if err := rejectSymlink(cur); err != nil {
			return "", err
		}
	}
	return cur, nil
}

// LoadRules loads locked rules from <homeDir>/RULES.md.
// Missing RULES.md returns nil, nil. Symlinks and non-regular files are rejected.
func LoadRules(homeDir string) ([]LockedRule, error) {
	if strings.TrimSpace(homeDir) == "" {
		return nil, nil
	}
	p := rulesPath(homeDir)
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat RULES.md: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink rejected: %s", p)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular RULES.md: %s", p)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read RULES.md: %w", err)
	}
	return parseRulesMarkdown(normalizeText(string(raw)))
}

func parseRulesMarkdown(content string) ([]LockedRule, error) {
	var rules []LockedRule
	var cur *LockedRule

	flush := func() {
		if cur != nil && cur.ID != "" {
			rules = append(rules, *cur)
		}
		cur = nil
	}

	lines := strings.Split(content, "\n")
	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "- id:") {
			flush()
			val := unquoteRuleValue(strings.TrimSpace(strings.TrimPrefix(trimmed, "- id:")))
			cur = &LockedRule{ID: val}
			continue
		}
		if cur == nil {
			continue
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = unquoteRuleValue(strings.TrimSpace(val))
		switch key {
		case "kind":
			cur.Kind = val
		case "source":
			cur.Source = val
		case "sha256":
			cur.SHA256 = val
		case "mode":
			cur.Mode = val
		case "scope":
			cur.Scope = RuleScope(val)
		case "exclude":
			if val != "" {
				parts := strings.Split(val, ",")
				cur.Exclude = make([]string, 0, len(parts))
				for _, part := range parts {
					if t := strings.TrimSpace(part); t != "" {
						cur.Exclude = append(cur.Exclude, t)
					}
				}
			}
		case "conflict_group":
			cur.ConflictGroup = val
		case "priority":
			if n, err := strconv.Atoi(val); err == nil {
				cur.Priority = n
			}
		case "pinned_at":
			cur.PinnedAt = val
		case "pinned_by":
			cur.PinnedBy = val
		case "rule":
			cur.Rule = val
		}
	}
	flush()
	return rules, nil
}

func quoteRuleValue(s string) string {
	return strconv.Quote(s)
}

func unquoteRuleValue(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
	}
	return s
}

func marshalRulesMarkdown(rules []LockedRule) string {
	sorted := make([]LockedRule, len(rules))
	copy(sorted, rules)
	sortLockedRules(sorted)

	var b strings.Builder
	b.WriteString("# TeleSense Locked Rules\n")
	for _, r := range sorted {
		b.WriteByte('\n')
		fmt.Fprintf(&b, "- id: %s\n", quoteRuleValue(r.ID))
		fmt.Fprintf(&b, "  kind: %s\n", quoteRuleValue(r.Kind))
		if r.Source != "" {
			fmt.Fprintf(&b, "  source: %s\n", quoteRuleValue(r.Source))
		}
		if r.SHA256 != "" {
			fmt.Fprintf(&b, "  sha256: %s\n", quoteRuleValue(r.SHA256))
		}
		if r.Mode != "" {
			fmt.Fprintf(&b, "  mode: %s\n", quoteRuleValue(r.Mode))
		}
		if r.Scope != "" {
			fmt.Fprintf(&b, "  scope: %s\n", quoteRuleValue(string(r.Scope)))
		}
		if len(r.Exclude) > 0 {
			fmt.Fprintf(&b, "  exclude: %s\n", quoteRuleValue(strings.Join(r.Exclude, ", ")))
		}
		if r.ConflictGroup != "" {
			fmt.Fprintf(&b, "  conflict_group: %s\n", quoteRuleValue(r.ConflictGroup))
		}
		if r.Priority != 0 {
			fmt.Fprintf(&b, "  priority: %d\n", r.Priority)
		}
		if r.PinnedAt != "" {
			fmt.Fprintf(&b, "  pinned_at: %s\n", quoteRuleValue(r.PinnedAt))
		}
		if r.PinnedBy != "" {
			fmt.Fprintf(&b, "  pinned_by: %s\n", quoteRuleValue(r.PinnedBy))
		}
		if r.Rule != "" {
			fmt.Fprintf(&b, "  rule: %s\n", quoteRuleValue(r.Rule))
		}
	}
	return b.String()
}

// SaveRulesAtomic writes rules to <homeDir>/RULES.md atomically (temp + 0600 + Sync + Rename).
// Symlinks are rejected via os.Lstat.
func SaveRulesAtomic(homeDir string, rules []LockedRule) error {
	if strings.TrimSpace(homeDir) == "" {
		return errors.New("empty home directory")
	}
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return fmt.Errorf("create home dir: %w", err)
	}
	target := rulesPath(homeDir)
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink rejected: %s", target)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular RULES.md: %s", target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat RULES.md: %w", err)
	}

	data := []byte(marshalRulesMarkdown(rules))
	tmp, err := os.CreateTemp(homeDir, ".RULES.md.tmp.*")
	if err != nil {
		return fmt.Errorf("create temp RULES.md: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp RULES.md: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp RULES.md: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp RULES.md: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp RULES.md: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename RULES.md: %w", err)
	}
	cleanup = false
	return nil
}

// PinRule adds or updates a locked rule in <homeDir>/RULES.md.
// Returns conflict warnings when rules share a conflict_group or scope.
// Hard-fails if the single rule or rendered block exceeds the byte budget (no silent truncate).
func PinRule(homeDir string, r LockedRule) ([]string, error) {
	mu := rulesLock(homeDir)
	mu.Lock()
	defer mu.Unlock()
	return pinRuleLocked(homeDir, r)
}

func pinRuleLocked(homeDir string, r LockedRule) ([]string, error) {
	r.ID = strings.TrimSpace(r.ID)
	if r.ID == "" {
		return nil, errors.New("rule id is required")
	}
	if r.Kind == "" {
		r.Kind = "rule"
	}
	if r.Kind != "rule" && r.Kind != "skill" {
		return nil, fmt.Errorf("invalid rule kind %q (must be rule or skill)", r.Kind)
	}
	if r.Scope == "" {
		if r.Kind == "skill" {
			r.Scope = ScopeResponseOnly
		} else {
			r.Scope = ScopeAlways
		}
	}
	if !isValidRuleScope(r.Scope) {
		return nil, fmt.Errorf("invalid rule scope %q", r.Scope)
	}
	r.Rule = normalizeText(strings.TrimSpace(r.Rule))
	if r.Kind == "rule" && len(r.Rule) > MaxSingleRuleBytes {
		return nil, fmt.Errorf("single rule %q exceeds %d bytes (%d bytes)", r.ID, MaxSingleRuleBytes, len(r.Rule))
	}
	if r.Kind == "skill" && r.Mode == "" {
		r.Mode = "pointer"
	}
	if r.Kind == "skill" && r.Mode != "pointer" && r.Mode != "inline" {
		return nil, fmt.Errorf("invalid skill pin mode %q (must be pointer or inline)", r.Mode)
	}
	if r.PinnedAt == "" {
		r.PinnedAt = time.Now().UTC().Format(time.RFC3339)
	}

	existing, err := LoadRules(homeDir)
	if err != nil {
		return nil, err
	}

	updated := make([]LockedRule, 0, len(existing)+1)
	replaced := false
	for _, ex := range existing {
		if ex.ID == r.ID {
			updated = append(updated, r)
			replaced = true
		} else {
			updated = append(updated, ex)
		}
	}
	if !replaced {
		updated = append(updated, r)
	}

	block, warnings := RenderLockedRulesBlock(homeDir, updated)
	if len(block) > MaxLockedRulesBytes {
		return nil, fmt.Errorf("locked rules exceed budget: %d > %d bytes", len(block), MaxLockedRulesBytes)
	}

	if err := SaveRulesAtomic(homeDir, updated); err != nil {
		return nil, err
	}
	return warnings, nil
}

// PinSkill pins skills/<skillName>/SKILL.md with its SHA-256 hash.
// Rejects path traversal and symlinks.
func PinSkill(homeDir, skillName string, scope RuleScope, exclude []string, conflictGroup, mode, pinnedBy string) ([]string, error) {
	skillName = strings.TrimSpace(skillName)
	if skillName == "" {
		return nil, errors.New("skill name is required")
	}
	if strings.Contains(skillName, "\\") || strings.HasPrefix(skillName, "/") {
		return nil, fmt.Errorf("invalid skill name: %s", skillName)
	}
	cleanName := filepath.ToSlash(filepath.Clean(skillName))
	if cleanName == "." || cleanName == ".." || strings.HasPrefix(cleanName, "../") || strings.Contains("/"+cleanName+"/", "/../") {
		return nil, fmt.Errorf("path traversal rejected: %s", skillName)
	}

	mu := rulesLock(homeDir)
	mu.Lock()
	defer mu.Unlock()

	relSlash := "skills/" + cleanName + "/SKILL.md"
	fullPath, err := validateNoSymlinkPath(homeDir, relSlash)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(fullPath)
	if err != nil {
		return nil, fmt.Errorf("stat skill %s: %w", cleanName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("skill file must be a regular non-symlink file: %s", relSlash)
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("read skill %s: %w", cleanName, err)
	}
	if mode == "" {
		mode = "pointer"
	}
	if mode != "pointer" && mode != "inline" {
		return nil, fmt.Errorf("invalid skill pin mode %q", mode)
	}
	if mode == "inline" && len(raw) > MaxInlineSkillBytes {
		return nil, fmt.Errorf("inline skill %q exceeds %d bytes (%d bytes)", cleanName, MaxInlineSkillBytes, len(raw))
	}
	if scope == "" {
		scope = ScopeResponseOnly
	}
	sum := sha256.Sum256(raw)
	r := LockedRule{
		ID:            "skill:" + cleanName,
		Kind:          "skill",
		Source:        relSlash,
		SHA256:        hex.EncodeToString(sum[:]),
		Mode:          mode,
		Scope:         scope,
		Exclude:       exclude,
		ConflictGroup: conflictGroup,
		PinnedAt:      time.Now().UTC().Format(time.RFC3339),
		PinnedBy:      pinnedBy,
	}
	return pinRuleLocked(homeDir, r)
}

// UnpinRule removes the rule with the given id from <homeDir>/RULES.md.
// Returns (true, nil) if removed, (false, nil) if not found.
func UnpinRule(homeDir, id string) (bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return false, nil
	}
	mu := rulesLock(homeDir)
	mu.Lock()
	defer mu.Unlock()
	existing, err := LoadRules(homeDir)
	if err != nil {
		return false, err
	}
	kept := make([]LockedRule, 0, len(existing))
	found := false
	for _, r := range existing {
		if r.ID == id {
			found = true
			continue
		}
		kept = append(kept, r)
	}
	if !found {
		return false, nil
	}
	if err := SaveRulesAtomic(homeDir, kept); err != nil {
		return false, err
	}
	return true, nil
}

// RenderLockedRulesBlock renders L0 deterministically without pinned_at timestamps.
// Rules are sorted by priority desc, scope precedence desc, then id asc.
// Pinned skills verify SHA-256 on disk and emit [PIN HASH MISMATCH: <id>] on drift.
func RenderLockedRulesBlock(homeDir string, rules []LockedRule) (string, []string) {
	if len(rules) == 0 {
		return "", nil
	}
	sorted := make([]LockedRule, len(rules))
	copy(sorted, rules)
	sortLockedRules(sorted)

	var warnings []string
	groupOwners := make(map[string]LockedRule)
	scopeOwners := make(map[RuleScope]LockedRule)

	for _, r := range sorted {
		if r.ConflictGroup != "" {
			if prev, exists := groupOwners[r.ConflictGroup]; exists {
				warnings = append(warnings, fmt.Sprintf("conflict_group %q: %s (priority %d, scope %s) overrides %s (priority %d, scope %s)",
					r.ConflictGroup, prev.ID, prev.Priority, prev.Scope, r.ID, r.Priority, r.Scope))
			} else {
				groupOwners[r.ConflictGroup] = r
			}
		}
		if r.Scope != "" {
			if prev, exists := scopeOwners[r.Scope]; exists {
				warnings = append(warnings, fmt.Sprintf("same scope %q: %s (priority %d) takes precedence over %s (priority %d)",
					r.Scope, prev.ID, prev.Priority, r.ID, r.Priority))
			} else {
				scopeOwners[r.Scope] = r
			}
		}
	}

	var b strings.Builder
	b.WriteString("## Locked Rules (L0)\n")
	for _, r := range sorted {
		meta := fmt.Sprintf("[id=%s, scope=%s", r.ID, r.Scope)
		if r.Priority != 0 {
			meta += fmt.Sprintf(", priority=%d", r.Priority)
		}
		if r.ConflictGroup != "" {
			meta += fmt.Sprintf(", conflict_group=%s", r.ConflictGroup)
		}
		if len(r.Exclude) > 0 {
			meta += fmt.Sprintf(", exclude=%s", strings.Join(r.Exclude, ","))
		}
		meta += "]"

		if r.Kind == "skill" {
			actualHash, raw, err := readPinnedSkill(homeDir, r.Source)
			if err != nil || (r.SHA256 != "" && !strings.EqualFold(actualHash, r.SHA256)) {
				w := fmt.Sprintf("[PIN HASH MISMATCH: %s]", r.ID)
				warnings = append(warnings, w)
				fmt.Fprintf(&b, "- %s %s %s\n", meta, r.Source, w)
				continue
			}
			if r.Mode == "inline" {
				if len(raw) > MaxInlineSkillBytes {
					w := fmt.Sprintf("[PIN INLINE EXCEEDS BUDGET: %s]", r.ID)
					warnings = append(warnings, w)
					fmt.Fprintf(&b, "- %s %s %s\n", meta, r.Source, w)
					continue
				}
				body := normalizeText(string(raw))
				if hits := ScanForThreats(body, ScopeContext); len(hits) > 0 {
					w := fmt.Sprintf("[PIN BLOCKED: %s (%s)]", r.ID, strings.Join(hits, ", "))
					warnings = append(warnings, w)
					fmt.Fprintf(&b, "- %s %s %s\n", meta, r.Source, w)
					continue
				}
				fmt.Fprintf(&b, "- %s skill=%s\n%s\n", meta, r.Source, strings.TrimRight(body, "\n"))
				continue
			}
			fmt.Fprintf(&b, "- %s load skill %s (sha256=%s)\n", meta, r.Source, r.SHA256)
			continue
		}

		fmt.Fprintf(&b, "- %s %s\n", meta, r.Rule)
	}
	return b.String(), warnings
}

func readPinnedSkill(homeDir, source string) (string, []byte, error) {
	if strings.TrimSpace(homeDir) == "" || strings.TrimSpace(source) == "" {
		return "", nil, errors.New("missing homeDir or source")
	}
	fullPath, err := validateNoSymlinkPath(homeDir, source)
	if err != nil {
		return "", nil, err
	}
	info, err := os.Lstat(fullPath)
	if err != nil {
		return "", nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("non-regular skill file: %s", source)
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = f.Close() }()
	// Cap read slightly above MaxInlineSkillBytes to bound memory while still detecting hash mismatch.
	const maxRead = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxRead))
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), raw, nil
}

// ListSkillsIndex recursively walks <homeDir>/skills for SKILL.md files,
// skipping hidden directories (starting with '.'), and returns sorted slash-separated names.
func ListSkillsIndex(homeDir string) []string {
	if strings.TrimSpace(homeDir) == "" {
		return nil
	}
	skillsDir := filepath.Join(homeDir, "skills")
	info, err := os.Stat(skillsDir)
	if err != nil || !info.IsDir() {
		return nil
	}
	var items []string
	_ = filepath.WalkDir(skillsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != skillsDir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "SKILL.md" {
			return nil
		}
		rel, err := filepath.Rel(skillsDir, filepath.Dir(path))
		if err != nil || rel == "." {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		for _, part := range strings.Split(slashRel, "/") {
			if strings.HasPrefix(part, ".") {
				return nil
			}
		}
		items = append(items, slashRel)
		return nil
	})
	sort.Strings(items)
	return items
}
