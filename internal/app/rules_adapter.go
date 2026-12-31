package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/mcpserver"
	"github.com/lustresense/telesense/internal/telegram"
)

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// appRuleManager adapts core locked rules to mcpserver.RuleManager.
type appRuleManager struct {
	homeDir string
}

func (m *appRuleManager) ListRules(_ context.Context) ([]mcpserver.RuleEntry, error) {
	rules, err := core.LoadRules(m.homeDir)
	if err != nil {
		return nil, err
	}
	entries := make([]mcpserver.RuleEntry, 0, len(rules))
	for _, r := range rules {
		label := r.Rule
		if r.Scope != "" {
			label = fmt.Sprintf("[%s] %s", r.Scope, r.Rule)
		}
		entries = append(entries, mcpserver.RuleEntry{
			Kind:    r.Kind,
			Name:    r.ID,
			Content: label,
		})
	}
	return entries, nil
}

func safeRuleID(rule string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(rule)) {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 16 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "rule"
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(rule)))
	return "mcp-" + slug + "-" + hex.EncodeToString(sum[:4])
}

func (m *appRuleManager) PinRule(_ context.Context, rule string) error {
	trimmed := strings.TrimSpace(rule)
	if trimmed == "" {
		return fmt.Errorf("rule content is required")
	}
	id := safeRuleID(trimmed)
	_, err := core.PinRule(m.homeDir, core.LockedRule{
		ID:       id,
		Kind:     "rule",
		Scope:    core.ScopeResponseOnly,
		Exclude:  []string{"code_only", "file_write"},
		PinnedBy: "mcp_approved",
		Rule:     trimmed,
	})
	return err
}

func (m *appRuleManager) PinSkill(_ context.Context, name, _ string) error {
	_, err := core.PinSkill(m.homeDir, name, core.ScopeResponseOnly, []string{"code_only", "file_write"}, "style", "pointer", "mcp_approved")
	return err
}

func (m *appRuleManager) UnpinRule(_ context.Context, rule string) error {
	_, err := core.UnpinRule(m.homeDir, strings.TrimSpace(rule))
	return err
}

func (m *appRuleManager) ListSkills(_ context.Context, category string) ([]core.SkillIndexEntry, error) {
	return core.ListSkillsCatalog(m.homeDir, category)
}

func (m *appRuleManager) ViewSkill(_ context.Context, name, filePath string) (*core.SkillViewResult, error) {
	return core.ViewSkill(m.homeDir, name, filePath)
}

func (m *appRuleManager) ManageSkill(_ context.Context, op core.SkillManageOp) (*core.SkillManageResult, error) {
	return core.ManageSkill(m.homeDir, op)
}

var (
	_ mcpserver.RuleManager  = (*appRuleManager)(nil)
	_ mcpserver.SkillManager = (*appRuleManager)(nil)
)

func (a *App) buildMemorySummary() string {
	var b strings.Builder
	b.WriteString("Active Prompt Memory:\n")
	for _, f := range []struct {
		label string
		rel   string
		max   int
	}{
		{"SOUL.md", "SOUL.md", 4096},
		{"memories/MEMORY.md", filepath.Join("memories", "MEMORY.md"), 2200},
		{"memories/USER.md", filepath.Join("memories", "USER.md"), 1375},
	} {
		data, err := os.ReadFile(filepath.Join(a.cfg.HomeDir, f.rel))
		if err != nil {
			fmt.Fprintf(&b, "- %s: (missing)\n", f.label)
			continue
		}
		fmt.Fprintf(&b, "- %s: %d / %d B\n", f.label, len(data), f.max)
	}
	b.WriteString("\nProject Notes Index (on-demand via MCP):\n")
	idx, err := a.Notes.ReadIndex()
	if err != nil {
		b.WriteString("(unable to read index)")
	} else if strings.TrimSpace(idx) == "" {
		b.WriteString("(empty)")
	} else {
		b.WriteString(strings.TrimSpace(idx))
	}
	return strings.TrimSpace(b.String())
}

func (a *App) buildRulesMenu(ctx context.Context, key telegram.TopicKey) (string, telegram.InlineKeyboardMarkup) {
	rules, err := core.LoadRules(a.cfg.HomeDir)
	if err != nil {
		return fmt.Sprintf("Failed to load rules: %v", err), BuildDashboardMarkup(false)
	}
	_, workDir := a.resolveTopicWorkDir(ctx, key, "")
	if workDir == "" {
		workDir = a.cfg.WorkDir
	}
	block, warns := core.RenderLockedRulesBlock(a.cfg.HomeDir, rules)
	res, _ := core.AssembleContextWithMeta(core.ContextConfig{
		HomeDir:          a.cfg.HomeDir,
		WorkDir:          workDir,
		LockedRulesBlock: block,
		SkillsIndex:      strings.Join(core.ListSkillsIndex(a.cfg.HomeDir), ", "),
	})
	var b strings.Builder
	if len(rules) == 0 {
		b.WriteString("No locked rules yet.\n\nUse:\n/rule pin <id> <scope> <rule text>\n/skill pin <name> [scope]\n/rule unpin <id>")
	} else {
		for _, r := range rules {
			fmt.Fprintf(&b, "- %s [%s | %s]", r.ID, r.Kind, r.Scope)
			if len(r.Exclude) > 0 {
				fmt.Fprintf(&b, " (exclude: %s)", strings.Join(r.Exclude, ", "))
			}
			b.WriteByte('\n')
			if strings.TrimSpace(r.Rule) != "" {
				fmt.Fprintf(&b, "  %s\n", strings.TrimSpace(r.Rule))
			}
		}
	}
	if len(warns) > 0 {
		b.WriteString("\nWarnings:\n")
		for _, w := range warns {
			fmt.Fprintf(&b, "- %s\n", w)
		}
	}
	return BuildRulesView(strings.TrimSpace(b.String()), res.PrefixHash, len(block), core.MaxLockedRulesBytes)
}

func (a *App) handleRuleCommand(ctx context.Context, key telegram.TopicKey, args string) (telegram.CommandResponse, error) {
	trimmed := strings.TrimSpace(args)
	if trimmed == "" || strings.EqualFold(trimmed, "list") {
		text, markup := a.buildRulesMenu(ctx, key)
		return telegram.CommandResponse{Text: text, ReplyMarkup: &markup, Handled: true}, nil
	}
	parts := strings.Fields(trimmed)
	sub := strings.ToLower(parts[0])
	switch sub {
	case "unpin", "rm", "del":
		if len(parts) < 2 {
			return telegram.CommandResponse{Handled: true}, fmt.Errorf("usage: /rule unpin <id>")
		}
		removed, err := core.UnpinRule(a.cfg.HomeDir, parts[1])
		if err != nil {
			return telegram.CommandResponse{Handled: true}, err
		}
		if !removed {
			return telegram.CommandResponse{Text: fmt.Sprintf("Rule `%s` not found.", parts[1]), Handled: true}, nil
		}
		return telegram.CommandResponse{Text: fmt.Sprintf("Unpinned rule `%s`. Prefix cache will refresh on next turn.", parts[1]), Handled: true}, nil

	case "reload":
		if sessID, ok := a.topicSessionID(key); ok && sessID != "" {
			_ = a.Daemon.DB.SetMeta(ctx, "session_prefix_hash:"+sessID, "")
			a.clearFrozenMemories(ctx, sessID)
		}
		text, markup := a.buildRulesMenu(ctx, key)
		return telegram.CommandResponse{Text: "Reloaded rules.\n\n" + text, ReplyMarkup: &markup, Handled: true}, nil

	case "pin":
		if len(parts) < 4 {
			return telegram.CommandResponse{Handled: true}, fmt.Errorf("usage: /rule pin <id> <scope> <rule text>\nscopes: response_only, code_only, file_write, tool_use, always")
		}
		id := parts[1]
		scope := core.RuleScope(strings.ToLower(parts[2]))
		ruleText := strings.TrimSpace(strings.TrimPrefix(trimmed, parts[0]))
		ruleText = strings.TrimSpace(strings.TrimPrefix(ruleText, parts[1]))
		ruleText = strings.TrimSpace(strings.TrimPrefix(ruleText, parts[2]))
		var excl []string
		if scope == core.ScopeResponseOnly {
			excl = []string{"code_only", "file_write"}
		}
		warns, err := core.PinRule(a.cfg.HomeDir, core.LockedRule{
			ID:       id,
			Kind:     "rule",
			Scope:    scope,
			Exclude:  excl,
			PinnedBy: "telegram_cmd",
			Rule:     ruleText,
		})
		if err != nil {
			return telegram.CommandResponse{Handled: true}, err
		}
		msg := fmt.Sprintf("Locked rule `%s` (scope: `%s`).", id, scope)
		if len(warns) > 0 {
			msg += "\nWarnings:\n- " + strings.Join(warns, "\n- ")
		}
		return telegram.CommandResponse{Text: msg, Handled: true}, nil

	default:
		return telegram.CommandResponse{Handled: true}, fmt.Errorf("usage: /rule [list|pin <id> <scope> <text>|unpin <id>|reload]")
	}
}

func (a *App) handleSkillCommand(ctx context.Context, key telegram.TopicKey, args string) (telegram.CommandResponse, error) {
	trimmed := strings.TrimSpace(args)
	if trimmed == "" || strings.EqualFold(trimmed, "list") {
		msg, err := a.HandleCommand(ctx, key, "skills", "")
		if err != nil {
			return telegram.CommandResponse{Handled: true}, err
		}
		return telegram.CommandResponse{Text: msg, Handled: true}, nil
	}
	parts := strings.Fields(trimmed)
	if len(parts) < 2 || strings.ToLower(parts[0]) != "pin" {
		return telegram.CommandResponse{Handled: true}, fmt.Errorf("usage: /skill [list|pin <name> [scope]]")
	}
	name := parts[1]
	scope := core.ScopeResponseOnly
	if len(parts) >= 3 {
		scope = core.RuleScope(strings.ToLower(parts[2]))
	}
	var excl []string
	if scope == core.ScopeResponseOnly {
		excl = []string{"code_only", "file_write"}
	}
	warns, err := core.PinSkill(a.cfg.HomeDir, name, scope, excl, "style", "pointer", "telegram_cmd")
	if err != nil {
		return telegram.CommandResponse{Handled: true}, err
	}
	msg := fmt.Sprintf("Pinned skill `%s` (scope: `%s`, sha256 locked).", name, scope)
	if len(warns) > 0 {
		msg += "\nWarnings:\n- " + strings.Join(warns, "\n- ")
	}
	return telegram.CommandResponse{Text: msg, Handled: true}, nil
}

func (a *App) topicSessionID(key telegram.TopicKey) (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	id, ok := a.topicSessions[key]
	return id, ok
}
