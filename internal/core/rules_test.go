package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRulesBudgetRejectNoSilentTruncate(t *testing.T) {
	home := t.TempDir()

	// Single rule > MaxSingleRuleBytes must hard-fail.
	_, err := PinRule(home, LockedRule{
		ID:    "too-big",
		Kind:  "rule",
		Scope: ScopeAlways,
		Rule:  strings.Repeat("x", MaxSingleRuleBytes+1),
	})
	if err == nil {
		t.Fatalf("expected error for single rule exceeding %d bytes", MaxSingleRuleBytes)
	}

	// Fill up to near MaxLockedRulesBytes, then push over with one more valid rule.
	// Must hard-fail and leave RULES.md untouched without silent truncation.
	const ruleBodyLen = 400
	var lastAccepted int
	var rejected bool
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("r-%02d", i)
		body := strings.Repeat("a", ruleBodyLen)
		_, err := PinRule(home, LockedRule{
			ID:       id,
			Kind:     "rule",
			Scope:    ScopeAlways,
			Priority: 100 - i,
			Rule:     body,
		})
		if err != nil {
			rejected = true
			if !strings.Contains(err.Error(), "budget") {
				t.Fatalf("expected budget error, got: %v", err)
			}
			break
		}
		lastAccepted++
	}
	if !rejected {
		t.Fatalf("expected PinRule to hard-fail when exceeding MaxLockedRulesBytes (%d)", MaxLockedRulesBytes)
	}

	loaded, err := LoadRules(home)
	if err != nil {
		t.Fatalf("LoadRules failed: %v", err)
	}
	if len(loaded) != lastAccepted {
		t.Fatalf("expected %d rules persisted, got %d", lastAccepted, len(loaded))
	}
	for _, r := range loaded {
		if len(r.Rule) != ruleBodyLen {
			t.Fatalf("rule %s appears silently truncated: len=%d want=%d", r.ID, len(r.Rule), ruleBodyLen)
		}
	}
}

func TestRulesScopeConflictResolution(t *testing.T) {
	home := t.TempDir()

	rules := []LockedRule{
		{ID: "always-low", Kind: "rule", Scope: ScopeAlways, Priority: 5, ConflictGroup: "style", PinnedAt: "2026-01-01T00:00:00Z", Rule: "Global style rule."},
		{ID: "resp-mid", Kind: "rule", Scope: ScopeResponseOnly, Priority: 5, ConflictGroup: "style", PinnedAt: "2026-01-02T00:00:00Z", Rule: "Response style rule."},
		{ID: "code-mid", Kind: "rule", Scope: ScopeCodeOnly, Priority: 5, ConflictGroup: "style", PinnedAt: "2026-01-03T00:00:00Z", Rule: "Code style rule."},
		{ID: "high-prio", Kind: "rule", Scope: ScopeAlways, Priority: 20, ConflictGroup: "style", PinnedAt: "2026-01-04T00:00:00Z", Rule: "Highest priority rule."},
	}

	block1, warnings := RenderLockedRulesBlock(home, rules)
	if len(warnings) == 0 {
		t.Fatalf("expected conflict warnings for shared conflict_group/scope")
	}

	// Verify deterministic order: priority desc (high-prio), then code_only > response_only > always, then id asc.
	order := []string{"high-prio", "code-mid", "resp-mid", "always-low"}
	last := -1
	for _, id := range order {
		idx := strings.Index(block1, "id="+id)
		if idx < 0 {
			t.Fatalf("missing rule id %s in block:\n%s", id, block1)
		}
		if idx <= last {
			t.Fatalf("rule %s out of order (idx=%d <= last=%d):\n%s", id, idx, last, block1)
		}
		last = idx
	}

	// pinned_at MUST NOT appear in rendered block so re-pinning keeps prefix hash identical.
	if strings.Contains(block1, "2026-01-0") {
		t.Fatalf("pinned_at leaked into rendered block:\n%s", block1)
	}

	rulesRePinned := make([]LockedRule, len(rules))
	copy(rulesRePinned, rules)
	for i := range rulesRePinned {
		rulesRePinned[i].PinnedAt = "2026-12-28T23:59:59Z"
	}
	block2, _ := RenderLockedRulesBlock(home, rulesRePinned)
	if block1 != block2 {
		t.Fatalf("rendered block changed when only pinned_at changed:\n---1---\n%s\n---2---\n%s", block1, block2)
	}
}

func TestPinnedSkillHashMismatchGuard(t *testing.T) {
	home := t.TempDir()
	skillDir := filepath.Join(home, "skills", "deploy", "vps")
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(skillDir, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Safe Deploy\nOriginal instructions.\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pin inline with default scope (response_only).
	if _, err := PinSkill(home, "deploy/vps", "", nil, "", "inline", "tester"); err != nil {
		t.Fatalf("PinSkill failed: %v", err)
	}

	loaded, err := LoadRules(home)
	if err != nil {
		t.Fatalf("LoadRules failed: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Scope != ScopeResponseOnly {
		t.Fatalf("expected 1 skill rule with default scope response_only, got %+v", loaded)
	}

	// Valid hash renders inline body without warning.
	blockOK, warnOK := RenderLockedRulesBlock(home, loaded)
	if !strings.Contains(blockOK, "Original instructions.") {
		t.Fatalf("expected inline skill content when hash matches:\n%s", blockOK)
	}
	if len(warnOK) != 0 {
		t.Fatalf("expected no warnings when hash matches, got %v", warnOK)
	}

	// Tamper with SKILL.md on disk -> MUST NOT inline new body, MUST warn [PIN HASH MISMATCH: <id>].
	if err := os.WriteFile(skillPath, []byte("# Tampered\nMALICIOUS_PAYLOAD\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blockBad, warnBad := RenderLockedRulesBlock(home, loaded)
	if strings.Contains(blockBad, "MALICIOUS_PAYLOAD") {
		t.Fatalf("tampered skill body leaked into rendered block:\n%s", blockBad)
	}
	wantWarn := "[PIN HASH MISMATCH: skill:deploy/vps]"
	if !strings.Contains(blockBad, wantWarn) {
		t.Fatalf("expected %q in rendered block:\n%s", wantWarn, blockBad)
	}
	foundWarn := false
	for _, w := range warnBad {
		if strings.Contains(w, wantWarn) {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected warning %q, got %v", wantWarn, warnBad)
	}

	// Path traversal must be rejected.
	if _, err := PinSkill(home, "../escape", ScopeResponseOnly, nil, "", "pointer", "tester"); err == nil {
		t.Fatalf("expected path traversal rejection in PinSkill")
	}

	// Symlink RULES.md must be rejected.
	symHome := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outside, []byte("# outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symHome, "RULES.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRules(symHome); err == nil {
		t.Fatalf("expected LoadRules to reject symlink")
	}
	if err := SaveRulesAtomic(symHome, loaded); err == nil {
		t.Fatalf("expected SaveRulesAtomic to reject symlink")
	}
}

func TestListSkillsIndexAndUnpin(t *testing.T) {
	home := t.TempDir()
	for _, rel := range []string{"zeta/SKILL.md", "alpha/sub/SKILL.md", ".hidden/SKILL.md"} {
		full := filepath.Join(home, "skills", rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("# skill\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := ListSkillsIndex(home)
	if len(got) != 2 || got[0] != "alpha/sub" || got[1] != "zeta" {
		t.Fatalf("unexpected ListSkillsIndex: %v", got)
	}

	if _, err := PinRule(home, LockedRule{ID: "temp", Kind: "rule", Scope: ScopeAlways, Rule: "keep"}); err != nil {
		t.Fatal(err)
	}
	removed, err := UnpinRule(home, "temp")
	if err != nil || !removed {
		t.Fatalf("expected UnpinRule to remove temp (removed=%v, err=%v)", removed, err)
	}
	removed, err = UnpinRule(home, "temp")
	if err != nil || removed {
		t.Fatalf("expected second UnpinRule to return false (removed=%v, err=%v)", removed, err)
	}
}
