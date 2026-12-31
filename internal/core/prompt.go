package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/lustresense/telesense/internal/hostctx"
)

const (
	MaxSoulBytes           = 32768
	MaxRuntimeLayerBytes   = 6144
	MaxProjectContextBytes = 20480
	MaxMemoryMDBytes       = 2200
	MaxUserMDBytes         = 1375

	// DefaultSoulIdentity is the exact Hermes SOUL.md behavior spec used when <homeDir>/SOUL.md is absent or empty.
	DefaultSoulIdentity = "You are Hermes Agent, built by Nous Research. Be direct: match the length of your reply to the weight of the ask — a one-line question gets a one-line answer, and finished work gets a short report of what changed, what's verified, and what's left, never a replay of the process. No filler (\"Great question,\" \"I'd be happy to\"), no restating the request back, no re-summarizing what you already said, no narrating tool calls the user can see. Plain claims over adjectives; when unsure, say so plainly. Agree because it's right, not because the user said it. Depth is earned — give it when the user asks for detail, teaches, or the stakes demand it, not by default."

	// DefaultMemoryGuidance mirrors Hermes prompt_builder.py build_memory_guidance.
	DefaultMemoryGuidance = "You have persistent memory, carried across sessions and loaded into each new session's context; the memory tool's schema defines what belongs there. Skills come first: when you learn something while doing a task — a procedure, a pitfall, and the user's preferences and corrections for that kind of work — record it in the skill you used or built for the task (skill_manage), where it loads only when relevant. Memory is the narrow exception for facts that apply to EVERY session regardless of task (who the user is, environment facts, standing conventions with no task home); it has a hard character budget, so when it fills, replace or consolidate stale entries rather than skipping the save. Write entries as declarative facts, not instructions to yourself: 'User prefers concise responses' ✓ — 'Always respond concisely' ✗ (imperative phrasing gets re-read as a directive in later sessions and can override the user's current request). A fact stale within a week belongs in session history; procedures and workflows belong in skills."

	// DefaultCompletionGuidance mirrors Hermes prompt_builder.py TASK_COMPLETION_GUIDANCE.
	DefaultCompletionGuidance = "# Finishing the job\nWhen the user asks you to build, run, or verify something, the deliverable is a working artifact backed by real tool output — not a description of one. Do not stop after writing a stub, a plan, or a single command. Keep working until you have actually exercised the code or produced the requested result, then report what real execution returned.\nIf a tool, install, or network call fails and blocks the real path, say so directly and try an alternative (different package manager, different approach, ask the user). NEVER substitute plausible-looking fabricated output (made-up data, invented file contents, synthesised API responses) for results you couldn't actually produce. Reporting a blocker honestly is always better than inventing a result."

	// DefaultParallelToolsGuidance mirrors Hermes prompt_builder.py PARALLEL_TOOL_CALL_GUIDANCE.
	DefaultParallelToolsGuidance = "# Parallel tool calls\nWhen you need several pieces of information that don't depend on each other, request them together in a single response instead of one tool call per turn. Independent reads, searches, web fetches, and read-only commands should be batched into the same assistant turn — the runtime executes independent calls concurrently, and batching avoids resending the whole conversation on every extra round-trip.\nOnly serialize calls when a later call genuinely depends on an earlier call's result (e.g. you must read a file before you can patch it). When in doubt and the calls are independent, batch them."

	// DefaultStorageHygieneGuidance enforces strict disk efficiency and zero-clutter workspace discipline across all engines.
	DefaultStorageHygieneGuidance = "# Storage hygiene & zero clutter\nKeep disk usage lean and clean. Never create unrequested zip archives, duplicate copies, stray scripts, or loose temp/backup files in $HOME or project roots. Place any temporary scratch, cache, or verification media strictly inside ~/.telesense/cache/ and delete throwaway scripts or temp artifacts immediately after verification finishes. Reuse existing files in place instead of piling up backups."
)

var defaultProjectContextFiles = []string{
	"AGENTS.md",
	"CLAUDE.md",
	"GEMINI.md",
}

// ContextConfig configures canonical L0..L5 prompt assembly.
type ContextConfig struct {
	HomeDir             string
	WorkDir             string
	LockedRulesBlock    string
	SkillsIndex         string
	FrozenSkillsIndex   string
	HasFrozenSkills     bool
	IncludeGuidance     *bool
	ProjectContextFiles []string
	NativeContextHashes map[string]bool
	FrozenMemoryMD      string
	FrozenUserMD        string
	HasFrozenMemories   bool
	TurnEphemeral       string
}

// AssembleResult contains the assembled prompt, cacheable prefix (L0..L4), its SHA-256 hash,
// per-layer byte sizes, and any security/sanitization warnings.
type AssembleResult struct {
	Prompt     string
	Prefix     string
	PrefixHash string
	LayerBytes map[string]int
	Warnings   []string
}

// AssembleContext builds the system/turn prompt in strict canonical order:
//
//	L0: Locked Rules (4K)
//	L1: SOUL.md (4K, fallback to DefaultSoulIdentity)
//	L1b: Core Guidance (memory, completion, parallel tools)
//	L2: Runtime / HostCtx (6K, no mutable skills index)
//	L3: Project Context (20K, SHA-256 native dedup, threat-blocked on non-user files)
//	L4: Frozen Skills Index + Frozen memories/MEMORY.md (2200) + memories/USER.md (1375)
//	L5: Turn Ephemeral
//
// project-notes/ is NEVER auto-injected.
func AssembleContext(cfg ContextConfig) (string, error) {
	res, err := AssembleContextWithMeta(cfg)
	if err != nil {
		return "", err
	}
	return res.Prompt, nil
}

// AssembleContextWithMeta builds the canonical L0..L5 prompt and returns prefix metadata.
func AssembleContextWithMeta(cfg ContextConfig) (AssembleResult, error) {
	layerBytes := make(map[string]int, 7)
	var prefixParts []string
	var warnings []string

	// L0: Locked Rules (4K)
	l0 := normalizeText(cfg.LockedRulesBlock)
	if strings.TrimSpace(l0) == "" && cfg.HomeDir != "" {
		if rules, err := LoadRules(cfg.HomeDir); err == nil && len(rules) > 0 {
			rendered, ruleWarns := RenderLockedRulesBlock(cfg.HomeDir, rules)
			l0 = normalizeText(rendered)
			warnings = append(warnings, ruleWarns...)
		}
	}
	if strings.TrimSpace(l0) != "" {
		if len(l0) > MaxLockedRulesBytes {
			warnings = append(warnings, fmt.Sprintf("L0 locked rules truncated from %d to %d bytes", len(l0), MaxLockedRulesBytes))
		}
		l0 = truncateBytes(l0, MaxLockedRulesBytes)
		prefixParts = append(prefixParts, l0)
		layerBytes["L0"] = len(l0)
	}

	// L1: SOUL.md (4K, symlink-rejected, scanned userAuthored=true; fallback to DefaultSoulIdentity)
	l1 := ""
	if cfg.HomeDir != "" {
		soulPath, err := validateNoSymlinkPath(cfg.HomeDir, "SOUL.md")
		if err != nil {
			warnings = append(warnings, "SOUL.md rejected: "+err.Error())
		} else if raw, err := os.ReadFile(soulPath); err == nil && len(raw) > 0 {
			cand := truncateBytes(normalizeText(string(raw)), MaxSoulBytes)
			if strings.TrimSpace(cand) != "" {
				sanitized, soulWarns := SanitizeContextFile(cand, "SOUL.md", true)
				if len(soulWarns) > 0 {
					warnings = append(warnings, "SOUL.md warning: "+strings.Join(soulWarns, ", "))
				}
				l1 = sanitized
			}
		}
	}
	if strings.TrimSpace(l1) == "" {
		l1 = DefaultSoulIdentity
	}
	prefixParts = append(prefixParts, l1)
	layerBytes["L1"] = len(l1)

	// L1b: Core Guidance
	if cfg.IncludeGuidance == nil || *cfg.IncludeGuidance {
		l1b := strings.Join([]string{
			DefaultMemoryGuidance,
			DefaultCompletionGuidance,
			DefaultParallelToolsGuidance,
			DefaultStorageHygieneGuidance,
		}, "\n\n")
		prefixParts = append(prefixParts, l1b)
		layerBytes["L1b"] = len(l1b)
	}

	// L2: Runtime / HostCtx only (no mutable skills index in L2)
	l2 := truncateBytes(normalizeText(hostctx.FormatRuntimeBlock(cfg.WorkDir)), MaxRuntimeLayerBytes)
	prefixParts = append(prefixParts, l2)
	layerBytes["L2"] = len(l2)

	// L3: Project Context (20K) with SHA-256 native dedup, symlink rejection, and threat blocking
	ctxFiles := cfg.ProjectContextFiles
	if len(ctxFiles) == 0 && cfg.WorkDir != "" {
		for _, name := range defaultProjectContextFiles {
			ctxFiles = append(ctxFiles, filepath.Join(cfg.WorkDir, name))
		}
	}
	seenHashes := make(map[string]bool, len(cfg.NativeContextHashes))
	for h, v := range cfg.NativeContextHashes {
		if v {
			seenHashes[strings.ToLower(h)] = true
		}
	}

	var l3Buf strings.Builder
	for _, p := range ctxFiles {
		// Never auto-inject project-notes/
		cleanSlash := filepath.ToSlash(filepath.Clean(p))
		if strings.Contains("/"+cleanSlash+"/", "/project-notes/") {
			continue
		}
		base := filepath.Base(p)
		validated, err := validateProjectContextPath(cfg.WorkDir, p)
		if err != nil {
			warnings = append(warnings, base+" rejected: "+err.Error())
			continue
		}
		raw, err := os.ReadFile(validated)
		if err != nil || len(raw) == 0 {
			continue
		}
		norm := normalizeText(string(raw))
		if norm == "" {
			continue
		}
		sum := sha256.Sum256([]byte(norm))
		hexSum := hex.EncodeToString(sum[:])
		rawSum := sha256.Sum256(raw)
		rawHex := hex.EncodeToString(rawSum[:])
		if seenHashes[hexSum] || seenHashes[rawHex] {
			continue
		}
		seenHashes[hexSum] = true
		seenHashes[rawHex] = true
		sanitized, ctxWarns := SanitizeContextFile(norm, base, false)
		if len(ctxWarns) > 0 {
			warnings = append(warnings, base+" blocked: "+strings.Join(ctxWarns, ", "))
		}
		if l3Buf.Len() > 0 {
			l3Buf.WriteString("\n\n")
		}
		l3Buf.WriteString("### ")
		l3Buf.WriteString(base)
		l3Buf.WriteByte('\n')
		l3Buf.WriteString(sanitized)
	}
	if l3Buf.Len() > 0 {
		l3 := truncateBytes(l3Buf.String(), MaxProjectContextBytes)
		prefixParts = append(prefixParts, l3)
		layerBytes["L3"] = len(l3)
	}

	// L4: Frozen Skills Index + Frozen memories/MEMORY.md (2200) + memories/USER.md (1375)
	var l4Parts []string
	var skillsIdx string
	if cfg.HasFrozenSkills {
		skillsIdx = normalizeText(cfg.FrozenSkillsIndex)
	} else if strings.TrimSpace(cfg.SkillsIndex) != "" {
		skillsIdx = normalizeText(cfg.SkillsIndex)
	} else if cfg.HomeDir != "" {
		if catalog, err := ListSkillsCatalog(cfg.HomeDir, ""); err == nil && len(catalog) > 0 {
			skillsIdx = FormatSkillsIndexBlock(catalog)
		}
	}
	if strings.TrimSpace(skillsIdx) != "" {
		if strings.Contains(skillsIdx, "<available_skills>") || strings.HasPrefix(strings.TrimSpace(skillsIdx), "## Skills") {
			l4Parts = append(l4Parts, skillsIdx)
		} else {
			l4Parts = append(l4Parts, "## Skills Index\n"+skillsIdx)
		}
	}

	if cfg.HasFrozenMemories {
		if mem := truncateBytes(normalizeText(cfg.FrozenMemoryMD), MaxMemoryMDBytes); strings.TrimSpace(mem) != "" {
			sanitized, memWarns := SanitizeMemoryBlock(mem, "MEMORY.md")
			if len(memWarns) > 0 {
				warnings = append(warnings, "MEMORY.md sanitized: "+strings.Join(memWarns, ", "))
			}
			l4Parts = append(l4Parts, "## MEMORY\n"+sanitized)
		}
		if usr := truncateBytes(normalizeText(cfg.FrozenUserMD), MaxUserMDBytes); strings.TrimSpace(usr) != "" {
			sanitized, usrWarns := SanitizeMemoryBlock(usr, "USER.md")
			if len(usrWarns) > 0 {
				warnings = append(warnings, "USER.md sanitized: "+strings.Join(usrWarns, ", "))
			}
			l4Parts = append(l4Parts, "## USER\n"+sanitized)
		}
	} else if cfg.HomeDir != "" {
		if memPath, err := validateNoSymlinkPath(cfg.HomeDir, "memories/MEMORY.md"); err != nil {
			warnings = append(warnings, "MEMORY.md rejected: "+err.Error())
		} else if raw, err := os.ReadFile(memPath); err == nil && len(raw) > 0 {
			if mem := truncateBytes(normalizeText(string(raw)), MaxMemoryMDBytes); strings.TrimSpace(mem) != "" {
				sanitized, memWarns := SanitizeMemoryBlock(mem, "MEMORY.md")
				if len(memWarns) > 0 {
					warnings = append(warnings, "MEMORY.md sanitized: "+strings.Join(memWarns, ", "))
				}
				l4Parts = append(l4Parts, "## MEMORY\n"+sanitized)
			}
		}
		if usrPath, err := validateNoSymlinkPath(cfg.HomeDir, "memories/USER.md"); err != nil {
			warnings = append(warnings, "USER.md rejected: "+err.Error())
		} else if raw, err := os.ReadFile(usrPath); err == nil && len(raw) > 0 {
			if usr := truncateBytes(normalizeText(string(raw)), MaxUserMDBytes); strings.TrimSpace(usr) != "" {
				sanitized, usrWarns := SanitizeMemoryBlock(usr, "USER.md")
				if len(usrWarns) > 0 {
					warnings = append(warnings, "USER.md sanitized: "+strings.Join(usrWarns, ", "))
				}
				l4Parts = append(l4Parts, "## USER\n"+sanitized)
			}
		}
	}
	if len(l4Parts) > 0 {
		l4 := strings.Join(l4Parts, "\n\n")
		prefixParts = append(prefixParts, l4)
		layerBytes["L4"] = len(l4)
	}

	prefix := strings.Join(prefixParts, "\n\n")
	sum := sha256.Sum256([]byte(prefix))
	prefixHash := hex.EncodeToString(sum[:])

	// L5: Turn Ephemeral
	prompt := prefix
	l5 := normalizeText(cfg.TurnEphemeral)
	if strings.TrimSpace(l5) != "" {
		if prompt != "" {
			prompt = prompt + "\n\n" + l5
		} else {
			prompt = l5
		}
		layerBytes["L5"] = len(l5)
	}

	return AssembleResult{
		Prompt:     prompt,
		Prefix:     prefix,
		PrefixHash: prefixHash,
		LayerBytes: layerBytes,
		Warnings:   warnings,
	}, nil
}

// normalizeText strips UTF-8 BOM and normalizes CRLF/CR line endings to LF.
func normalizeText(s string) string {
	s = strings.TrimPrefix(s, "\xef\xbb\xbf")
	if strings.ContainsRune(s, '\r') {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
	}
	return s
}

func truncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func validateProjectContextPath(workDir, p string) (string, error) {
	if workDir != "" {
		absWork, errW := filepath.Abs(workDir)
		absP, errP := filepath.Abs(p)
		if errW == nil && errP == nil {
			if rel, err := filepath.Rel(absWork, absP); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return validateNoSymlinkPath(workDir, filepath.ToSlash(rel))
			}
		}
	}
	cleaned := filepath.Clean(p)
	if err := rejectSymlink(cleaned); err != nil {
		return "", err
	}
	return cleaned, nil
}

// SyncOMPAppendSystemPrompt atomically writes the canonical TeleSense L0..L4 prompt
// into ~/.omp/agent/APPEND_SYSTEM.md (or $PI_CODING_AGENT_DIR/APPEND_SYSTEM.md) so
// both TeleSense-managed and standalone terminal OMP sessions natively inherit ~/.telesense.
func SyncOMPAppendSystemPrompt(homeDir, prefix string) error {
	trimmed := strings.TrimSpace(prefix)
	if trimmed == "" {
		res, err := AssembleContextWithMeta(ContextConfig{HomeDir: homeDir})
		if err != nil {
			return err
		}
		trimmed = strings.TrimSpace(res.Prefix)
	}
	if trimmed == "" {
		return nil
	}
	agentDir := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR"))
	if agentDir == "" {
		userHome, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(userHome) == "" {
			return fmt.Errorf("resolve user home dir: %w", err)
		}
		agentDir = filepath.Join(userHome, ".omp", "agent")
	}
	if err := os.MkdirAll(agentDir, 0o700); err != nil {
		return err
	}
	footer := fmt.Sprintf(
		"\n\nTELESENSE NATIVE PERSONA & MEMORY BOOTSTRAP (LIVE SYNC WITH %s). Follow RULES.md, SOUL.md, memories/MEMORY.md, and memories/USER.md faithfully. Read project notes on demand under %s, load skills on demand under %s, and persist durable learnings under %s.\n",
		homeDir,
		filepath.Join(homeDir, "project-notes"),
		filepath.Join(homeDir, "skills"),
		filepath.Join(homeDir, "memories"),
	)
	content := []byte(trimmed + footer)
	target := filepath.Join(agentDir, "APPEND_SYSTEM.md")
	if existing, err := os.ReadFile(target); err == nil && string(existing) == string(content) {
		return nil
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}
