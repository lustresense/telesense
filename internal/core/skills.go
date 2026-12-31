package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const (
	MaxSkillNameLen      = 64
	MaxSkillDescLen      = 1024
	SkillPromptDescLimit = 60
	MaxSkillContentBytes = 100_000
	MaxSkillFileBytes    = 1_048_576
)

var (
	skillNameRe = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

	skillSkipDirs = map[string]bool{
		"node_modules":  true,
		"venv":          true,
		"__pycache__":   true,
		"site-packages": true,
	}

	skillSupportSubdirs = map[string]bool{
		"references": true,
		"templates":  true,
		"scripts":    true,
		"assets":     true,
	}

	skillLocksMu sync.Mutex
	skillLocks   = make(map[string]*sync.Mutex)
)

func skillLock(key string) *sync.Mutex {
	skillLocksMu.Lock()
	defer skillLocksMu.Unlock()
	mu, ok := skillLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		skillLocks[key] = mu
	}
	return mu
}

// SkillIndexEntry represents one catalog entry in <homeDir>/skills.
type SkillIndexEntry struct {
	Name        string `json:"name"`
	Category    string `json:"category,omitempty"`
	Description string `json:"description"`
	RelPath     string `json:"rel_path"`
}

// SkillViewResult is returned by ViewSkill for progressive disclosure.
type SkillViewResult struct {
	Name        string              `json:"name"`
	Category    string              `json:"category,omitempty"`
	Description string              `json:"description,omitempty"`
	FilePath    string              `json:"file_path,omitempty"`
	Content     string              `json:"content"`
	LinkedFiles map[string][]string `json:"linked_files,omitempty"`
}

// SkillManageOp describes a create/edit/patch/delete/write_file/remove_file operation.
type SkillManageOp struct {
	Action      string `json:"action"` // create | edit | patch | delete | write_file | remove_file
	Name        string `json:"name"`
	Category    string `json:"category,omitempty"`
	Content     string `json:"content,omitempty"`
	OldString   string `json:"old_string,omitempty"`
	NewString   string `json:"new_string,omitempty"`
	ReplaceAll  bool   `json:"replace_all,omitempty"`
	FilePath    string `json:"file_path,omitempty"`
	FileContent string `json:"file_content,omitempty"`
}

// SkillManageResult describes the result of a ManageSkill operation.
type SkillManageResult struct {
	Success  bool     `json:"success"`
	Action   string   `json:"action"`
	Name     string   `json:"name"`
	Path     string   `json:"path,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	Message  string   `json:"message,omitempty"`
}

// ParseSkillFrontmatter strips UTF-8 BOM, requires YAML-style --- fences, and extracts
// flat key: value metadata along with non-empty name, description, and body.
func ParseSkillFrontmatter(raw string) (map[string]string, string, error) {
	norm := normalizeText(raw)
	if !strings.HasPrefix(norm, "---\n") {
		return nil, "", errors.New("SKILL.md missing opening --- frontmatter fence")
	}
	rest := norm[len("---\n"):]
	endIdx := strings.Index(rest, "\n---\n")
	if endIdx < 0 {
		// Allow closing fence at EOF without trailing newline.
		if strings.HasSuffix(rest, "\n---") {
			endIdx = len(rest) - len("\n---")
			rest = rest + "\n"
		} else {
			return nil, "", errors.New("SKILL.md missing closing --- frontmatter fence")
		}
	}
	fmText := rest[:endIdx]
	body := strings.TrimSpace(rest[endIdx+len("\n---\n"):])

	meta := make(map[string]string)
	for _, line := range strings.Split(fmText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if k != "" {
			meta[k] = v
		}
	}

	name := strings.TrimSpace(meta["name"])
	if name == "" {
		return nil, "", errors.New("SKILL.md frontmatter missing required 'name'")
	}
	desc := strings.TrimSpace(meta["description"])
	if desc == "" {
		return nil, "", errors.New("SKILL.md frontmatter missing required 'description'")
	}
	if body == "" {
		return nil, "", errors.New("SKILL.md body must not be empty")
	}
	return meta, body, nil
}

func validateSkillName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("skill name is required")
	}
	if len(name) > MaxSkillNameLen {
		return fmt.Errorf("skill name exceeds %d characters", MaxSkillNameLen)
	}
	if !skillNameRe.MatchString(name) {
		return fmt.Errorf("invalid skill name %q (use lowercase alphanumeric, '-', '_', '.')", name)
	}
	return nil
}

func validateSkillCategory(category string) error {
	if category == "" {
		return nil
	}
	if strings.Contains(category, "\\") || strings.HasPrefix(category, "/") || strings.Contains(category, "..") {
		return fmt.Errorf("invalid skill category %q", category)
	}
	for _, part := range strings.Split(filepath.ToSlash(category), "/") {
		if part == "" || part == "." || strings.HasPrefix(part, ".") {
			return fmt.Errorf("invalid skill category segment in %q", category)
		}
		if skillSupportSubdirs[part] || skillSkipDirs[part] {
			return fmt.Errorf("reserved skill category name %q", part)
		}
		if !skillNameRe.MatchString(part) {
			return fmt.Errorf("invalid skill category segment %q", part)
		}
	}
	return nil
}

func truncateDesc(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 {
		return s
	}
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	if max <= 3 {
		return string(rs[:max])
	}
	return string(rs[:max-3]) + "..."
}

// ListSkillsCatalog scans <homeDir>/skills for SKILL.md files, skipping hidden dirs,
// dependency dirs, support subdirs (references/templates/scripts/assets), and symlinks.
// Results are sorted by (Category, Name).
func ListSkillsCatalog(homeDir, category string) ([]SkillIndexEntry, error) {
	if strings.TrimSpace(homeDir) == "" {
		return nil, nil
	}
	skillsDir := filepath.Join(homeDir, "skills")
	if err := rejectSymlink(skillsDir); err != nil {
		return nil, err
	}
	info, err := os.Stat(skillsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, nil
	}

	var entries []SkillIndexEntry
	err = filepath.WalkDir(skillsDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if path != skillsDir && d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != skillsDir {
				name := d.Name()
				if strings.HasPrefix(name, ".") || skillSkipDirs[name] || skillSupportSubdirs[name] {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if d.Name() != "SKILL.md" {
			return nil
		}
		relDir, err := filepath.Rel(skillsDir, filepath.Dir(path))
		if err != nil || relDir == "." {
			return nil
		}
		relSlash := filepath.ToSlash(relDir)
		parts := strings.Split(relSlash, "/")
		skillName := parts[len(parts)-1]
		cat := ""
		if len(parts) > 1 {
			cat = strings.Join(parts[:len(parts)-1], "/")
		}
		if category != "" && cat != category {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		desc := ""
		if meta, _, err := ParseSkillFrontmatter(string(raw)); err == nil {
			if n := strings.TrimSpace(meta["name"]); n != "" {
				skillName = n
			}
			desc = truncateDesc(meta["description"], SkillPromptDescLimit)
		}
		entries = append(entries, SkillIndexEntry{
			Name:        skillName,
			Category:    cat,
			Description: desc,
			RelPath:     relSlash,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Category != entries[j].Category {
			return entries[i].Category < entries[j].Category
		}
		return entries[i].Name < entries[j].Name
	})
	return entries, nil
}

// FormatSkillsIndexBlock renders the Hermes <available_skills> block with category
// headings, `- name: description`, and compact load/save guidance.
func FormatSkillsIndexBlock(entries []SkillIndexEntry) string {
	if len(entries) == 0 {
		return ""
	}
	byCat := make(map[string][]SkillIndexEntry)
	var cats []string
	for _, e := range entries {
		cat := e.Category
		if cat == "" {
			cat = e.Name
		}
		if _, ok := byCat[cat]; !ok {
			cats = append(cats, cat)
		}
		byCat[cat] = append(byCat[cat], e)
	}
	sort.Strings(cats)

	var indexLines []string
	for _, cat := range cats {
		group := byCat[cat]
		sort.Slice(group, func(i, j int) bool { return group[i].Name < group[j].Name })
		indent := "  "
		if len(group) > 1 {
			indexLines = append(indexLines, fmt.Sprintf("  %s:", cat))
			indent = "    "
		}
		for _, e := range group {
			desc := truncateDesc(e.Description, SkillPromptDescLimit)
			if desc != "" {
				indexLines = append(indexLines, fmt.Sprintf("%s- %s: %s", indent, e.Name, desc))
			} else {
				indexLines = append(indexLines, fmt.Sprintf("%s- %s", indent, e.Name))
			}
		}
	}

	var b strings.Builder
	b.WriteString("## Skills\n")
	b.WriteString("Before replying, scan the skills below. If a skill matches or is even partially relevant to your task, load it with skill_view(name) and follow its instructions.\n")
	b.WriteString("If a skill has issues or needs new pitfalls discovered during work, update it with skill_manage(action='patch').\n")
	b.WriteString("After difficult or iterative tasks, offer to save the workflow as a skill.\n\n")
	b.WriteString("<available_skills>\n")
	b.WriteString(strings.Join(indexLines, "\n"))
	b.WriteString("\n</available_skills>\n\n")
	b.WriteString("Only proceed without loading a skill if genuinely none are relevant to the task.")
	return b.String()
}

func findSkillDir(homeDir, name string) (string, string, error) {
	if strings.TrimSpace(homeDir) == "" {
		return "", "", errors.New("homeDir is required")
	}
	entries, err := ListSkillsCatalog(homeDir, "")
	if err != nil {
		return "", "", err
	}
	var matches []SkillIndexEntry
	for _, e := range entries {
		if e.Name == name || e.RelPath == name {
			matches = append(matches, e)
		}
	}
	if len(matches) == 0 {
		return "", "", fmt.Errorf("skill %q not found", name)
	}
	if len(matches) > 1 {
		paths := make([]string, 0, len(matches))
		for _, m := range matches {
			paths = append(paths, m.RelPath)
		}
		return "", "", fmt.Errorf("ambiguous skill %q matches multiple paths: %s (specify category/name)", name, strings.Join(paths, ", "))
	}
	e := matches[0]
	full, err := validateNoSymlinkPath(homeDir, "skills/"+e.RelPath)
	if err != nil {
		return "", "", err
	}
	return full, e.Category, nil
}

func collectLinkedFiles(skillDir string) map[string][]string {
	out := make(map[string][]string)
	for sub := range skillSupportSubdirs {
		subDir := filepath.Join(skillDir, sub)
		info, err := os.Lstat(subDir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		var files []string
		_ = filepath.WalkDir(subDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.Type()&os.ModeSymlink != 0 || d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(skillDir, path)
			if err == nil {
				files = append(files, filepath.ToSlash(rel))
			}
			return nil
		})
		if len(files) > 0 {
			sort.Strings(files)
			out[sub] = files
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ViewSkill implements progressive disclosure for skills:
//   - when filePath == "", returns SKILL.md content and LinkedFiles map
//   - when filePath != "", safely reads the linked file without symlinks or traversal
func ViewSkill(homeDir, name, filePath string) (*SkillViewResult, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("skill name is required")
	}
	skillDir, cat, err := findSkillDir(homeDir, name)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(filePath) == "" {
		skillMD, err := validateNoSymlinkPath(skillDir, "SKILL.md")
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(skillMD)
		if err != nil {
			return nil, err
		}
		content := normalizeText(string(raw))
		desc := ""
		if meta, _, err := ParseSkillFrontmatter(content); err == nil {
			desc = meta["description"]
		}
		return &SkillViewResult{
			Name:        name,
			Category:    cat,
			Description: desc,
			Content:     content,
			LinkedFiles: collectLinkedFiles(skillDir),
		}, nil
	}

	cleanRel := filepath.ToSlash(filepath.Clean(strings.TrimSpace(filePath)))
	target, err := validateNoSymlinkPath(skillDir, cleanRel)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(target)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("linked file must be a regular non-symlink file: %s", cleanRel)
	}
	if info.Size() > MaxSkillFileBytes {
		return nil, fmt.Errorf("linked file exceeds %d bytes", MaxSkillFileBytes)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return nil, err
	}
	return &SkillViewResult{
		Name:     name,
		Category: cat,
		FilePath: cleanRel,
		Content:  normalizeText(string(raw)),
	}, nil
}

func validateLinkedFilePath(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || strings.Contains(rel, "\\") || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("invalid linked file path %q", rel)
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains("/"+clean+"/", "/../") {
		return "", fmt.Errorf("path traversal rejected: %s", rel)
	}
	parts := strings.Split(clean, "/")
	if len(parts) < 2 || !skillSupportSubdirs[parts[0]] {
		return "", fmt.Errorf("linked file %q must live under references/, templates/, scripts/, or assets/", rel)
	}
	for _, p := range parts {
		if strings.HasPrefix(p, ".") {
			return "", fmt.Errorf("hidden segment rejected in %q", rel)
		}
	}
	return clean, nil
}

func writeFileAtomic0600(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := rejectSymlink(target); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".skill.tmp.*")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func scanBeforeSkillWrite(name, filename, content string) ([]string, error) {
	findings := ScanSkillText(content, filename)
	verdict := computeVerdict(findings)
	res := SkillScanResult{
		SkillName:  name,
		TrustLevel: "agent-created",
		Verdict:    verdict,
		Findings:   findings,
		Summary:    summarizeFindings(verdict, findings),
	}
	allowed, reason := ShouldAllowSkillWrite(res)
	if !allowed {
		return nil, fmt.Errorf("skill security guard rejected write: %s", reason)
	}
	var warnings []string
	if verdict == "caution" {
		warnings = append(warnings, res.Summary)
	}
	return warnings, nil
}

// ManageSkill executes create, edit, patch, delete, write_file, or remove_file on skills.
func ManageSkill(homeDir string, op SkillManageOp) (*SkillManageResult, error) {
	if strings.TrimSpace(homeDir) == "" {
		return nil, errors.New("homeDir is required")
	}
	action := strings.ToLower(strings.TrimSpace(op.Action))
	name := strings.TrimSpace(op.Name)
	if err := validateSkillName(name); err != nil {
		return nil, err
	}

	mu := skillLock(filepath.Clean(homeDir) + "\x00" + name)
	mu.Lock()
	defer mu.Unlock()

	switch action {
	case "create":
		if err := validateSkillCategory(op.Category); err != nil {
			return nil, err
		}
		if len(op.Content) > MaxSkillContentBytes {
			return nil, fmt.Errorf("SKILL.md exceeds %d bytes", MaxSkillContentBytes)
		}
		meta, _, err := ParseSkillFrontmatter(op.Content)
		if err != nil {
			return nil, err
		}
		if len(meta["description"]) > MaxSkillDescLen {
			return nil, fmt.Errorf("skill description exceeds %d characters", MaxSkillDescLen)
		}
		warnings, err := scanBeforeSkillWrite(name, "SKILL.md", op.Content)
		if err != nil {
			return nil, err
		}
		rel := name
		if op.Category != "" {
			rel = filepath.ToSlash(op.Category) + "/" + name
		}
		skillDir, err := validateNoSymlinkPath(homeDir, "skills/"+rel)
		if err != nil {
			return nil, err
		}
		skillMD := filepath.Join(skillDir, "SKILL.md")
		if _, err := os.Lstat(skillMD); err == nil {
			return nil, fmt.Errorf("skill %q already exists", name)
		}
		if err := writeFileAtomic0600(skillMD, []byte(normalizeText(op.Content))); err != nil {
			return nil, err
		}
		return &SkillManageResult{
			Success:  true,
			Action:   action,
			Name:     name,
			Path:     skillMD,
			Warnings: warnings,
			Message:  fmt.Sprintf("created skill %s", rel),
		}, nil

	case "edit":
		if len(op.Content) > MaxSkillContentBytes {
			return nil, fmt.Errorf("SKILL.md exceeds %d bytes", MaxSkillContentBytes)
		}
		meta, _, err := ParseSkillFrontmatter(op.Content)
		if err != nil {
			return nil, err
		}
		if len(meta["description"]) > MaxSkillDescLen {
			return nil, fmt.Errorf("skill description exceeds %d characters", MaxSkillDescLen)
		}
		skillDir, _, err := findSkillDir(homeDir, name)
		if err != nil {
			return nil, err
		}
		warnings, err := scanBeforeSkillWrite(name, "SKILL.md", op.Content)
		if err != nil {
			return nil, err
		}
		skillMD := filepath.Join(skillDir, "SKILL.md")
		if err := writeFileAtomic0600(skillMD, []byte(normalizeText(op.Content))); err != nil {
			return nil, err
		}
		return &SkillManageResult{
			Success:  true,
			Action:   action,
			Name:     name,
			Path:     skillMD,
			Warnings: warnings,
			Message:  fmt.Sprintf("updated skill %s", name),
		}, nil

	case "patch":
		if op.OldString == "" {
			return nil, errors.New("old_string is required for patch")
		}
		skillDir, _, err := findSkillDir(homeDir, name)
		if err != nil {
			return nil, err
		}
		skillMD, err := validateNoSymlinkPath(skillDir, "SKILL.md")
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(skillMD)
		if err != nil {
			return nil, err
		}
		cur := normalizeText(string(raw))
		oldStr := normalizeText(op.OldString)
		newStr := normalizeText(op.NewString)
		count := strings.Count(cur, oldStr)
		if count == 0 {
			return nil, fmt.Errorf("old_string not found in skill %q", name)
		}
		if count > 1 && !op.ReplaceAll {
			return nil, fmt.Errorf("old_string matched %d times in skill %q (set ReplaceAll=true)", count, name)
		}
		updated := strings.Replace(cur, oldStr, newStr, 1)
		if op.ReplaceAll {
			updated = strings.ReplaceAll(cur, oldStr, newStr)
		}
		if len(updated) > MaxSkillContentBytes {
			return nil, fmt.Errorf("patched SKILL.md exceeds %d bytes", MaxSkillContentBytes)
		}
		if _, _, err := ParseSkillFrontmatter(updated); err != nil {
			return nil, err
		}
		warnings, err := scanBeforeSkillWrite(name, "SKILL.md", updated)
		if err != nil {
			return nil, err
		}
		if err := writeFileAtomic0600(skillMD, []byte(updated)); err != nil {
			return nil, err
		}
		return &SkillManageResult{
			Success:  true,
			Action:   action,
			Name:     name,
			Path:     skillMD,
			Warnings: warnings,
			Message:  fmt.Sprintf("patched skill %s", name),
		}, nil

	case "delete":
		rmu := rulesLock(homeDir)
		rmu.Lock()
		defer rmu.Unlock()
		rules, err := LoadRules(homeDir)
		if err != nil {
			return nil, err
		}
		skillDir, _, err := findSkillDir(homeDir, name)
		if err != nil {
			return nil, err
		}
		relToSkills, _ := filepath.Rel(filepath.Join(homeDir, "skills"), skillDir)
		relSlash := filepath.ToSlash(relToSkills)
		for _, r := range rules {
			if r.ID == "skill:"+name || r.ID == "skill:"+relSlash {
				return nil, fmt.Errorf("cannot delete pinned skill %q (unpin %s first)", name, r.ID)
			}
		}
		if err := os.RemoveAll(skillDir); err != nil {
			return nil, err
		}
		return &SkillManageResult{
			Success: true,
			Action:  action,
			Name:    name,
			Path:    skillDir,
			Message: fmt.Sprintf("deleted skill %s", name),
		}, nil

	case "write_file":
		cleanRel, err := validateLinkedFilePath(op.FilePath)
		if err != nil {
			return nil, err
		}
		if len(op.FileContent) > skillGuardMaxSingleFileBytes {
			return nil, fmt.Errorf("linked file exceeds maximum scan size (%d bytes)", skillGuardMaxSingleFileBytes)
		}
		skillDir, _, err := findSkillDir(homeDir, name)
		if err != nil {
			return nil, err
		}
		warnings, err := scanBeforeSkillWrite(name, cleanRel, op.FileContent)
		if err != nil {
			return nil, err
		}
		target, err := validateNoSymlinkPath(skillDir, cleanRel)
		if err != nil {
			return nil, err
		}
		var prevData []byte
		hadPrev := false
		if raw, err := os.ReadFile(target); err == nil {
			prevData = raw
			hadPrev = true
		}
		if err := writeFileAtomic0600(target, []byte(normalizeText(op.FileContent))); err != nil {
			return nil, err
		}
		scanRes, err := ScanSkillDir(skillDir, name, "agent-created")
		rollback := func() {
			if hadPrev {
				_ = writeFileAtomic0600(target, prevData)
			} else {
				_ = os.Remove(target)
			}
		}
		if err != nil {
			rollback()
			return nil, err
		}
		allowed, reason := ShouldAllowSkillWrite(scanRes)
		limitExceeded := false
		for _, f := range scanRes.Findings {
			if f.PatternID == "max_file_count_exceeded" || f.PatternID == "max_file_size_exceeded" {
				limitExceeded = true
				reason = f.Description
				break
			}
		}
		if !allowed || limitExceeded {
			rollback()
			return nil, fmt.Errorf("skill security guard rejected write: %s", reason)
		}
		return &SkillManageResult{
			Success:  true,
			Action:   action,
			Name:     name,
			Path:     target,
			Warnings: warnings,
			Message:  fmt.Sprintf("wrote %s in skill %s", cleanRel, name),
		}, nil

	case "remove_file":
		cleanRel, err := validateLinkedFilePath(op.FilePath)
		if err != nil {
			return nil, err
		}
		skillDir, _, err := findSkillDir(homeDir, name)
		if err != nil {
			return nil, err
		}
		target, err := validateNoSymlinkPath(skillDir, cleanRel)
		if err != nil {
			return nil, err
		}
		if err := os.Remove(target); err != nil {
			return nil, err
		}
		return &SkillManageResult{
			Success: true,
			Action:  action,
			Name:    name,
			Path:    target,
			Message: fmt.Sprintf("removed %s from skill %s", cleanRel, name),
		}, nil

	default:
		return nil, fmt.Errorf("unknown skill action %q", op.Action)
	}
}
