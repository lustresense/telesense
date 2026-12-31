package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/lustresense/telesense/internal/store"
)

// ProjectCandidate describes a discovered local project directory suitable as a thread workDir.
type ProjectCandidate struct {
	Name   string
	Path   string
	Marked bool
}

var projectMarkers = []string{".git", "go.mod", "package.json", "Cargo.toml", "pyproject.toml", "README.md"}

func expandUserPath(raw, homeDir string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	if s == "" || homeDir == "" {
		return s
	}
	if s == "~" {
		return homeDir
	}
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		return filepath.Join(homeDir, filepath.FromSlash(s[2:]))
	}
	return s
}

func isExistingDir(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// DetectProjectRoots returns existing workspace parent directories in priority order.
func DetectProjectRoots(projectsDir, homeDir string) []string {
	var raw []string
	if strings.TrimSpace(projectsDir) != "" {
		for _, item := range filepath.SplitList(projectsDir) {
			expanded := expandUserPath(item, homeDir)
			if expanded != "" {
				raw = append(raw, expanded)
			}
		}
	}
	if homeDir != "" {
		for _, sub := range []string{
			"projects",
			"Projects",
			"workspace",
			"workspaces",
			"dev",
			"code",
			"repos",
			filepath.Join("Documents", "Projects"),
			"Desktop",
		} {
			raw = append(raw, filepath.Join(homeDir, sub))
		}
	}

	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, r := range raw {
		clean := filepath.Clean(r)
		if _, dup := seen[clean]; dup {
			continue
		}
		if isExistingDir(clean) {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	return out
}

func hasProjectMarker(dir string) bool {
	for _, m := range projectMarkers {
		if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
			return true
		}
	}
	return false
}

// ListCandidateProjects scans immediate subdirectories of detected project roots.
func ListCandidateProjects(projectsDir, homeDir string, limit int) []ProjectCandidate {
	roots := DetectProjectRoots(projectsDir, homeDir)
	seen := make(map[string]struct{})
	var out []ProjectCandidate

	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") || strings.EqualFold(name, "node_modules") {
				continue
			}
			full := filepath.Join(root, name)
			if _, dup := seen[full]; dup {
				continue
			}
			seen[full] = struct{}{}
			out = append(out, ProjectCandidate{
				Name:   name,
				Path:   full,
				Marked: hasProjectMarker(full),
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Marked != out[j].Marked {
			return out[i].Marked
		}
		li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].Path < out[j].Path
	})

	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func normalizeProjectSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ResolveProjectSelection validates an explicit directory path or candidate project name.
func ResolveProjectSelection(projectsDir, homeDir, rawArg string) (string, error) {
	trimmed := strings.TrimSpace(rawArg)
	if trimmed == "" {
		return "", fmt.Errorf("path folder kosong")
	}
	expanded := expandUserPath(trimmed, homeDir)
	if isExistingDir(expanded) {
		abs, err := filepath.Abs(expanded)
		if err == nil {
			return abs, nil
		}
		return filepath.Clean(expanded), nil
	}

	wantSlug := normalizeProjectSlug(trimmed)
	for _, c := range ListCandidateProjects(projectsDir, homeDir, 128) {
		if strings.EqualFold(c.Name, trimmed) || (wantSlug != "" && normalizeProjectSlug(c.Name) == wantSlug) {
			return c.Path, nil
		}
	}
	return "", fmt.Errorf("folder tidak ditemukan: %s", expanded)
}

func topicDirMetaKey(chat, thread string) string {
	return "topic_dir:" + chat + ":" + thread
}

func topicTitleMetaKey(chat, thread string) string {
	return "topic_title:" + chat + ":" + thread
}

// ResolveTopicWorkDir resolves the project label and working directory for a chat/topic
// using store.DB kv_meta keys (`topic_dir:<chat>:<thread>`, `topic_title:<chat>:<thread>`).
// Priority: explicit stored topic_dir -> topic_title auto-match -> homeDir fallback.
func ResolveTopicWorkDir(ctx context.Context, db *store.DB, projectsDir, homeDir, chat, thread, topicTitle, fallbackLabel string) (string, string) {
	if db != nil {
		if title := strings.TrimSpace(topicTitle); title != "" {
			_ = db.SetMeta(ctx, topicTitleMetaKey(chat, thread), title)
		}
	}

	var storedTitle string
	if db != nil {
		if saved, ok, err := db.GetMeta(ctx, topicDirMetaKey(chat, thread)); err == nil && ok && saved != "" {
			if isExistingDir(saved) {
				return filepath.Base(saved), saved
			}
		}
		if t, ok, err := db.GetMeta(ctx, topicTitleMetaKey(chat, thread)); err == nil && ok {
			storedTitle = t
		}
	}

	if storedTitle != "" {
		if want := normalizeProjectSlug(storedTitle); want != "" {
			var matches []ProjectCandidate
			for _, c := range ListCandidateProjects(projectsDir, homeDir, 128) {
				if normalizeProjectSlug(c.Name) == want {
					matches = append(matches, c)
				}
			}
			if len(matches) == 1 {
				if db != nil {
					_ = db.SetMeta(ctx, topicDirMetaKey(chat, thread), matches[0].Path)
				}
				return matches[0].Name, matches[0].Path
			}
		}
		fallbackLabel = storedTitle
	}

	if homeDir != "" {
		return fallbackLabel, homeDir
	}
	return fallbackLabel, "."
}
