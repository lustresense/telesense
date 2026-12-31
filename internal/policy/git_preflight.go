package policy

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// GitPreflightResult holds read-only git repository state.
type GitPreflightResult struct {
	IsRepo   bool     `json:"is_repo"`
	TopLevel string   `json:"top_level,omitempty"`
	Branch   string   `json:"branch,omitempty"`
	Clean    bool     `json:"clean"`
	Status   []string `json:"status,omitempty"`
}

// GitPreflight runs read-only git rev-parse --show-toplevel, branch, and status checks.
func GitPreflight(workDir string) (*GitPreflightResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return GitPreflightContext(ctx, workDir)
}

// GitPreflightContext runs read-only git preflight checks with the provided context.
func GitPreflightContext(ctx context.Context, workDir string) (*GitPreflightResult, error) {
	topLevel, err := runGitReadOnly(ctx, workDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return &GitPreflightResult{IsRepo: false, Clean: true}, nil
	}

	branch, err := runGitReadOnly(ctx, workDir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		if sym, symErr := runGitReadOnly(ctx, workDir, "symbolic-ref", "--short", "HEAD"); symErr == nil {
			branch = sym
		} else {
			return nil, fmt.Errorf("git branch: %w", err)
		}
	}

	rawStatus, err := runGitReadOnly(ctx, workDir, "status", "--porcelain")
	if err != nil {
		return nil, fmt.Errorf("git status: %w", err)
	}

	var statusLines []string
	for _, line := range strings.Split(rawStatus, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			statusLines = append(statusLines, line)
		}
	}

	return &GitPreflightResult{
		IsRepo:   true,
		TopLevel: strings.TrimSpace(topLevel),
		Branch:   strings.TrimSpace(branch),
		Clean:    len(statusLines) == 0,
		Status:   statusLines,
	}, nil
}

func runGitReadOnly(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimRight(stdout.String(), "\r\n"), nil
}
