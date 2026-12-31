package learning

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lustresense/telesense/internal/core"
)

const (
	// MaxMemoryCharsWarning triggers a non-truncating warning if MEMORY.md exceeds core.MaxMemoryMDBytes bytes.
	MaxMemoryCharsWarning = core.MaxMemoryMDBytes
	// MaxUserCharsWarning triggers a non-truncating warning if USER.md exceeds core.MaxUserMDBytes bytes.
	MaxUserCharsWarning = core.MaxUserMDBytes
)

// ImportReport summarizes the result of ImportFromHermes.
type ImportReport struct {
	Copied   []string
	Skipped  []string
	Warnings []string
}

// ImportFromHermes performs a non-destructive 1:1 copy from hermesHome to telesenseHome
// for SOUL.md, RULES.md, memories/{MEMORY.md,USER.md}, skills/, and project-notes/.
// It skips symlinks, hidden files/directories, and sensitive paths (recording them in Skipped),
// preserves executable bits (0o700) for helper scripts inside skills/, and warns (never silently
// truncates) if MEMORY.md > 2200 bytes or USER.md > 1375 bytes.
func ImportFromHermes(hermesHome, telesenseHome string, overwrite bool) (*ImportReport, error) {
	report := &ImportReport{}

	files := []struct {
		rel      string
		warnMax  int
		warnName string
	}{
		{rel: "SOUL.md"},
		{rel: "RULES.md"},
		{rel: filepath.Join("memories", "MEMORY.md"), warnMax: core.MaxMemoryMDBytes, warnName: "MEMORY.md"},
		{rel: filepath.Join("memories", "USER.md"), warnMax: core.MaxUserMDBytes, warnName: "USER.md"},
	}

	for _, f := range files {
		src := filepath.Join(hermesHome, f.rel)
		dst := filepath.Join(telesenseHome, f.rel)
		copied, written, err := copySingleFile(src, dst, overwrite, false)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return report, fmt.Errorf("copy %s: %w", f.rel, err)
		}
		if copied {
			report.Copied = append(report.Copied, f.rel)
		} else {
			report.Skipped = append(report.Skipped, f.rel)
		}

		if f.warnMax > 0 && copied && written > int64(f.warnMax) {
			report.Warnings = append(report.Warnings,
				fmt.Sprintf("%s has %d bytes (recommended max %d); copied without truncation", f.warnName, written, f.warnMax))
		}
	}

	for _, dir := range []string{"skills", "project-notes"} {
		srcDir := filepath.Join(hermesHome, dir)
		dstDir := filepath.Join(telesenseHome, dir)
		srcInfo, err := os.Lstat(srcDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return report, fmt.Errorf("stat dir %s: %w", dir, err)
		}
		if srcInfo.Mode()&fs.ModeSymlink != 0 || !srcInfo.IsDir() {
			report.Skipped = append(report.Skipped, dir)
			continue
		}
		preserveExec := dir == "skills"
		err = filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(hermesHome, path)
			if err != nil {
				return err
			}
			if path == srcDir {
				return os.MkdirAll(filepath.Join(telesenseHome, rel), 0o700)
			}
			if d.Type()&fs.ModeSymlink != 0 {
				report.Skipped = append(report.Skipped, rel)
				return nil
			}
			if shouldSkipHermesPath(rel, d.IsDir()) {
				report.Skipped = append(report.Skipped, rel)
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return os.MkdirAll(filepath.Join(telesenseHome, rel), 0o700)
			}
			copied, _, err := copySingleFile(path, filepath.Join(dstDir, stringsTrimPrefixSep(path, srcDir)), overwrite, preserveExec)
			if err != nil {
				return err
			}
			if copied {
				report.Copied = append(report.Copied, rel)
			} else {
				report.Skipped = append(report.Skipped, rel)
			}
			return nil
		})
		if err != nil {
			return report, fmt.Errorf("copy dir %s: %w", dir, err)
		}
	}

	return report, nil
}

func shouldSkipHermesPath(rel string, isDir bool) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if strings.HasPrefix(seg, ".") {
			return true
		}
		lower := strings.ToLower(seg)
		if lower == "secrets" || lower == "sessions" {
			return true
		}
	}
	if !isDir {
		base := strings.ToLower(filepath.Base(rel))
		if base == ".env" || strings.HasPrefix(base, ".env.") {
			return true
		}
		if strings.HasSuffix(base, ".db") {
			return true
		}
		if matched, _ := filepath.Match("*.sqlite*", base); matched {
			return true
		}
	}
	return false
}

func stringsTrimPrefixSep(full, base string) string {
	rel, err := filepath.Rel(base, full)
	if err != nil {
		return filepath.Base(full)
	}
	return rel
}

func copySingleFile(src, dst string, overwrite, preserveExec bool) (bool, int64, error) {
	info, err := os.Lstat(src)
	if err != nil {
		return false, 0, err
	}
	if !info.Mode().IsRegular() {
		return false, 0, nil
	}
	if !overwrite {
		if _, err := os.Lstat(dst); err == nil {
			return false, 0, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return false, 0, err
	}

	in, err := openNoFollow(src, os.O_RDONLY, 0)
	if err != nil {
		return false, 0, err
	}
	defer func() { _ = in.Close() }()

	finfo, err := in.Stat()
	if err != nil {
		return false, 0, err
	}
	if !finfo.Mode().IsRegular() {
		return false, 0, nil
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".import-*")
	if err != nil {
		return false, 0, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	written, err := io.Copy(tmp, in)
	if err != nil {
		_ = tmp.Close()
		return false, 0, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, 0, err
	}
	if err := tmp.Close(); err != nil {
		return false, 0, err
	}
	mode := fs.FileMode(0o600)
	if preserveExec && finfo.Mode()&0o111 != 0 {
		mode = 0o700
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return false, 0, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return false, 0, err
	}
	cleanup = false
	return true, written, nil
}
