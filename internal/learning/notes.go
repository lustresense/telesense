package learning

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	// ProjectIDRegex enforces strict lowercase alphanumeric project IDs with _ or -.
	ProjectIDRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

	// ErrInvalidProjectID is returned when a project_id fails validation.
	ErrInvalidProjectID = errors.New("learning: invalid project_id (must match ^[a-z0-9][a-z0-9_-]{0,63}$)")
)

// NotesStore manages lazy project-notes/INDEX.md, NOW/<id>.md, and CHANGELOG.md.
type NotesStore struct {
	baseDir string

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// NewNotesStore returns a NotesStore rooted at filepath.Join(telesenseHome, "project-notes").
func NewNotesStore(telesenseHome string) *NotesStore {
	return &NotesStore{
		baseDir: filepath.Join(telesenseHome, "project-notes"),
		locks:   make(map[string]*sync.Mutex),
	}
}

// ValidateProjectID verifies projectID against ProjectIDRegex.
func ValidateProjectID(projectID string) error {
	if !ProjectIDRegex.MatchString(projectID) {
		return fmt.Errorf("%w: %q", ErrInvalidProjectID, projectID)
	}
	return nil
}

func (s *NotesStore) projectMutex(projectID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.locks[projectID]
	if !ok {
		m = &sync.Mutex{}
		s.locks[projectID] = m
	}
	return m
}

func (s *NotesStore) indexPath() string {
	return filepath.Join(s.baseDir, "INDEX.md")
}

func (s *NotesStore) nowPath(projectID string) string {
	return filepath.Join(s.baseDir, "NOW", projectID+".md")
}

func (s *NotesStore) changelogPath() string {
	return filepath.Join(s.baseDir, "CHANGELOG.md")
}

func readFileNoFollow(path string) ([]byte, error) {
	f, err := openNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("learning: refusing to read non-regular file %q", path)
	}
	return io.ReadAll(f)
}

// ReadIndex returns project-notes/INDEX.md (or an empty placeholder if not yet created).
func (s *NotesStore) ReadIndex() (string, error) {
	if err := rejectSymlink(s.indexPath()); err != nil {
		return "", err
	}
	b, err := readFileNoFollow(s.indexPath())
	if errors.Is(err, os.ErrNotExist) {
		return "# Project Notes Index\n", nil
	}
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ReadNote returns project-notes/NOW/<projectID>.md.
func (s *NotesStore) ReadNote(projectID string) (string, error) {
	if err := ValidateProjectID(projectID); err != nil {
		return "", err
	}
	if err := rejectSymlink(s.nowPath(projectID)); err != nil {
		return "", err
	}
	b, err := readFileNoFollow(s.nowPath(projectID))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

const maxNoteContentBytes = 128 * 1024

func sanitizeSummary(summary string) string {
	s := strings.ReplaceAll(summary, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func rejectSymlink(target string) error {
	info, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("learning: symlink rejected %q", target)
	}
	return nil
}

// UpdateNote atomically writes NOW/<projectID>.md, lazily creates/updates INDEX.md,
// and appends an entry to CHANGELOG.md under a per-project mutex.
func (s *NotesStore) UpdateNote(projectID, content, summary string) error {
	if err := ValidateProjectID(projectID); err != nil {
		return err
	}
	if len(content) > maxNoteContentBytes {
		return fmt.Errorf("learning: note content exceeds %d bytes", maxNoteContentBytes)
	}
	summary = sanitizeSummary(summary)

	pm := s.projectMutex(projectID)
	pm.Lock()
	defer pm.Unlock()

	if err := os.MkdirAll(filepath.Join(s.baseDir, "NOW"), 0o700); err != nil {
		return fmt.Errorf("create NOW dir: %w", err)
	}
	if err := rejectSymlink(s.nowPath(projectID)); err != nil {
		return err
	}

	if err := atomicWriteFile(s.nowPath(projectID), []byte(content)); err != nil {
		return fmt.Errorf("write note %s: %w", projectID, err)
	}

	if err := s.ensureIndexEntry(projectID, summary); err != nil {
		return err
	}

	if err := s.appendChangelog(projectID, summary); err != nil {
		return err
	}
	return nil
}

func (s *NotesStore) ensureIndexEntry(projectID, summary string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := rejectSymlink(s.indexPath()); err != nil {
		return err
	}
	cur := "# Project Notes Index\n"
	if b, err := readFileNoFollow(s.indexPath()); err == nil {
		cur = string(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	summary = sanitizeSummary(summary)
	marker := fmt.Sprintf("- **%s**:", projectID)
	line := fmt.Sprintf("- **%s**: NOW/%s.md", projectID, projectID)
	if summary != "" {
		line += " — " + summary
	}

	if strings.Contains(cur, marker) {
		lines := strings.Split(cur, "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, marker) {
				lines[i] = line
				break
			}
		}
		cur = strings.Join(lines, "\n")
	} else {
		if !strings.HasSuffix(cur, "\n") {
			cur += "\n"
		}
		cur += line + "\n"
	}
	return atomicWriteFile(s.indexPath(), []byte(cur))
}

func (s *NotesStore) appendChangelog(projectID, summary string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := rejectSymlink(s.changelogPath()); err != nil {
		return err
	}
	f, err := openNoFollow(s.changelogPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open changelog: %w", err)
	}
	defer func() { _ = f.Close() }()

	summary = sanitizeSummary(summary)
	if summary == "" {
		summary = "updated"
	}
	entry := fmt.Sprintf("- %s [%s] %s\n", time.Now().UTC().Format(time.RFC3339), projectID, summary)
	if _, err := f.WriteString(entry); err != nil {
		return err
	}
	return f.Sync()
}

func atomicWriteFile(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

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
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
