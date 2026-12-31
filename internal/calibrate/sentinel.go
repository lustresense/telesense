package calibrate

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const (
	TOMLSentinelBegin = "# BEGIN TELESENSE MANAGED"
	TOMLSentinelEnd   = "# END TELESENSE MANAGED"
	MDSentinelBegin   = "<!-- BEGIN TELESENSE MANAGED -->"
	MDSentinelEnd     = "<!-- END TELESENSE MANAGED -->"
	BackupSuffix      = ".telesense.bak"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// stripUTF8BOM removes a leading UTF-8 BOM if present.
func stripUTF8BOM(b []byte) []byte {
	return bytes.TrimPrefix(b, utf8BOM)
}

// writeFileAtomicNoBOM writes data strictly as UTF-8 without BOM using temp file + rename.
func writeFileAtomicNoBOM(path string, data []byte, perm os.FileMode) error {
	data = stripUTF8BOM(data)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".telesense-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp to %s: %w", path, err)
	}
	return nil
}

// EnsureImmutableBackup creates <path>.telesense.bak once if path exists and backup does not yet exist.
// Existing backups are never overwritten.
func EnsureImmutableBackup(path string) (bool, error) {
	bakPath := path + BackupSuffix
	if _, err := os.Stat(bakPath); err == nil {
		return false, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := writeFileAtomicNoBOM(bakPath, data, 0o600); err != nil {
		return false, err
	}
	return true, nil
}

// UpsertSentinelBlock replaces or appends the section delimited by beginMarker..endMarker.
func UpsertSentinelBlock(existing, beginMarker, endMarker, managedBody string) string {
	block := beginMarker + "\n" + strings.TrimSpace(managedBody) + "\n" + endMarker
	start := strings.Index(existing, beginMarker)
	end := strings.Index(existing, endMarker)
	if start >= 0 && end > start {
		after := existing[end+len(endMarker):]
		return existing[:start] + block + after
	}
	trimmed := strings.TrimRight(existing, "\r\n")
	if trimmed == "" {
		return block + "\n"
	}
	return trimmed + "\n\n" + block + "\n"
}

// RemoveSentinelBlock strips the section delimited by beginMarker..endMarker if present.
func RemoveSentinelBlock(existing, beginMarker, endMarker string) (string, bool) {
	start := strings.Index(existing, beginMarker)
	end := strings.Index(existing, endMarker)
	if start < 0 || end < start {
		return existing, false
	}
	before := strings.TrimRight(existing[:start], "\r\n")
	after := strings.TrimLeft(existing[end+len(endMarker):], "\r\n")
	if before == "" && after == "" {
		return "", true
	}
	if before == "" {
		return after, true
	}
	if after == "" {
		return before + "\n", true
	}
	return before + "\n\n" + after, true
}

// ValidateTOML ensures data parses cleanly with pelletier/go-toml/v2.
func ValidateTOML(data []byte) error {
	var parsed map[string]any
	if err := toml.Unmarshal(data, &parsed); err != nil {
		return fmt.Errorf("invalid TOML after sentinel merge: %w", err)
	}
	return nil
}
