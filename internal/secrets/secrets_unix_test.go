//go:build !windows

package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreRejectsInsecurePerms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	s := NewStore(dir)
	if err := s.Save(&Bundle{TelegramBotToken: "tok"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	keyPath := filepath.Join(dir, masterKeyFile)
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod master.key: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions for master.key 0644, got %v", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("restore master.key: %v", err)
	}

	secPath := filepath.Join(dir, secretsFile)
	if err := os.Chmod(secPath, 0o640); err != nil {
		t.Fatalf("chmod secrets.bin: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions for secrets.bin 0640, got %v", err)
	}
}
