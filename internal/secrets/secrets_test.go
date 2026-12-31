package secrets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestStoreSaveAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	s := NewStore(dir)

	_, err := s.Load()
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist on empty store, got %v", err)
	}

	want := &Bundle{
		TelegramBotToken: "123456789:ABCdefGHIjklMNOpqrSTUvwxYZ0123456789",
		MCPBearerToken:   "mcp-bearer-token-value",
		Extra: map[string]string{
			"OPENAI_API_KEY": "sk-test-123",
		},
	}
	if err := s.Save(want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if got.TelegramBotToken != want.TelegramBotToken ||
		got.MCPBearerToken != want.MCPBearerToken ||
		got.Extra["OPENAI_API_KEY"] != want.Extra["OPENAI_API_KEY"] {
		t.Fatalf("bundle mismatch: got %+v, want %+v", got, want)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "secrets.bin"))
	if err != nil {
		t.Fatalf("read secrets.bin: %v", err)
	}
	if string(raw) == want.TelegramBotToken {
		t.Fatal("secrets.bin must be encrypted")
	}
}

func TestSecretsConcurrentFirstSaveSingleMasterKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	s := NewStore(dir)

	const workers = 10
	errs := make(chan error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			<-start
			errs <- s.Save(&Bundle{
				TelegramBotToken: fmt.Sprintf("token-%d", i),
			})
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Save failed: %v", err)
		}
	}

	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load after concurrent Save failed: %v", err)
	}
	if got.TelegramBotToken == "" {
		t.Fatal("expected non-empty TelegramBotToken after concurrent Save")
	}
}

func TestSecretsRejectsSymlinkAndInsecureDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission and O_NOFOLLOW test")
	}

	// 1. Reject insecure directory mode (0755).
	insecureDir := filepath.Join(t.TempDir(), "secrets-0755")
	if err := os.Mkdir(insecureDir, 0o755); err != nil {
		t.Fatalf("mkdir insecure dir: %v", err)
	}
	if err := os.Chmod(insecureDir, 0o755); err != nil {
		t.Fatalf("chmod insecure dir: %v", err)
	}
	sInsecure := NewStore(insecureDir)
	if err := sInsecure.Save(&Bundle{TelegramBotToken: "tok"}); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on Save with 0755 dir, got %v", err)
	}
	if _, err := sInsecure.Load(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on Load with 0755 dir, got %v", err)
	}

	// 2. Reject symlink for master.key and secrets.bin.
	dir := filepath.Join(t.TempDir(), "secrets")
	s := NewStore(dir)
	if err := s.Save(&Bundle{TelegramBotToken: "tok"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	realDir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	realKey := filepath.Join(realDir, "real-master.key")
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read master.key: %v", err)
	}
	if err := os.WriteFile(realKey, keyBytes, 0o600); err != nil {
		t.Fatalf("write real master.key: %v", err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("remove master.key: %v", err)
	}
	if err := os.Symlink(realKey, keyPath); err != nil {
		t.Fatalf("symlink master.key: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on Load with symlink master.key, got %v", err)
	}
	if err := s.Save(&Bundle{TelegramBotToken: "tok2"}); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on Save with symlink master.key, got %v", err)
	}

	// Restore regular master.key and symlink secrets.bin.
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("remove master.key symlink: %v", err)
	}
	if err := os.WriteFile(keyPath, keyBytes, 0o600); err != nil {
		t.Fatalf("restore master.key: %v", err)
	}
	secPath := filepath.Join(dir, "secrets.bin")
	realSec := filepath.Join(realDir, "real-secrets.bin")
	secBytes, err := os.ReadFile(secPath)
	if err != nil {
		t.Fatalf("read secrets.bin: %v", err)
	}
	if err := os.WriteFile(realSec, secBytes, 0o600); err != nil {
		t.Fatalf("write real secrets.bin: %v", err)
	}
	if err := os.Remove(secPath); err != nil {
		t.Fatalf("remove secrets.bin: %v", err)
	}
	if err := os.Symlink(realSec, secPath); err != nil {
		t.Fatalf("symlink secrets.bin: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on Load with symlink secrets.bin, got %v", err)
	}
}
