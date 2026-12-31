package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrInsecurePermissions is returned when key or secret files are accessible by group or others.
var ErrInsecurePermissions = errors.New("insecure secret file permissions: must be 0600 (no group/other access)")

// Bundle holds all sensitive credentials stored by TeleSense.
type Bundle struct {
	TelegramBotToken string            `json:"telegram_bot_token,omitempty"`
	MCPBearerToken   string            `json:"mcp_bearer_token,omitempty"`
	Extra            map[string]string `json:"extra,omitempty"`
}

// Store persists an encrypted Bundle in a configured directory.
type Store struct {
	dir string
}

// NewStore creates a Store rooted at dir.
func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

// Save encrypts and writes bundle to the store.
func (s *Store) Save(b *Bundle) error {
	if b == nil {
		b = &Bundle{}
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create secrets dir: %w", err)
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("marshal secrets bundle: %w", err)
	}
	return saveRaw(s.dir, plain)
}

// Load reads and decrypts the stored Bundle.
// Returns os.ErrNotExist if no secrets file exists yet.
func (s *Store) Load() (*Bundle, error) {
	plain, err := loadRaw(s.dir)
	if err != nil {
		return nil, err
	}
	var b Bundle
	if err := json.Unmarshal(plain, &b); err != nil {
		return nil, fmt.Errorf("unmarshal secrets bundle: %w", err)
	}
	return &b, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-secret-*")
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
	if err := tmp.Chmod(perm); err != nil {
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
