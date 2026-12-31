//go:build !windows

package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	masterKeyFile = "master.key"
	secretsFile   = "secrets.bin"
	lockFile      = ".secrets.lock"
	keySize       = 32
)

func checkDirStrictPerm(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ErrInsecurePermissions, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("secrets path %s is not a directory", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o", ErrInsecurePermissions, dir, info.Mode().Perm())
	}
	return nil
}

func readFileStrictNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrInsecurePermissions, path)
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInsecurePermissions, path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o", ErrInsecurePermissions, path, info.Mode().Perm())
	}
	return io.ReadAll(f)
}

func readMasterKey(keyPath string) ([]byte, error) {
	key, err := readFileStrictNoFollow(keyPath)
	if err != nil {
		return nil, err
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("invalid master key length: got %d, want %d", len(key), keySize)
	}
	return key, nil
}

func loadOrCreateMasterKey(dir string) ([]byte, error) {
	keyPath := filepath.Join(dir, masterKeyFile)
	if key, err := readMasterKey(keyPath); err == nil {
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	lockPath := filepath.Join(dir, lockFile)
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrInsecurePermissions, lockPath)
		}
		return nil, fmt.Errorf("open secrets lock: %w", err)
	}
	defer func() { _ = lf.Close() }()

	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return nil, fmt.Errorf("lock secrets dir: %w", err)
	}
	defer func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) }()

	if key, err := readMasterKey(keyPath); err == nil {
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key := make([]byte, keySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}

	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return readMasterKey(keyPath)
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrInsecurePermissions, keyPath)
		}
		return nil, fmt.Errorf("create master key: %w", err)
	}

	writeOK := false
	defer func() {
		if !writeOK {
			_ = f.Close()
			_ = os.Remove(keyPath)
		}
	}()
	if _, err := f.Write(key); err != nil {
		return nil, fmt.Errorf("write master key: %w", err)
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("sync master key: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close master key: %w", err)
	}
	writeOK = true
	return key, nil
}

func saveRaw(dir string, plain []byte) error {
	if err := checkDirStrictPerm(dir); err != nil {
		return err
	}
	key, err := loadOrCreateMasterKey(dir)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	secPath := filepath.Join(dir, secretsFile)
	if err := writeFileAtomic(secPath, sealed, 0o600); err != nil {
		return fmt.Errorf("write secrets file: %w", err)
	}
	return nil
}

func loadRaw(dir string) ([]byte, error) {
	if err := checkDirStrictPerm(dir); err != nil {
		return nil, err
	}
	secPath := filepath.Join(dir, secretsFile)
	data, err := readFileStrictNoFollow(secPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrInsecurePermissions) {
			return nil, err
		}
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	keyPath := filepath.Join(dir, masterKeyFile)
	key, err := readMasterKey(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrInsecurePermissions) {
			return nil, err
		}
		return nil, fmt.Errorf("read master key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return nil, errors.New("secrets ciphertext too short")
	}
	plain, err := gcm.Open(nil, data[:ns], data[ns:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt secrets: %w", err)
	}
	return plain, nil
}
