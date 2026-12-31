//go:build windows

package secrets

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const secretsFile = "secrets.bin"

func saveRaw(dir string, plain []byte) error {
	var inBlob windows.DataBlob
	if len(plain) > 0 {
		inBlob.Size = uint32(len(plain))
		inBlob.Data = &plain[0]
	}
	var outBlob windows.DataBlob
	if err := windows.CryptProtectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return fmt.Errorf("CryptProtectData: %w", err)
	}
	defer func() {
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	}()

	enc := unsafe.Slice(outBlob.Data, outBlob.Size)
	cp := make([]byte, len(enc))
	copy(cp, enc)

	secPath := filepath.Join(dir, secretsFile)
	if err := writeFileAtomic(secPath, cp, 0o600); err != nil {
		return fmt.Errorf("write secrets file: %w", err)
	}
	return nil
}

func loadRaw(dir string) ([]byte, error) {
	secPath := filepath.Join(dir, secretsFile)
	enc, err := os.ReadFile(secPath)
	if err != nil {
		return nil, err
	}
	var inBlob windows.DataBlob
	if len(enc) > 0 {
		inBlob.Size = uint32(len(enc))
		inBlob.Data = &enc[0]
	}
	var outBlob windows.DataBlob
	if err := windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return nil, fmt.Errorf("CryptUnprotectData: %w", err)
	}
	defer func() {
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	}()

	dec := unsafe.Slice(outBlob.Data, outBlob.Size)
	plain := make([]byte, len(dec))
	copy(plain, dec)
	return plain, nil
}
