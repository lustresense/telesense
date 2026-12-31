package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lustresense/telesense/internal/app"
	"github.com/lustresense/telesense/internal/core"
)

const appVersion = app.Version

// InstallOptions configures a self-contained, zero-C-trash TeleSense install.
type InstallOptions struct {
	InstallDir      string
	EnableAutostart bool
	LaunchAfter     bool
	CLIBinary       []byte
	AppBinary       []byte
	SelfBinary      []byte
}

// InstallResult describes the installed file layout inside InstallDir.
type InstallResult struct {
	InstallDir    string
	DataDir       string
	CLIPath       string
	AppPath       string
	MarkerPath    string
	UninstallPath string
}

// NormalizeInstallDir validates and normalizes a user-selected install directory.
// If the user selects a bare Windows drive root (e.g. "D:\" or "D:"), it appends "TeleSense"
// so files are never scattered directly into the root of a drive.
func NormalizeInstallDir(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	p = strings.Trim(p, `"'`)
	if p == "" {
		return "", errors.New("folder instalasi tidak boleh kosong")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("path instalasi tidak valid")
	}
	// Handle bare Windows drive letter like "D:" or "D:\" or "D:/" on any OS.
	if len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':' {
		rest := strings.TrimLeft(p[2:], `\/`)
		if rest == "" {
			return string(p[0]) + `:\TeleSense`, nil
		}
		// Reject parent traversal segments in Windows paths.
		for _, seg := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
			if seg == ".." {
				return "", errors.New("path instalasi tidak boleh mengandung '..'")
			}
		}
		cleaned := strings.ReplaceAll(p, "/", `\`)
		cleaned = strings.TrimRight(cleaned, `\`)
		return cleaned, nil
	}

	if !filepath.IsAbs(p) {
		return "", errors.New("path instalasi harus berupa path absolut (contoh: D:\\TeleSense)")
	}
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return "", errors.New("path instalasi tidak boleh mengandung '..'")
		}
	}
	clean := filepath.Clean(p)
	if clean == "/" || clean == `\` {
		return "", errors.New("tidak boleh menginstal langsung ke root drive")
	}
	return clean, nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// Install extracts TeleSense binaries and initializes the co-located .telesense
// data directory + telesense.home marker strictly inside InstallDir.
// Zero temporary or data files are written outside InstallDir.
func Install(opts InstallOptions, onProgress func(pct int, status string)) (*InstallResult, error) {
	report := func(pct int, msg string) {
		if onProgress != nil {
			onProgress(pct, msg)
		}
	}

	installDir, err := NormalizeInstallDir(opts.InstallDir)
	if err != nil {
		return nil, err
	}
	if len(opts.CLIBinary) == 0 || len(opts.AppBinary) == 0 {
		return nil, errors.New("payload binary TeleSense tidak lengkap di dalam installer")
	}

	report(10, "Menyiapkan folder instalasi...")
	if info, lerr := os.Lstat(installDir); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("folder instalasi tidak boleh berupa symlink")
	}
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return nil, fmt.Errorf("gagal membuat folder instalasi: %w", err)
	}

	cliPath := filepath.Join(installDir, "telesense.exe")
	appPath := filepath.Join(installDir, "telesense-app.exe")
	markerPath := filepath.Join(installDir, core.PortableHomeMarkerFile)
	dataDir := filepath.Join(installDir, ".telesense")
	uninstallPath := filepath.Join(installDir, "uninstall.exe")

	report(35, "Menyalin telesense.exe...")
	if err := writeFileAtomicInDir(installDir, cliPath, opts.CLIBinary, 0o755); err != nil {
		return nil, fmt.Errorf("gagal menulis telesense.exe: %w", err)
	}

	report(60, "Menyalin telesense-app.exe...")
	if err := writeFileAtomicInDir(installDir, appPath, opts.AppBinary, 0o755); err != nil {
		return nil, fmt.Errorf("gagal menulis telesense-app.exe: %w", err)
	}

	report(75, "Menyiapkan folder data .telesense (lokal di folder instalasi)...")
	if info, lerr := os.Lstat(dataDir); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("folder .telesense tidak boleh berupa symlink")
	}
	if err := core.EnsureHomeLayout(dataDir); err != nil {
		return nil, fmt.Errorf("gagal membuat struktur .telesense: %w", err)
	}
	if err := writeFileAtomicInDir(installDir, markerPath, []byte(".telesense\n"), 0o600); err != nil {
		return nil, fmt.Errorf("gagal menulis %s: %w", core.PortableHomeMarkerFile, err)
	}

	if len(opts.SelfBinary) > 0 {
		report(88, "Menyiapkan uninstaller...")
		if err := writeFileAtomicInDir(installDir, uninstallPath, opts.SelfBinary, 0o755); err != nil {
			return nil, fmt.Errorf("gagal menulis uninstall.exe: %w", err)
		}
	} else {
		uninstallPath = ""
	}

	report(100, "Instalasi selesai.")
	return &InstallResult{
		InstallDir:    installDir,
		DataDir:       dataDir,
		CLIPath:       cliPath,
		AppPath:       appPath,
		MarkerPath:    markerPath,
		UninstallPath: uninstallPath,
	}, nil
}

// UninstallFiles removes installed binaries and marker file inside installDir.
// If removeData is true, it also removes the co-located .telesense directory.
func UninstallFiles(installDir string, removeData bool) error {
	clean, err := NormalizeInstallDir(installDir)
	if err != nil {
		return err
	}
	for _, name := range []string{"telesense.exe", "telesense-app.exe", core.PortableHomeMarkerFile} {
		p := filepath.Join(clean, name)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("gagal menghapus %s: %w", name, err)
		}
	}
	if removeData {
		dataDir := filepath.Join(clean, ".telesense")
		if info, err := os.Lstat(dataDir); err == nil && info.Mode()&os.ModeSymlink == 0 {
			if err := os.RemoveAll(dataDir); err != nil {
				return fmt.Errorf("gagal menghapus .telesense: %w", err)
			}
		}
	}
	return nil
}

func writeFileAtomicInDir(dir, targetPath string, data []byte, perm os.FileMode) error {
	if info, err := os.Lstat(targetPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("menolak menimpa symlink: %s", targetPath)
	}
	tmp, err := os.CreateTemp(dir, ".ts-install-*.tmp")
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
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, targetPath); err != nil {
		// On Windows, Rename fails if target exists; remove target then rename.
		_ = os.Remove(targetPath)
		if err2 := os.Rename(tmpName, targetPath); err2 != nil {
			return err2
		}
	}
	cleanup = false
	return nil
}
