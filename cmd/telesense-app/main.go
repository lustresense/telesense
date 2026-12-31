package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lustresense/telesense/internal/app"
	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/daemon"
	"github.com/lustresense/telesense/internal/hostctx"
	"github.com/lustresense/telesense/internal/ui/tray"
)

func main() {
	os.Exit(run())
}

func run() int {
	// Guard: if a CLI hook or mcp-stdio config invokes telesense-app.exe with a subcommand
	// (e.g. "hook agy pre-tool-use"), NEVER trigger SendShowUI / open a browser tab;
	// transparently delegate to sibling telesense.exe.
	if len(os.Args) > 1 {
		first := strings.TrimSpace(os.Args[1])
		if first != "" && first != "--autostart" && first != "--minimized" && first != "--open-ui" && first != "daemon" {
			return forwardToCLI(os.Args[1:])
		}
	}

	core.LoadDotEnvDefaults()

	autostartMode := false
	for _, arg := range os.Args[1:] {
		if arg == "--autostart" || arg == "--minimized" {
			autostartMode = true
		}
	}

	tsHome, err := core.ResolveHomeDir()
	if err != nil {
		showStartupError("TeleSense", fmt.Sprintf("Gagal membaca folder data TeleSense:\n%v", err))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a, err := app.New(app.Config{
		HomeDir: tsHome,
	})
	if err != nil {
		if errors.Is(err, hostctx.ErrAlreadyRunning) {
			_ = daemon.SendShowUI()
			return 0
		}
		showStartupError("TeleSense", fmt.Sprintf("Gagal memulai TeleSense:\n%v\n\nFolder data: %s", err, tsHome))
		return 1
	}
	if err := a.Start(ctx); err != nil {
		showStartupError("TeleSense", fmt.Sprintf("Gagal menjalankan layanan TeleSense:\n%v\n\nFolder data: %s", err, tsHome))
		return 1
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = a.Close(sctx)
	}()

	openDashboard := func() {
		if a.Web == nil {
			return
		}
		url := a.Web.BaseURL()
		if url != "" {
			url = url + "/ui"
		} else if bu, err := a.Web.BootstrapURL(); err == nil {
			url = bu
		}
		if url != "" {
			_ = daemon.OpenBrowser(url)
		}
	}

	go func() {
		_ = daemon.ListenShowUI(ctx, openDashboard)
	}()

	// Open Web Console automatically whenever launched interactively (not Windows boot autostart).
	if !autostartMode {
		go openDashboard()
	}

	var openUI func() (string, error)
	if a.Web != nil {
		openUI = func() (string, error) {
			if base := a.Web.BaseURL(); base != "" {
				return base + "/ui", nil
			}
			return a.Web.BootstrapURL()
		}
	}
	_ = tray.Run(ctx, tray.Config{
		Tooltip:   "TeleSense v" + app.Version,
		OpenUIURL: openUI,
		OnQuit:    stop,
	})
	return 0
}

func forwardToCLI(args []string) int {
	exe, err := os.Executable()
	if err != nil {
		return 1
	}
	cliName := "telesense"
	if strings.HasSuffix(strings.ToLower(exe), ".exe") {
		cliName = "telesense.exe"
	}
	cliPath := filepath.Join(filepath.Dir(exe), cliName)
	cmd := exec.Command(cliPath, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}
