package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lustresense/telesense/internal/app"
	"github.com/lustresense/telesense/internal/calibrate"
	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/daemon"
	"github.com/lustresense/telesense/internal/learning"
	"github.com/lustresense/telesense/internal/mcpserver"
	"github.com/lustresense/telesense/internal/policy"
	"github.com/lustresense/telesense/internal/secrets"
	"github.com/lustresense/telesense/internal/ui/tui"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	core.LoadDotEnvDefaults()

	if len(args) == 0 {
		return cmdServe()
	}

	switch args[0] {
	case "--version", "-v", "version":
		fmt.Printf("telesense v%s\n", app.Version)
		return 0

	case "--help", "-h", "help":
		printUsage()
		return 0

	case "serve", "daemon":
		return cmdServe()

	case "ui":
		return cmdUI(args[1:])

	case "calibrate", "--calibrate":
		return cmdCalibrate()

	case "uncalibrate", "--uncalibrate":
		return cmdUncalibrate(args[1:])

	case "doctor":
		return cmdDoctor()

	case "service":
		return cmdService(args[1:])

	case "mcp-stdio":
		return cmdMCPStdio()

	case "hook":
		return cmdHook(args[1:])

	case "soul":
		return cmdSoul(args[1:])

	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Print(`TeleSense v0.0.1 — Pure-Go Multi-Harness Orchestrator

Usage:
  telesense [serve]                        Start headless daemon, MCP & Web UI
  telesense ui [--web]                     Launch interactive TUI or print Web UI URL
  telesense calibrate | --calibrate        Non-destructively calibrate installed CLIs
  telesense uncalibrate [--restore-bak]    Remove TeleSense sentinel blocks or restore backups
  telesense doctor                         Run runtime health diagnostics
  telesense service install|uninstall|status|restart
  telesense mcp-stdio                      Run stdio JSON-RPC proxy to loopback MCP
  telesense hook <harness> <event>         Run fail-closed policy hook handler
  telesense soul import <path>             Import SOUL/MEMORY/USER/skills from Hermes
  telesense --version                      Print version
`)
}

func telesenseHome() (string, string, error) {
	userHome, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	tsHome, err := core.ResolveHomeDir()
	if err != nil {
		return "", "", err
	}
	return userHome, tsHome, nil
}

func cmdServe() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	_, tsHome, err := telesenseHome()
	if err != nil {
		fmt.Fprintf(os.Stderr, "telesense: resolve home failed: %v\n", err)
		return 1
	}

	a, err := app.New(app.Config{HomeDir: tsHome})
	if err != nil {
		fmt.Fprintf(os.Stderr, "telesense: init failed: %v\n", err)
		return 1
	}
	if err := a.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "telesense: start failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "telesense v%s running (pid=%d)\n", app.Version, os.Getpid())

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.Close(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "telesense: shutdown warning: %v\n", err)
		return 1
	}
	return 0
}

func cmdUI(args []string) int {
	wantWeb := false
	for _, arg := range args {
		if arg == "--web" {
			wantWeb = true
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	_, tsHome, err := telesenseHome()
	if err != nil {
		fmt.Fprintf(os.Stderr, "telesense ui: resolve home failed: %v\n", err)
		return 1
	}

	a, err := app.New(app.Config{HomeDir: tsHome})
	if err != nil {
		fmt.Fprintf(os.Stderr, "telesense ui: init failed: %v\n", err)
		return 1
	}
	if err := a.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "telesense ui: start failed: %v\n", err)
		return 1
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = a.Close(sctx)
	}()

	if wantWeb {
		url, err := a.Web.BootstrapURL()
		if err != nil {
			fmt.Fprintf(os.Stderr, "telesense ui --web: %v\n", err)
			return 1
		}
		fmt.Println(url)
		_ = daemon.OpenBrowser(url)
		<-ctx.Done()
		return 0
	}

	if err := tui.Run(ctx, tui.Config{
		In:         os.Stdin,
		Out:        os.Stdout,
		API:        a,
		WebURLFunc: a.Web.BootstrapURL,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "telesense ui: %v\n", err)
		return 1
	}
	return 0
}

func cmdCalibrate() int {
	userHome, tsHome, err := telesenseHome()
	if err != nil {
		fmt.Fprintf(os.Stderr, "calibrate: %v\n", err)
		return 1
	}
	exeCmd := "telesense"
	if exe, exeErr := os.Executable(); exeErr == nil && strings.TrimSpace(exe) != "" {
		exeCmd = exe
	}
	res, err := calibrate.Calibrate(calibrate.Options{
		HomeDir:       userHome,
		TelesenseHome: tsHome,
		MCPCommand:    exeCmd,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "calibrate failed: %v\n", err)
		return 1
	}
	caps := calibrate.ScanAndProbe(context.Background(), calibrate.KnownHarnesses, calibrate.DefaultInstallRoots())
	capsPath := filepath.Join(tsHome, "capabilities.json")
	if err := calibrate.WriteCapabilitiesAtomic(capsPath, caps); err != nil {
		fmt.Fprintf(os.Stderr, "calibrate: warning writing capabilities.json: %v\n", err)
	}
	fmt.Printf("Calibrated %d file(s), created %d backup(s).\n", len(res.PatchedFiles), len(res.BackupsMade))
	for _, p := range res.PatchedFiles {
		fmt.Printf("  patched: %s\n", p)
	}
	return 0
}

func cmdUncalibrate(args []string) int {
	restoreBak := false
	for _, arg := range args {
		if arg == "--restore-bak" {
			restoreBak = true
		}
	}
	userHome, _, err := telesenseHome()
	if err != nil {
		fmt.Fprintf(os.Stderr, "uncalibrate: %v\n", err)
		return 1
	}
	reverted, err := calibrate.Uncalibrate(calibrate.Options{
		HomeDir: userHome,
	}, restoreBak)
	if err != nil {
		fmt.Fprintf(os.Stderr, "uncalibrate failed: %v\n", err)
		return 1
	}
	fmt.Printf("Uncalibrated %d file(s) (restore_bak=%v).\n", len(reverted), restoreBak)
	for _, p := range reverted {
		fmt.Printf("  reverted: %s\n", p)
	}
	return 0
}

func cmdDoctor() int {
	_, tsHome, err := telesenseHome()
	if err != nil {
		fmt.Fprintf(os.Stderr, "doctor: %v\n", err)
		return 1
	}
	checks := daemon.RunDoctor(context.Background(), daemon.DoctorOptions{
		HomeDir:    tsHome,
		DBPath:     filepath.Join(tsHome, "hub.db"),
		SecretsDir: filepath.Join(tsHome, "secrets"),
	})
	for _, ch := range checks {
		fmt.Printf("[%-4s] %s: %s\n", strings.ToUpper(ch.Status), ch.Name, ch.Detail)
	}
	return 0
}

func cmdService(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: telesense service install|uninstall|status|restart")
		return 2
	}
	switch args[0] {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "service install: %v\n", err)
			return 1
		}
		if err := daemon.InstallAutostart(exe); err != nil {
			fmt.Fprintf(os.Stderr, "service install: %v\n", err)
			return 1
		}
		fmt.Println("Installed TeleSense autostart service.")
		return 0

	case "uninstall":
		if err := daemon.UninstallAutostart(); err != nil {
			fmt.Fprintf(os.Stderr, "service uninstall: %v\n", err)
			return 1
		}
		fmt.Println("Uninstalled TeleSense autostart service.")
		return 0

	case "status":
		installed, err := daemon.IsAutostartInstalled()
		if err != nil {
			fmt.Fprintf(os.Stderr, "service status: %v\n", err)
			return 1
		}
		fmt.Printf("autostart installed: %v\n", installed)
		return 0

	case "restart":
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "service restart: %v\n", err)
			return 1
		}
		_ = daemon.UninstallAutostart()
		if err := daemon.InstallAutostart(exe); err != nil {
			fmt.Fprintf(os.Stderr, "service restart: %v\n", err)
			return 1
		}
		fmt.Println("Restarted TeleSense autostart service registration.")
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown service action: %s\n", args[0])
		return 2
	}
}

func cmdMCPStdio() int {
	_, tsHome, err := telesenseHome()
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-stdio: %v\n", err)
		return 1
	}
	token := os.Getenv("TELESENSE_MCP_TOKEN")
	if token == "" {
		st := secrets.NewStore(filepath.Join(tsHome, "secrets"))
		if b, loadErr := st.Load(); loadErr == nil && b != nil {
			token = b.MCPBearerToken
		}
	}
	rtPath := filepath.Join(tsHome, "runtime.json")
	if err := mcpserver.RunStdioProxy(context.Background(), rtPath, token, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "mcp-stdio: %v\n", err)
		return 1
	}
	return 0
}

func cmdHook(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: telesense hook <harness> <event>")
		return 2
	}
	var approveFn policy.ApprovalFunc
	if _, tsHome, err := telesenseHome(); err == nil {
		approveFn = newLoopbackApprovalFunc(tsHome)
	}
	// RunHookCLI always returns 0 with fail-closed JSON on stdout.
	return policy.RunHookCLI(args[0], args[1], os.Stdin, os.Stdout, approveFn)
}

func newLoopbackApprovalFunc(tsHome string) policy.ApprovalFunc {
	return func(ctx context.Context, req policy.ToolRequest, cls policy.Classification) (bool, error) {
		rtPath := filepath.Join(tsHome, "runtime.json")
		rawRT, err := os.ReadFile(rtPath)
		if err != nil {
			return false, fmt.Errorf("daemon offline (runtime.json unavailable): %w", err)
		}
		var rf app.RuntimeFile
		if err := json.Unmarshal(rawRT, &rf); err != nil {
			return false, fmt.Errorf("invalid runtime.json: %w", err)
		}
		approvalURL := strings.TrimSpace(rf.ApprovalURL)
		if approvalURL == "" {
			return false, fmt.Errorf("daemon runtime.json missing approval_url")
		}

		token := strings.TrimSpace(os.Getenv("TELESENSE_MCP_TOKEN"))
		if token == "" {
			st := secrets.NewStore(filepath.Join(tsHome, "secrets"))
			if b, loadErr := st.Load(); loadErr == nil && b != nil {
				token = strings.TrimSpace(b.MCPBearerToken)
			}
		}
		if token == "" {
			return false, fmt.Errorf("missing MCP bearer token for approval bridge")
		}

		payload := app.ApprovalRequest{
			Harness:        req.Harness,
			ToolName:       req.ToolName,
			Command:        req.Command,
			Args:           req.Args,
			Paths:          req.Paths,
			RawInput:       req.RawInput,
			BrainstormMode: req.BrainstormMode,
			LocalHostKind:  req.LocalHostKind,
			Reason:         cls.Reason,
			RuleID:         cls.RuleID,
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return false, fmt.Errorf("marshal approval request: %w", err)
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, approvalURL, bytes.NewReader(body))
		if err != nil {
			return false, fmt.Errorf("build approval request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", "Bearer "+token)

		hc := &http.Client{Timeout: policy.MaxApprovalWait}
		resp, err := hc.Do(httpReq)
		if err != nil {
			return false, fmt.Errorf("approval bridge unreachable: %w", err)
		}
		defer resp.Body.Close()

		var apr app.ApprovalResponse
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&apr)
		if resp.StatusCode != http.StatusOK {
			if decErr == nil && apr.Reason != "" {
				return false, fmt.Errorf("approval bridge status %d: %s", resp.StatusCode, apr.Reason)
			}
			return false, fmt.Errorf("approval bridge returned status %d", resp.StatusCode)
		}
		if decErr != nil {
			return false, fmt.Errorf("invalid approval bridge response: %w", decErr)
		}
		return apr.Approved, nil
	}
}

func cmdSoul(args []string) int {
	if len(args) < 2 || args[0] != "import" {
		fmt.Fprintln(os.Stderr, "usage: telesense soul import <path>")
		return 2
	}
	_, tsHome, err := telesenseHome()
	if err != nil {
		fmt.Fprintf(os.Stderr, "soul import: %v\n", err)
		return 1
	}
	report, err := learning.ImportFromHermes(args[1], tsHome, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "soul import failed: %v\n", err)
		return 1
	}
	fmt.Printf("Imported %d file(s), skipped %d existing file(s).\n", len(report.Copied), len(report.Skipped))
	return 0
}
