package tui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lustresense/telesense/internal/ui/web"
)

// ErrNotTTY is returned by Run when stdin/stdout are not interactive terminals
// and non-interactive mode was not explicitly requested.
var ErrNotTTY = errors.New("tui: stdin/stdout is not a TTY")

// Config supplies IO streams and callbacks for the interactive terminal UI.
type Config struct {
	In           io.Reader
	Out          io.Writer
	API          web.ControlAPI
	WebURLFunc   func() (string, error)
	SkipTTYCheck bool
}

// IsTTY reports whether f is a terminal character device.
func IsTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// Run launches the pure-Go stdlib interactive TeleSense terminal UI (`telesense ui`).
// Commands: [c] Calibrate, [d] Doctor, [s] Switch Engine, [w] Print Web UI URL, [q] Quit.
func Run(ctx context.Context, cfg Config) error {
	if cfg.API == nil {
		return errors.New("tui: ControlAPI is required")
	}
	if !cfg.SkipTTYCheck {
		if !IsTTY(os.Stdin) || !IsTTY(os.Stdout) {
			return ErrNotTTY
		}
	}
	if cfg.In == nil {
		cfg.In = os.Stdin
	}
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}

	reader := bufio.NewReader(cfg.In)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		snap, err := cfg.API.Status(ctx)
		if err != nil {
			fmt.Fprintf(cfg.Out, "Error loading status: %v\n", err)
		} else {
			render(cfg.Out, snap)
		}

		fmt.Fprint(cfg.Out, "\nCommand [c]alibrate [d]octor [s]witch [w]eb-url [q]uit > ")
		line, readErr := reader.ReadString('\n')
		cmd := strings.ToLower(strings.TrimSpace(line))
		if readErr != nil && cmd == "" {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}

		switch cmd {
		case "c", "calibrate":
			res, err := cfg.API.Calibrate(ctx, web.CalibrateRequest{})
			if err != nil {
				fmt.Fprintf(cfg.Out, "Calibrate failed: %v\n", err)
			} else {
				fmt.Fprintf(cfg.Out, "Calibrated %d file(s) (%d backup(s) created).\n", len(res.PatchedFiles), len(res.BackupsMade))
			}
		case "d", "doctor":
			checks, err := cfg.API.Doctor(ctx)
			if err != nil {
				fmt.Fprintf(cfg.Out, "Doctor failed: %v\n", err)
			} else {
				fmt.Fprintln(cfg.Out, "\n--- Doctor Health Checks ---")
				for _, ch := range checks {
					fmt.Fprintf(cfg.Out, "  [%-4s] %s: %s\n", strings.ToUpper(ch.Status), ch.Name, ch.Detail)
				}
			}
		case "s", "switch":
			if len(snap.AvailableCLIs) == 0 {
				fmt.Fprintln(cfg.Out, "No CLIs available to switch to.")
				continue
			}
			fmt.Fprintf(cfg.Out, "Available engines: %s\n", strings.Join(snap.AvailableCLIs, ", "))
			fmt.Fprint(cfg.Out, "Enter engine name: ")
			engLine, err := reader.ReadString('\n')
			if err != nil && strings.TrimSpace(engLine) == "" {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			eng := strings.TrimSpace(engLine)
			if eng == "" {
				fmt.Fprintln(cfg.Out, "Switch cancelled.")
				continue
			}
			if err := cfg.API.SwitchEngine(ctx, eng); err != nil {
				fmt.Fprintf(cfg.Out, "Switch failed: %v\n", err)
			} else {
				fmt.Fprintf(cfg.Out, "Switched active engine to %s.\n", eng)
			}
		case "w", "web", "web-url":
			if cfg.WebURLFunc == nil {
				fmt.Fprintln(cfg.Out, "Web UI URL is not available.")
			} else if u, err := cfg.WebURLFunc(); err != nil {
				fmt.Fprintf(cfg.Out, "Failed to mint Web UI URL: %v\n", err)
			} else {
				fmt.Fprintf(cfg.Out, "Web UI (60s single-use): %s\n", u)
			}
		case "q", "quit", "exit":
			fmt.Fprintln(cfg.Out, "Goodbye.")
			return nil
		case "":
			// Refresh dashboard on Enter.
		default:
			fmt.Fprintf(cfg.Out, "Unknown command: %q\n", cmd)
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func render(w io.Writer, s web.StatusSnapshot) {
	fmt.Fprintln(w, "\n========================================")
	title := "TeleSense Live Dashboard"
	if s.Version != "" {
		title += " (v" + s.Version + ")"
	}
	fmt.Fprintln(w, title)
	fmt.Fprintln(w, "========================================")

	if s.FirstRun {
		fmt.Fprintln(w, "First-Run Setup Required:")
		fmt.Fprintf(w, "  Bot Token Configured : %v\n", s.BotConfigured)
		fmt.Fprintf(w, "  Owner Paired         : %v\n", s.Paired)
		if s.PairingCode != "" {
			fmt.Fprintf(w, "  Pairing Code (/start): %s\n", s.PairingCode)
		}
		fmt.Fprintln(w, "  Tip: press [w] to open the First-Run Web Wizard.")
		fmt.Fprintln(w, "----------------------------------------")
	}

	engine := s.ActiveEngine
	if engine == "" {
		engine = "(none)"
	}
	session := s.SessionID
	if session == "" {
		session = "(none)"
	}
	gateway := s.GatewayStatus
	if gateway == "" {
		gateway = "unknown"
	}
	fmt.Fprintf(w, "  Engine          : %s\n", engine)
	fmt.Fprintf(w, "  Session ID      : %s\n", session)
	fmt.Fprintf(w, "  Status          : %s\n", gateway)
	fmt.Fprintf(w, "  RAM             : %.1f MB\n", s.RAMMB)
	fmt.Fprintf(w, "  Available CLIs  : %s\n", formatList(s.AvailableCLIs))
	fmt.Fprintf(w, "  Calibrated CLIs : %s\n", formatList(s.CalibratedCLIs))
}

func formatList(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}
