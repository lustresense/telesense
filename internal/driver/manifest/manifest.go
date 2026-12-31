package manifest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/driver"
	"github.com/pelletier/go-toml/v2"
)

// Manifest defines a declarative harness driver loaded from TOML.
type Manifest struct {
	Name                 string            `toml:"name" json:"name"`
	DisplayName          string            `toml:"display_name" json:"display_name"`
	Binary               string            `toml:"binary" json:"binary"`
	Mode                 string            `toml:"mode" json:"mode"` // persistent_stream | turn_per_process
	Args                 []string          `toml:"args" json:"args"`
	ResumeArgs           []string          `toml:"resume_args,omitempty" json:"resume_args,omitempty"`
	SmokeArgs            []string          `toml:"smoke_args,omitempty" json:"smoke_args,omitempty"`
	Env                  map[string]string `toml:"env,omitempty" json:"env,omitempty"`
	OutputMode           string            `toml:"output_mode,omitempty" json:"output_mode,omitempty"` // jsonl | plain
	SupportsMCP          bool              `toml:"supports_mcp,omitempty" json:"supports_mcp,omitempty"`
	SupportsSystemPrompt bool              `toml:"supports_system_prompt,omitempty" json:"supports_system_prompt,omitempty"`
	Version              string            `toml:"version,omitempty" json:"version,omitempty"`
	Description          string            `toml:"description,omitempty" json:"description,omitempty"`
}

// Driver wraps a validated Manifest as a driver.HarnessDriver.
type Driver struct {
	Manifest Manifest
}

// New creates a Driver from a Manifest.
func New(m Manifest) *Driver {
	return &Driver{Manifest: m}
}

func (d *Driver) Name() string {
	return strings.ToLower(strings.TrimSpace(d.Manifest.Name))
}

func containsPlaceholder(args []string, placeholder string) bool {
	for _, a := range args {
		if strings.Contains(a, placeholder) {
			return true
		}
	}
	return false
}

func (d *Driver) Capabilities() driver.Capabilities {
	mode := driver.ModeTurnPerProcess
	if d.Manifest.Mode == string(driver.ModePersistentStream) {
		mode = driver.ModePersistentStream
	}
	display := d.Manifest.DisplayName
	if display == "" {
		display = d.Manifest.Name
	}
	supportsSysPrompt := d.Manifest.SupportsSystemPrompt ||
		containsPlaceholder(d.Manifest.Args, "{{system_prompt}}") ||
		containsPlaceholder(d.Manifest.ResumeArgs, "{{system_prompt}}")
	return driver.Capabilities{
		Name:                 d.Name(),
		DisplayName:          display,
		Mode:                 mode,
		BinaryName:           d.Manifest.Binary,
		SupportsResume:       len(d.Manifest.ResumeArgs) > 0,
		SupportsMCP:          d.Manifest.SupportsMCP,
		SupportsStreaming:    true,
		SupportsCancel:       true,
		SupportsSystemPrompt: supportsSysPrompt,
	}
}

// RenderArgs expands allowed placeholders inside arg templates.
// When a template containing a placeholder expands to empty, both the placeholder
// and any immediately preceding flag token (e.g. --session, --model) are dropped.
// Combined flag=placeholder tokens (e.g. --model={{model}}, -m={{model}}) are also
// dropped when the value after '=' expands to empty.
func RenderArgs(templates []string, req driver.SpawnRequest) []string {
	replacer := strings.NewReplacer(
		"{{prompt}}", req.Prompt,
		"{{session_id}}", req.SessionID,
		"{{workdir}}", req.Workdir,
		"{{model}}", req.Model,
		"{{mcp_config}}", req.MCPConfigPath,
		"{{system_prompt}}", req.SystemPrompt,
	)
	out := make([]string, 0, len(templates)+len(req.ExtraArgs))
	for _, tpl := range templates {
		rendered := replacer.Replace(tpl)
		if rendered == "" && strings.Contains(tpl, "{{") {
			if len(out) > 0 && strings.HasPrefix(out[len(out)-1], "-") && out[len(out)-1] != "--" {
				out = out[:len(out)-1]
			}
			continue
		}
		if strings.HasPrefix(tpl, "-") {
			if _, valTpl, ok := strings.Cut(tpl, "="); ok && strings.Contains(valTpl, "{{") {
				if _, renderedVal, ok := strings.Cut(rendered, "="); ok && renderedVal == "" {
					continue
				}
			}
		}
		out = append(out, rendered)
	}
	out = append(out, req.ExtraArgs...)
	return out
}

func (d *Driver) buildEnv(extra []string) []string {
	env := make([]string, 0, len(d.Manifest.Env)+len(extra))
	for k, v := range d.Manifest.Env {
		env = append(env, k+"="+v)
	}
	env = append(env, extra...)
	return env
}

func (d *Driver) BuildArgs(req driver.SpawnRequest) []string {
	templates := d.Manifest.Args
	if req.Resume && req.SessionID != "" && len(d.Manifest.ResumeArgs) > 0 {
		templates = d.Manifest.ResumeArgs
	}
	return RenderArgs(templates, req)
}

func (d *Driver) Start(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (driver.SessionHandle, error) {
	bin, err := driver.ResolveBinary(req.BinaryPath, d.Manifest.Binary)
	if err != nil {
		return nil, err
	}
	req.ExtraEnv = d.buildEnv(req.ExtraEnv)
	args := d.BuildArgs(req)
	encodePrompt := func(prompt string) ([]byte, error) {
		return []byte(prompt + "\n"), nil
	}
	ps, err := driver.StartProcessSession(ctx, bin, args, req, d.ParseLine, encodePrompt, nil, sink)
	if err != nil {
		return nil, err
	}
	if d.Capabilities().Mode == driver.ModeTurnPerProcess {
		_ = ps.CloseStdin()
	} else if req.Prompt != "" {
		if err := ps.SendPrompt(ctx, req.Prompt); err != nil {
			_ = ps.Close()
			return nil, err
		}
	}
	return ps, nil
}

func (d *Driver) RunTurn(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (*driver.TurnEvent, error) {
	if d.Capabilities().Mode == driver.ModePersistentStream {
		h, err := d.Start(ctx, req, sink)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		waitErr := h.Wait(ctx)
		if ps, ok := h.(*driver.ProcessSession); ok {
			if res := ps.LastResult(); res != nil {
				return res, waitErr
			}
		}
		return &driver.TurnEvent{
			Type:      driver.EventTurnResult,
			SessionID: h.SessionID(),
			Timestamp: time.Now().UTC(),
		}, waitErr
	}
	bin, err := driver.ResolveBinary(req.BinaryPath, d.Manifest.Binary)
	if err != nil {
		return nil, err
	}
	req.ExtraEnv = d.buildEnv(req.ExtraEnv)
	return driver.RunSingleTurn(ctx, bin, d.BuildArgs(req), req, d.ParseLine, sink)
}

func (d *Driver) Cleanup(_ context.Context, _, _ string) error {
	return nil
}

func (d *Driver) ParseLine(line []byte) ([]driver.TurnEvent, error) {
	now := time.Now().UTC()
	raw := string(line)

	if d.Manifest.OutputMode == "plain" {
		return []driver.TurnEvent{{
			Type:      driver.EventTextDelta,
			Text:      raw,
			Timestamp: now,
			Raw:       raw,
		}}, nil
	}

	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		// Fall back to plain text line when a TOML harness emits non-JSON output.
		return []driver.TurnEvent{{
			Type:      driver.EventTextDelta,
			Text:      raw,
			Timestamp: now,
			Raw:       raw,
		}}, nil
	}

	text := ""
	for _, k := range []string{"text", "content", "delta", "message"} {
		if s, ok := obj[k].(string); ok && s != "" {
			text = s
			break
		}
	}
	sid, _ := obj["session_id"].(string)
	if sid == "" {
		sid, _ = obj["sessionId"].(string)
	}
	t, _ := obj["type"].(string)
	if t == "result" || t == "done" {
		isErr, _ := obj["is_error"].(bool)
		return []driver.TurnEvent{{
			Type:      driver.EventTurnResult,
			SessionID: sid,
			Text:      text,
			IsError:   isErr,
			Timestamp: now,
			Raw:       raw,
		}}, nil
	}
	if t == "error" {
		return []driver.TurnEvent{{
			Type:         driver.EventError,
			SessionID:    sid,
			IsError:      true,
			ErrorMessage: text,
			Timestamp:    now,
			Raw:          raw,
		}}, nil
	}
	if text == "" {
		return []driver.TurnEvent{{
			Type:      driver.EventRaw,
			SessionID: sid,
			Timestamp: now,
			Raw:       raw,
		}}, nil
	}
	return []driver.TurnEvent{{
		Type:      driver.EventTextDelta,
		SessionID: sid,
		Text:      text,
		Timestamp: now,
		Raw:       raw,
	}}, nil
}

// ParseTOML decodes a TOML manifest payload.
func ParseTOML(data []byte) (*Manifest, error) {
	var m Manifest
	if err := toml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("manifest: parse toml: %w", err)
	}
	if strings.TrimSpace(m.Name) == "" {
		return nil, fmt.Errorf("manifest: name is required")
	}
	if strings.TrimSpace(m.Binary) == "" {
		return nil, fmt.Errorf("manifest: binary is required")
	}
	if m.Mode == "" {
		m.Mode = string(driver.ModeTurnPerProcess)
	}
	if m.OutputMode == "" {
		m.OutputMode = "jsonl"
	}
	return &m, nil
}

// SaveAtomic writes a Manifest TOML file atomically via temp file + rename.
func SaveAtomic(path string, m Manifest) error {
	data, err := toml.Marshal(m)
	if err != nil {
		return fmt.Errorf("manifest: marshal toml: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("manifest: mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".telesense-manifest-*.tmp")
	if err != nil {
		return fmt.Errorf("manifest: create temp: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("manifest: write temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("manifest: close temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("manifest: rename: %w", err)
	}
	return nil
}

// DefaultDir returns <TELESENSE_HOME>/harnesses.
func DefaultDir() (string, error) {
	home, err := core.ResolveHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "harnesses"), nil
}

// LoadDir loads all *.toml manifests from dir. Non-existent dir returns empty slice, nil error.
func LoadDir(dir string) ([]*Driver, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Driver
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".toml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("manifest: read %s: %w", entry.Name(), err)
		}
		m, err := ParseTOML(data)
		if err != nil {
			return nil, fmt.Errorf("manifest: %s: %w", entry.Name(), err)
		}
		out = append(out, New(*m))
	}
	return out, nil
}

// ExtendedCatalog returns the built-in Extended 4 declarative harness manifests.
func ExtendedCatalog() []Manifest {
	return []Manifest{
		{
			Name:        "opencode",
			DisplayName: "OpenCode",
			Binary:      "opencode",
			Mode:        string(driver.ModeTurnPerProcess),
			Args:        []string{"run", "--format", "json", "--archived", "--", "{{prompt}}"},
			ResumeArgs:  []string{"run", "--format", "json", "--archived", "--session", "{{session_id}}", "--", "{{prompt}}"},
			OutputMode:  "jsonl",
			SupportsMCP: true,
			Description: "OpenCode CLI with --archived session handling",
		},
		{
			Name:        "aider",
			DisplayName: "Aider",
			Binary:      "aider",
			Mode:        string(driver.ModeTurnPerProcess),
			Args:        []string{"--message", "{{prompt}}", "--yes-always", "--no-stream"},
			SmokeArgs:   []string{"--dry-run", "--no-git", "--message", "{{prompt}}"},
			OutputMode:  "plain",
			SupportsMCP: false,
			Description: "Aider CLI with --dry-run --no-git smoke validation",
		},
		{
			Name:        "goose",
			DisplayName: "Goose",
			Binary:      "goose",
			Mode:        string(driver.ModeTurnPerProcess),
			Args:        []string{"run", "--text", "{{prompt}}"},
			ResumeArgs:  []string{"run", "--resume", "--session", "{{session_id}}", "--text", "{{prompt}}"},
			Env:         map[string]string{"GOOSE_DISABLE_KEYRING": "1"},
			OutputMode:  "jsonl",
			SupportsMCP: true,
			Description: "Goose CLI with GOOSE_DISABLE_KEYRING=1",
		},
		{
			Name:        "cline",
			DisplayName: "Cline",
			Binary:      "cline",
			Mode:        string(driver.ModeTurnPerProcess),
			Args:        []string{"--json", "--", "{{prompt}}"},
			Env:         map[string]string{"CLINE_TRUST_WORKSPACE": "1"},
			OutputMode:  "jsonl",
			SupportsMCP: true,
			Description: "Cline CLI with CLINE_TRUST_WORKSPACE=1",
		},
	}
}
