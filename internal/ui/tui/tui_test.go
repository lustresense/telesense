package tui

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/lustresense/telesense/internal/ui/web"
)

type mockAPI struct {
	engine     string
	calibrated bool
	doctored   bool
}

func (m *mockAPI) Status(context.Context) (web.StatusSnapshot, error) {
	return web.StatusSnapshot{
		FirstRun:       true,
		ActiveEngine:   m.engine,
		SessionID:      "sess-1",
		RAMMB:          14.2,
		GatewayStatus:  "running",
		PairingCode:    "123456",
		AvailableCLIs:  []string{"claude", "codex"},
		CalibratedCLIs: []string{"claude"},
		Version:        "0.0.1",
	}, nil
}

func (m *mockAPI) Pair(context.Context, web.PairRequest) (web.PairResponse, error) {
	return web.PairResponse{PairingCode: "123456"}, nil
}

func (m *mockAPI) Calibrate(context.Context, web.CalibrateRequest) (web.CalibrateResponse, error) {
	m.calibrated = true
	return web.CalibrateResponse{PatchedFiles: []string{"a.json"}, BackupsMade: []string{"a.json.telesense.bak"}}, nil
}

func (m *mockAPI) AutoRakit(context.Context, web.AutoRakitRequest) (web.AutoRakitResponse, error) {
	return web.AutoRakitResponse{}, nil
}

func (m *mockAPI) Doctor(context.Context) ([]web.DoctorCheck, error) {
	m.doctored = true
	return []web.DoctorCheck{{Name: "hub.db", Status: "ok", Detail: "quick_check ok"}}, nil
}

func (m *mockAPI) SwitchEngine(_ context.Context, engine string) error {
	m.engine = engine
	return nil
}

func (m *mockAPI) SaveToken(context.Context, string) error { return nil }

func TestTUICommands(t *testing.T) {
	api := &mockAPI{engine: "claude"}
	var out bytes.Buffer
	in := strings.NewReader("c\nd\ns\ncodex\nw\nq\n")

	err := Run(context.Background(), Config{
		In:           in,
		Out:          &out,
		API:          api,
		SkipTTYCheck: true,
		WebURLFunc: func() (string, error) {
			return "http://127.0.0.1:54321/ui?token=abc", nil
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !api.calibrated {
		t.Fatalf("expected calibrate to be called")
	}
	if !api.doctored {
		t.Fatalf("expected doctor to be called")
	}
	if api.engine != "codex" {
		t.Fatalf("expected engine switched to codex, got %q", api.engine)
	}
	got := out.String()
	for _, want := range []string{
		"First-Run Setup Required",
		"123456",
		"Calibrated 1 file(s)",
		"quick_check ok",
		"Switched active engine to codex",
		"http://127.0.0.1:54321/ui?token=abc",
		"Goodbye.",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("output missing %q:\n%s", want, got)
		}
	}
}
