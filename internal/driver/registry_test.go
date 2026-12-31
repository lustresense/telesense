package driver

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

type stubDriver struct{ name string }

func (s stubDriver) Name() string               { return s.name }
func (s stubDriver) Capabilities() Capabilities { return Capabilities{Name: s.name} }
func (s stubDriver) Start(context.Context, SpawnRequest, AbsorbSink) (SessionHandle, error) {
	return nil, nil
}
func (s stubDriver) RunTurn(context.Context, SpawnRequest, AbsorbSink) (*TurnEvent, error) {
	return nil, nil
}
func (s stubDriver) Cleanup(context.Context, string, string) error { return nil }
func (s stubDriver) ParseLine([]byte) ([]TurnEvent, error)         { return nil, nil }

func TestRegistryHotReload(t *testing.T) {
	reg := NewRegistry()
	var changes int
	reg.OnChange(func() { changes++ })

	if err := reg.Register(stubDriver{name: "omp"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, ok := reg.Get("OMP"); !ok {
		t.Fatalf("expected case-insensitive lookup")
	}

	added, updated, removed, err := reg.Reload([]HarnessDriver{
		stubDriver{name: "omp"},
		stubDriver{name: "claude"},
	}, true)
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if len(added) != 1 || added[0] != "claude" {
		t.Fatalf("unexpected added: %v", added)
	}
	if len(updated) != 1 || updated[0] != "omp" {
		t.Fatalf("unexpected updated: %v", updated)
	}
	if len(removed) != 0 {
		t.Fatalf("unexpected removed: %v", removed)
	}
	if changes != 2 {
		t.Fatalf("expected 2 change notifications, got %d", changes)
	}
}

func TestJunctionOrSymlinkSafety(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	marker := filepath.Join(target, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write marker: %v", err)
	}

	link := filepath.Join(tmp, "link")
	if err := CreateJunctionOrSymlink(link, target); err != nil {
		t.Fatalf("CreateJunctionOrSymlink: %v", err)
	}
	ok, err := IsJunctionOrSymlink(link)
	if err != nil || !ok {
		t.Fatalf("expected link to be detected, ok=%v err=%v", ok, err)
	}
	if err := RemoveJunctionOrSymlink(link); err != nil {
		t.Fatalf("RemoveJunctionOrSymlink: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("target contents must remain intact: %v", err)
	}
	if err := RemoveJunctionOrSymlink(target); err == nil {
		t.Fatalf("expected refusal when removing a real directory")
	}
}
