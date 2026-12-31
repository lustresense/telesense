//go:build !windows

package daemon

import (
	"strings"
	"testing"
)

func TestSystemdUnitEscaping(t *testing.T) {
	if _, err := escapeSystemdExecArg("/tmp/bad\nline"); err == nil {
		t.Fatal("expected error for newline in exePath")
	}
	if _, err := escapeSystemdExecArg("/tmp/bad\rline"); err == nil {
		t.Fatal("expected error for CR in exePath")
	}
	unit := RenderSystemdUnit(`/opt/My "App"/100%\telesense`)
	want := `ExecStart="/opt/My \"App\"/100%%\\telesense" daemon`
	if !strings.Contains(unit, want) {
		t.Fatalf("expected %q in unit:\n%s", want, unit)
	}
	for _, directive := range []string{
		`Environment="GOMEMLIMIT=128MiB"`,
		`TimeoutStopSec=15s`,
		`KillMode=control-group`,
		`UMask=0077`,
		`NoNewPrivileges=true`,
	} {
		if !strings.Contains(unit, directive) {
			t.Fatalf("expected directive %q in unit:\n%s", directive, unit)
		}
	}
}
