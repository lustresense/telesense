package store

import (
	"strings"
	"testing"
)

func TestBuildSQLiteDSN_WindowsDriveLetter(t *testing.T) {
	dsn := buildSQLiteDSN(`D:\TeleSense\.telesense\hub.db`)
	if !strings.HasPrefix(dsn, "file:///D:/TeleSense/.telesense/hub.db?") {
		t.Fatalf("unexpected Windows DSN: %q", dsn)
	}
	ro := buildSQLiteReadOnlyDSN(`E:\Apps\My TeleSense\.telesense\hub.db`)
	if !strings.HasPrefix(ro, "file:///E:/Apps/My%20TeleSense/.telesense/hub.db?") {
		t.Fatalf("unexpected Windows read-only DSN: %q", ro)
	}
	unix := buildSQLiteDSN("/home/user/.telesense/hub.db")
	if !strings.HasPrefix(unix, "file:///home/user/.telesense/hub.db?") {
		t.Fatalf("unexpected Unix DSN: %q", unix)
	}
}
