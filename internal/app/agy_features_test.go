package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lustresense/telesense/internal/store"
)

func openAppFeatureTestDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestProjects_DiscoveryAndTopicResolution(t *testing.T) {
	ctx := context.Background()
	db := openAppFeatureTestDB(t)
	home := t.TempDir()
	projectsDir := filepath.Join(home, "projects")
	repoA := filepath.Join(projectsDir, "my-app")
	repoB := filepath.Join(projectsDir, "unmarked")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoA, "go.mod"), []byte("module example.com/my-app\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	roots := DetectProjectRoots("", home)
	if len(roots) != 1 || roots[0] != projectsDir {
		t.Fatalf("expected [%s], got %v", projectsDir, roots)
	}

	cands := ListCandidateProjects("", home, 10)
	if len(cands) != 2 || cands[0].Name != "my-app" || !cands[0].Marked {
		t.Fatalf("expected marked my-app first, got %+v", cands)
	}

	resolved, err := ResolveProjectSelection("", home, "My App")
	if err != nil || resolved != repoA {
		t.Fatalf("expected %s, got %s (err=%v)", repoA, resolved, err)
	}

	// Topic title auto-matches and persists in kv_meta.
	label, dir := ResolveTopicWorkDir(ctx, db, "", home, "100", "42", "my_app", "fallback")
	if label != "my-app" || dir != repoA {
		t.Fatalf("expected (my-app, %s), got (%s, %s)", repoA, label, dir)
	}
	if got, ok, _ := db.GetMeta(ctx, "topic_dir:100:42"); !ok || got != repoA {
		t.Fatalf("expected topic_dir persisted in kv_meta, got %q (ok=%v)", got, ok)
	}
	if got, ok, _ := db.GetMeta(ctx, "topic_title:100:42"); !ok || got != "my_app" {
		t.Fatalf("expected topic_title persisted in kv_meta, got %q (ok=%v)", got, ok)
	}
}

func TestModels_AliasesAndValidation(t *testing.T) {
	cases := map[string]string{
		"hydrogen low":       "gemini-4-hydrogen-low",
		"hidrogen med":       "gemini-4-hydrogen-medium",
		"hydrogen":           "gemini-4-hydrogen-high",
		"hydrogen xhigh":     "gemini-4-hydrogen-xhigh",
		"neon low":           "gemini-4-neon-low",
		"neon med":           "gemini-4-neon-medium",
		"neon":               "gemini-4-neon-high",
		"neon xhigh":         "gemini-4-neon-xhigh",
		"karbon low":         "gemini-4-carbon-low",
		"carbon med":         "gemini-4-carbon-medium",
		"carbon":             "gemini-4-carbon-high",
		"orchestrator":       "gemini-pro-orchestrator",
		"orchestrator neon":  "gemini-pro-orchestrator-neon",
		"orchestrator argon": "gemini-pro-orchestrator-argon",
		"opus low":           "claude-opus-5-5-low",
		"opus medium":        "claude-opus-5-5-medium",
		"opus":               "claude-opus-5-5-high",
		"sonnet low":         "claude-sonnet-5-5-low",
		"sonnet medium":      "claude-sonnet-5-5-medium",
		"sonnet":             "claude-sonnet-5-5-high",
	}
	for input, want := range cases {
		got, isAlias, err := ResolveModelWithMeta(input)
		if err != nil || !isAlias || got == nil || *got != want {
			t.Fatalf("ResolveModelWithMeta(%q) = (%v, %v, %v), want (%s, true, nil)", input, got, isAlias, err, want)
		}
	}

	if got, err := ResolveModelAlias("default"); err != nil || got != nil {
		t.Fatalf("expected (nil, nil) for default, got (%v, %v)", got, err)
	}

	if !ValidModelName("custom-model_1.0:beta") {
		t.Fatal("expected valid raw model ID")
	}
	if ValidModelName("bad model!") {
		t.Fatal("expected invalid raw model ID rejected")
	}
}

func TestUsage_FormattingAndFingerprint(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	raw := []byte(`{
		"command": {
			"name": "/usage",
			"data": {
				"groups": [{
					"name": "Gemini Pro",
					"description": "Models within this group: gemini-4-neon, gemini-4-carbon",
					"buckets": [
						{"id":"w","name":"Weekly","window":"weekly","remaining_fraction":0.75,"reset_time":"2026-12-30T10:00:00Z"},
						{"id":"h","name":"Five Hour","window":"5h","remaining_fraction":0.5,"reset_time":"2026-12-28T12:30:00Z"},
						{"id":"d","name":"Disabled Bucket","window":"other","disabled":true}
					]
				}]
			}
		}
	}`)

	out, err := FormatUsageOutput(raw, now)
	if err != nil {
		t.Fatalf("FormatUsageOutput failed: %v", err)
	}
	if !strings.Contains(out, "▰▰▰▰▰▱▱▱▱▱") || !strings.Contains(out, "<blockquote>") {
		t.Fatalf("expected 10-block 50%% bar and HTML blockquote, got:\n%s", out)
	}
	if !strings.Contains(out, "WIB") {
		t.Fatalf("expected WIB reset timestamp, got:\n%s", out)
	}
	if !strings.Contains(out, "nonaktif, menunggu reset") {
		t.Fatalf("expected disabled bucket note, got:\n%s", out)
	}
	if strings.Index(out, "5-Jam") > strings.Index(out, "Mingguan") {
		t.Fatalf("expected 5-Jam ordered before Mingguan, got:\n%s", out)
	}

	fp := UsageFingerprint(raw)
	if fp == "" || !strings.Contains(fp, "Gemini Pro|") {
		t.Fatalf("unexpected fingerprint: %q", fp)
	}

	lb := &limitedBuffer{limit: 5}
	_, _ = lb.Write([]byte("abcdefg"))
	if lb.String() != "abcde" {
		t.Fatalf("expected limitedBuffer cap to 5 bytes, got %q", lb.String())
	}
}

type fakeUsageSender struct {
	mu      sync.Mutex
	nextID  int64
	sent    []string
	edited  []string
	editErr error
}

func (f *fakeUsageSender) SendMessage(_ context.Context, _, _ int64, text string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	f.sent = append(f.sent, text)
	return f.nextID, nil
}

func (f *fakeUsageSender) EditMessage(_ context.Context, _, _ int64, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.editErr != nil {
		return f.editErr
	}
	f.edited = append(f.edited, text)
	return nil
}

func TestLiveUsageManager_DiffOnlyPersistenceIdleAndStop(t *testing.T) {
	ctx := context.Background()
	db := openAppFeatureTestDB(t)
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

	sample1 := []byte(`{"command":{"name":"/usage","data":{"groups":[{"name":"G","buckets":[{"window":"5h","remaining_fraction":0.8,"reset_time":"2026-12-28T15:00:00Z"}]}]}}}`)
	sample2 := []byte(`{"command":{"name":"/usage","data":{"groups":[{"name":"G","buckets":[{"window":"5h","remaining_fraction":0.6,"reset_time":"2026-12-28T15:00:00Z"}]}]}}}`)
	curRaw := sample1

	sender := &fakeUsageSender{}
	mgr := NewLiveUsageManager("", "", db, nil)
	mgr.SetSender(sender)
	mgr.SetFetchFn(func(_ context.Context) ([]byte, error) { return curRaw, nil })
	mgr.SetTestControls(10*time.Second, 30*time.Minute, func() time.Time { return now })

	handled, _, err := mgr.Trigger(ctx, "12345", "7", "")
	if err != nil || !handled || !mgr.HasTargets() {
		t.Fatalf("expected direct live trigger, got handled=%v err=%v", handled, err)
	}
	if _, ok, _ := db.GetMeta(ctx, liveUsageKVKey); !ok {
		t.Fatal("expected live_usage_targets_v1 persisted in kv_meta")
	}

	// Same timestamp + same payload -> diff-only skips edit.
	mgr.TickOnce(ctx)
	if len(sender.edited) != 0 {
		t.Fatalf("expected 0 edits when unchanged, got %d", len(sender.edited))
	}

	// Changed quota -> edits once.
	curRaw = sample2
	now = now.Add(10 * time.Second)
	mgr.TickOnce(ctx)
	if len(sender.edited) != 1 {
		t.Fatalf("expected 1 edit after change, got %d", len(sender.edited))
	}

	// Idle TTL retires target and edits footer.
	now = now.Add(31 * time.Minute)
	mgr.TickOnce(ctx)
	if mgr.HasTargets() {
		t.Fatal("expected target retired after idle TTL")
	}
	if len(sender.edited) != 2 || !strings.Contains(sender.edited[1], "Live dijeda") {
		t.Fatalf("expected idle pause footer edit, got %v", sender.edited)
	}

	// `/usage off` stops an active target cleanly.
	handled, _, err = mgr.Trigger(ctx, "12345", "7", "")
	if err != nil || !handled {
		t.Fatalf("expected re-trigger ok, got handled=%v err=%v", handled, err)
	}
	_, msg, err := mgr.Trigger(ctx, "12345", "7", "off")
	if err != nil || mgr.HasTargets() || !strings.Contains(msg, "dihentikan") {
		t.Fatalf("expected live usage stopped on off, msg=%q err=%v", msg, err)
	}
}

func TestUIMenus_Builders(t *testing.T) {
	ctx := context.Background()
	db := openAppFeatureTestDB(t)
	if err := db.CreateSession(ctx, &store.Session{
		ID:      "sess-1234567890",
		Engine:  "claude",
		Project: "telesense",
		Title:   "Fix bug",
		Status:  store.SessionStatusLive,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetMeta(ctx, "model:1:2", "gemini-4-neon-high"); err != nil {
		t.Fatal(err)
	}

	dash := BuildDashboardMarkup(true)
	if len(dash.InlineKeyboard) != 5 {
		t.Fatalf("expected 5 dashboard rows, got %d", len(dash.InlineKeyboard))
	}

	sTxt, sMarkup := BuildSessionsView(ctx, db, "telesense", "sess-1234567890", 8)
	if !strings.Contains(sTxt, "[<code>claude</code>]") || !strings.Contains(sTxt, "Fix bug") {
		t.Fatalf("expected [<code>claude</code>] badge and title in sessions view, got:\n%s", sTxt)
	}
	if len(sMarkup.InlineKeyboard) < 2 {
		t.Fatalf("expected session buttons + footer row")
	}

	mTxt, mMarkup := BuildModelView(ctx, db, "model:1:2")
	if !strings.Contains(mTxt, "gemini-4-neon-high") || len(mMarkup.InlineKeyboard) < 3 {
		t.Fatalf("unexpected model view: %q", mTxt)
	}

	home := t.TempDir()
	projDir := filepath.Join(home, "projects", "demo")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pTxt, pMarkup, cands := BuildProjectView("", home, "demo", projDir, 10)
	if len(cands) != 1 || !strings.Contains(pTxt, "demo") || len(pMarkup.InlineKeyboard) < 2 {
		t.Fatalf("unexpected project view: txt=%q cands=%+v", pTxt, cands)
	}
}
