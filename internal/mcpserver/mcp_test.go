package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/hub"
	"github.com/lustresense/telesense/internal/learning"
	"github.com/lustresense/telesense/internal/store"
)

func TestServer_SecurityAndAutoDowngrade(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	db, err := store.Open(filepath.Join(home, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.CreateSession(ctx, &store.Session{ID: "s1", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}
	wm := hub.NewWorkerManager(db, 4)
	tok, _, err := wm.IssueToken("d1", "s1")
	if err != nil {
		t.Fatal(err)
	}

	// Non-loopback bind must be rejected.
	if _, err := NewServer(Config{Addr: "0.0.0.0:0", BearerToken: "secret"}); err == nil {
		t.Fatalf("expected error for non-loopback addr")
	}

	srv, err := NewServer(Config{
		Addr:          "127.0.0.1:0",
		BearerToken:   "primary-secret",
		TelesenseHome: home,
		DB:            db,
		Workers:       wm,
		Notes:         learning.NewNotesStore(home),
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	// Cross-origin -> 403.
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("Authorization", "Bearer primary-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin, got %d", resp.StatusCode)
	}

	// Missing bearer -> 401 and no WWW-Authenticate OAuth advertisement.
	req, _ = http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing bearer, got %d", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("must not advertise OAuth via WWW-Authenticate")
	}

	// Primary token on /mcp -> MODE_RW (sees delegate_task).
	rwList := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !strings.Contains(rwList, `"delegate_task"`) {
		t.Fatalf("expected delegate_task in MODE_RW list: %s", rwList)
	}

	// Worker token on /mcp -> auto-downgrade MODE_RO (hides delegate_task).
	roList := rpcPost(t, "http://"+addr+"/mcp", tok.Token, 0, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if strings.Contains(roList, `"delegate_task"`) || strings.Contains(roList, `"project_notes_update"`) || strings.Contains(roList, `"cronjob_manage"`) {
		t.Fatalf("expected write tools hidden in MODE_RO: %s", roList)
	}

	// Worker depth header >= 1 with primary token -> auto-downgrade MODE_RO & rejects write call.
	callResp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 1, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"project_notes_update","arguments":{"project_id":"demo","content":"hi"}}}`)
	if !strings.Contains(callResp, "MODE_RO") {
		t.Fatalf("expected MODE_RO rejection, got: %s", callResp)
	}

	// BUG #6 regression: invalid or negative X-Telesense-Worker-Depth must fail closed to MODE_RO.
	for _, badDepth := range []string{"invalid", "-1"} {
		listResp, mode := rpcPostRaw(t, "http://"+addr+"/mcp", "primary-secret", badDepth, `{"jsonrpc":"2.0","id":30,"method":"tools/list"}`)
		if mode != string(ModeRO) {
			t.Fatalf("expected X-Telesense-Mode=%s for depth %q, got %q", ModeRO, badDepth, mode)
		}
		if strings.Contains(listResp, `"delegate_task"`) || strings.Contains(listResp, `"project_notes_update"`) {
			t.Fatalf("expected write tools hidden in MODE_RO for depth %q: %s", badDepth, listResp)
		}
		writeResp, writeMode := rpcPostRaw(t, "http://"+addr+"/mcp", "primary-secret", badDepth, `{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"project_notes_update","arguments":{"project_id":"demo","content":"hi"}}}`)
		if writeMode != string(ModeRO) || !strings.Contains(writeResp, "MODE_RO") {
			t.Fatalf("expected MODE_RO rejection for depth %q, got mode=%q body=%s", badDepth, writeMode, writeResp)
		}
	}

	// Stdio proxy forwards cleanly on stdout.
	rtPath := filepath.Join(home, "runtime.json")
	rtJSON, _ := json.Marshal(RuntimeInfo{MCPAddr: addr})
	if err := os.WriteFile(rtPath, rtJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(hub.EnvWorkerToken, tok.Token)
	t.Setenv(hub.EnvWorkerDepth, "1")
	var out bytes.Buffer
	if err := RunStdioProxy(ctx, rtPath, "primary-secret", strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`+"\n"), &out); err != nil {
		t.Fatalf("stdio proxy failed: %v", err)
	}
	if strings.Contains(out.String(), `"delegate_task"`) {
		t.Fatalf("expected worker stdio proxy to force /mcp-ro, got %s", out.String())
	}
	if !strings.Contains(out.String(), `"memory_search"`) {
		t.Fatalf("expected memory_search in stdio proxy response, got %s", out.String())
	}

	// DNS rebinding defense: non-loopback Host header must return 403.
	req, _ = http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"tools/list"}`))
	req.Host = "evil.example.com:8080"
	req.Header.Set("Authorization", "Bearer primary-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host header, got %d", resp.StatusCode)
	}

	// cronjob_manage create with Tier 2 command must be rejected by policy.
	cronResp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"cronjob_manage","arguments":{"action":"create","name":"bad","schedule":"* * * * *","command":"rm -rf /tmp/evil"}}}`)
	if !strings.Contains(cronResp, "rejected by policy") {
		t.Fatalf("expected cronjob_manage Tier 2 command rejected by policy, got: %s", cronResp)
	}

	// Stdio proxy must reject non-loopback mcp_addr before sending bearer token.
	badRTPath := filepath.Join(home, "bad_runtime.json")
	badRTJSON, _ := json.Marshal(RuntimeInfo{MCPAddr: "evil.example.com:9999"})
	if err := os.WriteFile(badRTPath, badRTJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RunStdioProxy(ctx, badRTPath, "primary-secret", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`+"\n"), &out); err == nil {
		t.Fatalf("expected stdio proxy to reject non-loopback mcp_addr")
	}

	// Stdio proxy must fail closed to /mcp-ro with depth=1 on invalid/negative TELESENSE_WORKER_DEPTH.
	for _, badDepth := range []string{"abc", "-2"} {
		t.Setenv(hub.EnvWorkerToken, "")
		t.Setenv(hub.EnvWorkerDepth, badDepth)
		out.Reset()
		if err := RunStdioProxy(ctx, rtPath, "primary-secret", strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"tools/list"}`+"\n"), &out); err != nil {
			t.Fatalf("stdio proxy failed for bad depth %q: %v", badDepth, err)
		}
		if strings.Contains(out.String(), `"delegate_task"`) {
			t.Fatalf("expected stdio proxy to fail closed to MODE_RO for depth %q, got %s", badDepth, out.String())
		}
	}
}

func rpcPost(t *testing.T, urlStr, token string, depth int, body string) string {
	t.Helper()
	depthHeader := ""
	if depth > 0 {
		depthHeader = "1"
	}
	out, _ := rpcPostRaw(t, urlStr, token, depthHeader, body)
	return out
}

func rpcPostRaw(t *testing.T, urlStr, token, depthHeader, body string) (string, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, urlStr, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if depthHeader != "" {
		req.Header.Set(HeaderWorkerDepth, depthHeader)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return buf.String(), resp.Header.Get("X-Telesense-Mode")
}

type fakeRuleManager struct {
	rules  []RuleEntry
	skills []RuleEntry
}

func (f *fakeRuleManager) ListRules(_ context.Context) ([]RuleEntry, error) {
	out := append([]RuleEntry{}, f.rules...)
	return append(out, f.skills...), nil
}

func (f *fakeRuleManager) PinRule(_ context.Context, rule string) error {
	f.rules = append(f.rules, RuleEntry{Kind: "rule", Content: rule})
	return nil
}

func (f *fakeRuleManager) PinSkill(_ context.Context, name, content string) error {
	f.skills = append(f.skills, RuleEntry{Kind: "skill", Name: name, Content: content})
	return nil
}

func (f *fakeRuleManager) UnpinRule(_ context.Context, rule string) error {
	var kept []RuleEntry
	for _, r := range f.rules {
		if r.Content != rule {
			kept = append(kept, r)
		}
	}
	f.rules = kept
	return nil
}

func TestServer_CronSetEnabledAndRuleTools(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	db, err := store.Open(filepath.Join(home, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// Seed a disabled Tier 2 cron job directly in DB to simulate tampering/pre-existing row.
	risky := &store.CronJob{Name: "risky", Schedule: "* * * * *", Command: "rm -rf /tmp/evil", Enabled: false}
	if err := db.CreateCronJob(ctx, risky); err != nil {
		t.Fatal(err)
	}
	safe := &store.CronJob{Name: "safe", Schedule: "0 * * * *", Command: "echo ok", Enabled: false}
	if err := db.CreateCronJob(ctx, safe); err != nil {
		t.Fatal(err)
	}

	rm := &fakeRuleManager{rules: []RuleEntry{{Kind: "rule", Content: "no force push"}}}
	allowApprove := false

	// 1. Fail-closed when ApprovalFunc is nil.
	srvNoApproval, err := NewServer(Config{
		Addr:        "127.0.0.1:0",
		BearerToken: "primary-secret",
		DB:          db,
		Rules:       rm,
	})
	if err != nil {
		t.Fatal(err)
	}
	addrNoApp, err := srvNoApproval.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvNoApproval.Close(context.Background()) }()

	// cronjob_manage set_enabled on missing ID returns not found.
	missResp := rpcPost(t, "http://"+addrNoApp+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cronjob_manage","arguments":{"action":"set_enabled","id":"does-not-exist","enabled":true}}}`)
	if !strings.Contains(missResp, "not found") {
		t.Fatalf("expected not found for missing cron id, got: %s", missResp)
	}

	// cronjob_manage set_enabled=true re-evaluates policy on DB command.
	riskyResp := rpcPost(t, "http://"+addrNoApp+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cronjob_manage","arguments":{"action":"set_enabled","id":"`+risky.ID+`","enabled":true}}}`)
	if !strings.Contains(riskyResp, "rejected by policy") {
		t.Fatalf("expected policy rejection when enabling risky cron job, got: %s", riskyResp)
	}

	// Enabling safe cron job succeeds.
	safeResp := rpcPost(t, "http://"+addrNoApp+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cronjob_manage","arguments":{"action":"set_enabled","id":"`+safe.ID+`","enabled":true}}}`)
	if !strings.Contains(safeResp, `\"ok\":true`) {
		t.Fatalf("expected ok enabling safe cron job, got: %s", safeResp)
	}

	// rule_pin fails closed when ApprovalFunc is nil.
	nilAppResp := rpcPost(t, "http://"+addrNoApp+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rule_pin","arguments":{"rule":"always test"}}}`)
	if !strings.Contains(nilAppResp, "fail-closed") {
		t.Fatalf("expected fail-closed when ApprovalFunc is nil, got: %s", nilAppResp)
	}

	// 2. Server with ApprovalFunc toggles reject/approve and enforces ModeRO (-32001).
	srv, err := NewServer(Config{
		Addr:        "127.0.0.1:0",
		BearerToken: "primary-secret",
		DB:          db,
		Rules:       rm,
		ApprovalFunc: func(_ context.Context, _ string, _ map[string]any) (bool, error) {
			return allowApprove, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	// rule_list works in ModeRO (/mcp-ro).
	listResp := rpcPost(t, "http://"+addr+"/mcp-ro", "primary-secret", 0, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rule_list","arguments":{}}}`)
	if !strings.Contains(listResp, "no force push") {
		t.Fatalf("expected rule_list content in ModeRO, got: %s", listResp)
	}

	// rule_pin, skill_pin, rule_unpin denied with -32001 in ModeRO.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"rule_pin", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"rule_pin","arguments":{"rule":"x"}}}`},
		{"skill_pin", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"skill_pin","arguments":{"name":"s","content":"c"}}}`},
		{"rule_unpin", `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"rule_unpin","arguments":{"rule":"x"}}}`},
	} {
		resp := rpcPost(t, "http://"+addr+"/mcp-ro", "primary-secret", 0, tc.body)
		if !strings.Contains(resp, "-32001") || !strings.Contains(resp, "MODE_RO") {
			t.Fatalf("expected -32001 MODE_RO for %s, got: %s", tc.name, resp)
		}
	}

	// Operator rejection denies rule_pin in ModeRW.
	rejResp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"rule_pin","arguments":{"rule":"always lint"}}}`)
	if !strings.Contains(rejResp, "rejected") {
		t.Fatalf("expected operator rejection, got: %s", rejResp)
	}

	// Operator approval allows rule_pin, skill_pin, and rule_unpin in ModeRW.
	allowApprove = true
	if r := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"rule_pin","arguments":{"rule":"always lint"}}}`); !strings.Contains(r, `\"ok\":true`) {
		t.Fatalf("expected rule_pin ok, got: %s", r)
	}
	if r := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"skill_pin","arguments":{"name":"audit","content":"check tests"}}}`); !strings.Contains(r, `\"ok\":true`) {
		t.Fatalf("expected skill_pin ok, got: %s", r)
	}
	if r := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"rule_unpin","arguments":{"rule":"always lint"}}}`); !strings.Contains(r, `\"ok\":true`) {
		t.Fatalf("expected rule_unpin ok, got: %s", r)
	}
}

type fakeSkillManager struct {
	homeDir string
}

func (f *fakeSkillManager) ListSkills(_ context.Context, category string) ([]core.SkillIndexEntry, error) {
	return core.ListSkillsCatalog(f.homeDir, category)
}

func (f *fakeSkillManager) ViewSkill(_ context.Context, name, filePath string) (*core.SkillViewResult, error) {
	return core.ViewSkill(f.homeDir, name, filePath)
}

func (f *fakeSkillManager) ManageSkill(_ context.Context, op core.SkillManageOp) (*core.SkillManageResult, error) {
	return core.ManageSkill(f.homeDir, op)
}

func TestHermesBrainTools(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	db, err := store.Open(filepath.Join(home, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.CreateSession(ctx, &store.Session{ID: "s1", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession(ctx, &store.Session{ID: "s2", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}
	_ = db.AppendMessage(ctx, &store.Message{SessionID: "s1", Seq: 1, Role: "user", Content: "deploy token sk-1234567890abcdefghijklmnop"})
	_ = db.AppendMessage(ctx, &store.Message{SessionID: "s2", Seq: 1, Role: "assistant", Content: "deploy completed successfully"})

	wm := hub.NewWorkerManager(db, 4)
	mem := learning.NewMemoryStore(home, func(s string) []string { return core.ScanForThreats(s, core.ScopeStrict) })
	allowApprove := false
	srv, err := NewServer(Config{
		Addr:          "127.0.0.1:0",
		BearerToken:   "primary-secret",
		TelesenseHome: home,
		DB:            db,
		Workers:       wm,
		Notes:         learning.NewNotesStore(home),
		Memory:        mem,
		Skills:        &fakeSkillManager{homeDir: home},
		ApprovalFunc: func(_ context.Context, _ string, _ map[string]any) (bool, error) {
			return allowApprove, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	// skill_pin schema only requires name (not content).
	pinDef, ok := findTool("skill_pin")
	if !ok {
		t.Fatal("skill_pin tool missing")
	}
	reqFields, _ := pinDef.InputSchema["required"].([]string)
	if len(reqFields) != 1 || reqFields[0] != "name" {
		t.Fatalf("expected skill_pin required=[name], got %v", reqFields)
	}

	// skill_manage denied without approval, allowed with approval.
	createBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"skill_manage","arguments":{"action":"create","name":"deploy-check","content":"---\nname: deploy-check\ndescription: Verify deploy steps\n---\nCheck logs."}}}`
	if resp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, createBody); !strings.Contains(resp, "rejected") {
		t.Fatalf("expected skill_manage rejection, got: %s", resp)
	}
	allowApprove = true
	if resp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, createBody); !strings.Contains(resp, `\"success\":true`) {
		t.Fatalf("expected skill_manage create success, got: %s", resp)
	}

	// skills_list and skill_view work in ModeRO.
	if resp := rpcPost(t, "http://"+addr+"/mcp-ro", "primary-secret", 0, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"skills_list","arguments":{}}}`); !strings.Contains(resp, "deploy-check") {
		t.Fatalf("expected deploy-check in skills_list, got: %s", resp)
	}
	if resp := rpcPost(t, "http://"+addr+"/mcp-ro", "primary-secret", 0, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"skill_view","arguments":{"name":"deploy-check"}}}`); !strings.Contains(resp, "Check logs.") {
		t.Fatalf("expected SKILL.md body in skill_view, got: %s", resp)
	}

	// memory_manage batch add + legacy flat patch.
	if resp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"memory_manage","arguments":{"target":"memory","operations":[{"action":"add","content":"User prefers Go 1.26"}]}}}`); !strings.Contains(resp, `\"Success\":true`) {
		t.Fatalf("expected memory_manage add success, got: %s", resp)
	}
	if resp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"memory_manage","arguments":{"target":"memory","action":"patch","old_text":"Go 1.26","content":"Go 1.26.12"}}}`); !strings.Contains(resp, `Go 1.26.12`) {
		t.Fatalf("expected memory_manage legacy patch success, got: %s", resp)
	}
	// memory_manage unattended patch requires approval.
	allowApprove = false
	if _, err := srv.dispatchTool(WithUnattended(ctx), "memory_manage", map[string]any{
		"target":   "memory",
		"action":   "patch",
		"old_text": "Go 1.26.12",
		"content":  "Go 1.27",
	}); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected unattended patch rejection, got: %v", err)
	}

	// sessions_search with exclude_session_id excludes s1, and redacts secrets when included.
	if resp := rpcPost(t, "http://"+addr+"/mcp-ro", "primary-secret", 0, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sessions_search","arguments":{"query":"deploy","exclude_session_id":"s1","limit":5}}}`); strings.Contains(resp, `"s1"`) || !strings.Contains(resp, "s2") {
		t.Fatalf("expected s2 only when excluding s1, got: %s", resp)
	}
	if resp := rpcPost(t, "http://"+addr+"/mcp-ro", "primary-secret", 0, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sessions_search","arguments":{"query":"deploy","limit":5}}}`); strings.Contains(resp, "sk-1234567890abcdefghijklmnop") {
		t.Fatalf("expected secret redacted in sessions_search snippet, got: %s", resp)
	}

	// delegate_task validates goal when provided and preserves legacy payload.
	if resp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"delegate_task","arguments":{"session_id":"s1","parent_task":"p1","worker_engine":"claude","goal":"TODO"}}}`); !strings.Contains(resp, "placeholder") {
		t.Fatalf("expected placeholder goal rejection, got: %s", resp)
	}
	if resp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"delegate_task","arguments":{"session_id":"s1","parent_task":"p1","worker_engine":"claude","goal":"Run unit tests and report failures","context":"repo root"}}}`); !strings.Contains(resp, "Run unit tests") {
		t.Fatalf("expected delegate_task goal payload, got: %s", resp)
	}
	if resp := rpcPost(t, "http://"+addr+"/mcp", "primary-secret", 0, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"delegate_task","arguments":{"session_id":"s1","parent_task":"p2","worker_engine":"claude","payload":"legacy raw payload"}}}`); !strings.Contains(resp, "legacy raw payload") {
		t.Fatalf("expected delegate_task legacy payload preserved, got: %s", resp)
	}
}

func TestSearchMemories_RedactionAndLoadSnapshot(t *testing.T) {
	home := t.TempDir()
	mem := learning.NewMemoryStore(home, func(s string) []string { return core.ScanForThreats(s, core.ScopeStrict) })
	if _, err := mem.ApplyBatch("memory", []learning.MemoryOp{
		{Action: "add", Content: "token is sk-1234567890abcdefghijklmnop for staging"},
	}); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{
		BearerToken:   "primary-secret",
		TelesenseHome: home,
		Memory:        mem,
	})
	if err != nil {
		t.Fatal(err)
	}

	out, err := srv.searchMemories("staging")
	if err != nil {
		t.Fatalf("searchMemories failed: %v", err)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "sk-1234567890abcdefghijklmnop") {
		t.Fatalf("expected secret redacted in searchMemories output, got: %s", string(raw))
	}
	if !strings.Contains(string(raw), "staging") {
		t.Fatalf("expected matching memory line returned, got: %s", string(raw))
	}
}

func TestDelegateTask_JSONPayloadValidation(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	db, err := store.Open(filepath.Join(home, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.CreateSession(ctx, &store.Session{ID: "s1", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}
	wm := hub.NewWorkerManager(db, 4)
	srv, err := NewServer(Config{
		BearerToken: "primary-secret",
		DB:          db,
		Workers:     wm,
	})
	if err != nil {
		t.Fatal(err)
	}

	// JSON payload with placeholder goal must fail ValidateDelegationSpec.
	if _, err := srv.dispatchTool(ctx, "delegate_task", map[string]any{
		"session_id":    "s1",
		"parent_task":   "p1",
		"worker_engine": "claude",
		"payload":       `{"goal":"TODO"}`,
	}); err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("expected placeholder goal rejection for JSON payload, got: %v", err)
	}

	// JSON payload with valid goal succeeds.
	if _, err := srv.dispatchTool(ctx, "delegate_task", map[string]any{
		"session_id":    "s1",
		"parent_task":   "p1",
		"worker_engine": "claude",
		"payload":       `{"goal":"Run unit tests and summarize results"}`,
	}); err != nil {
		t.Fatalf("expected valid JSON payload to succeed, got: %v", err)
	}

	// Legacy non-JSON payload is preserved.
	if _, err := srv.dispatchTool(ctx, "delegate_task", map[string]any{
		"session_id":    "s1",
		"parent_task":   "p2",
		"worker_engine": "claude",
		"payload":       "legacy raw payload",
	}); err != nil {
		t.Fatalf("expected legacy raw payload to succeed, got: %v", err)
	}

	// Both successful delegate_task calls must appear in WorkerManager.ListActiveStats().
	stats := wm.ListActiveStats()
	if len(stats) != 2 {
		t.Fatalf("expected 2 active delegation stats recorded, got %d: %+v", len(stats), stats)
	}
	if stats[0].Goal != "Run unit tests and summarize results" || stats[0].WorkerEngine != "claude" {
		t.Fatalf("unexpected first active delegation stat: %+v", stats[0])
	}
	if stats[1].Goal != "p2" || stats[1].SessionID != "s1" {
		t.Fatalf("unexpected second active delegation stat (expected parent_task fallback): %+v", stats[1])
	}
}
