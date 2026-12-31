package mcpserver

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/hub"
	"github.com/lustresense/telesense/internal/learning"
	"github.com/lustresense/telesense/internal/policy"
	"github.com/lustresense/telesense/internal/redact"
	"github.com/lustresense/telesense/internal/store"
)

// AccessMode controls whether mutating MCP tools are exposed and callable.
type AccessMode string

const (
	ModeRW AccessMode = "MODE_RW"
	ModeRO AccessMode = "MODE_RO"
)

// HeaderWorkerDepth is the HTTP header carrying delegation nesting depth.
const HeaderWorkerDepth = "X-Telesense-Worker-Depth"

// RuleEntry describes a pinned rule or skill entry managed by RuleManager.
type RuleEntry struct {
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Content string `json:"content"`
}

// RuleManager is an optional interface for managing locked rules/skills (~/.telesense/RULES.md).
type RuleManager interface {
	ListRules(ctx context.Context) ([]RuleEntry, error)
	PinRule(ctx context.Context, rule string) error
	PinSkill(ctx context.Context, name, content string) error
	UnpinRule(ctx context.Context, rule string) error
}

// SkillManager is an optional interface for progressive-disclosure skill discovery and management.
type SkillManager interface {
	ListSkills(ctx context.Context, category string) ([]core.SkillIndexEntry, error)
	ViewSkill(ctx context.Context, name, filePath string) (*core.SkillViewResult, error)
	ManageSkill(ctx context.Context, op core.SkillManageOp) (*core.SkillManageResult, error)
}

// ApprovalFunc prompts an operator to approve a sensitive MCP action.
// Implementations must fail closed: nil, error, or false denies the action.
type ApprovalFunc func(ctx context.Context, toolName string, args map[string]any) (bool, error)

// Config configures the local Streamable HTTP MCP server.
type Config struct {
	Addr          string // Defaults to "127.0.0.1:0". Non-loopback hosts are rejected.
	BearerToken   string
	TelesenseHome string
	DB            *store.DB
	Workers       *hub.WorkerManager
	Notes         *learning.NotesStore
	Memory        *learning.MemoryStore
	Rules         RuleManager
	Skills        SkillManager
	ApprovalFunc  ApprovalFunc
}

// Server serves JSON-RPC 2.0 MCP over HTTP strictly on 127.0.0.1.
type Server struct {
	cfg      Config
	httpSrv  *http.Server
	listener net.Listener
	addr     string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	ReadOnly    bool           `json:"-"`
}

var allTools = []toolDef{
	{
		Name:        "memory_search",
		Description: "Search MEMORY.md and USER.md for relevant lines.",
		ReadOnly:    true,
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"query": map[string]any{"type": "string"}},
			"required":   []string{"query"},
		},
	},
	{
		Name:        "sessions_search",
		Description: "Full-text search across absorbed session messages in hub.db.",
		ReadOnly:    true,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query":              map[string]any{"type": "string"},
				"exclude_session_id": map[string]any{"type": "string"},
				"limit":              map[string]any{"type": "integer"},
			},
			"required": []string{"query"},
		},
	},
	{
		Name:        "project_notes_index",
		Description: "Read project-notes/INDEX.md.",
		ReadOnly:    true,
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		Name:        "project_notes_read",
		Description: "Read project-notes/NOW/<project_id>.md.",
		ReadOnly:    true,
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"project_id": map[string]any{"type": "string"}},
			"required":   []string{"project_id"},
		},
	},
	{
		Name:        "project_notes_update",
		Description: "Atomically update project-notes/NOW/<project_id>.md and CHANGELOG.md.",
		ReadOnly:    false,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_id": map[string]any{"type": "string"},
				"content":    map[string]any{"type": "string"},
				"summary":    map[string]any{"type": "string"},
			},
			"required": []string{"project_id", "content"},
		},
	},
	{
		Name:        "delegate_task",
		Description: "Plan a delegated worker task in hub.db.",
		ReadOnly:    false,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id":    map[string]any{"type": "string"},
				"parent_task":   map[string]any{"type": "string"},
				"worker_engine": map[string]any{"type": "string"},
				"payload":       map[string]any{"type": "string"},
				"goal":          map[string]any{"type": "string"},
				"context":       map[string]any{"type": "string"},
				"group":         map[string]any{"type": "string"},
				"output_schema": map[string]any{"type": "object"},
			},
			"required": []string{"session_id", "parent_task", "worker_engine"},
		},
	},
	{
		Name:        "cronjob_manage",
		Description: "List, create, enable, or disable cron jobs in hub.db.",
		ReadOnly:    false,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":   map[string]any{"type": "string", "enum": []string{"list", "create", "set_enabled"}},
				"id":       map[string]any{"type": "string"},
				"name":     map[string]any{"type": "string"},
				"schedule": map[string]any{"type": "string"},
				"command":  map[string]any{"type": "string"},
				"enabled":  map[string]any{"type": "boolean"},
			},
			"required": []string{"action"},
		},
	},
	{
		Name:        "rule_list",
		Description: "List locked rules and skills from RULES.md.",
		ReadOnly:    true,
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		Name:        "rule_pin",
		Description: "Pin a locked rule (requires ModeRW and operator approval).",
		ReadOnly:    false,
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"rule": map[string]any{"type": "string"}},
			"required":   []string{"rule"},
		},
	},
	{
		Name:        "skill_pin",
		Description: "Pin an existing skill by name (requires ModeRW and operator approval).",
		ReadOnly:    false,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":    map[string]any{"type": "string"},
				"content": map[string]any{"type": "string"},
			},
			"required": []string{"name"},
		},
	},
	{
		Name:        "rule_unpin",
		Description: "Unpin a locked rule (requires ModeRW and operator approval).",
		ReadOnly:    false,
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"rule": map[string]any{"type": "string"}},
			"required":   []string{"rule"},
		},
	},
	{
		Name:        "skills_list",
		Description: "List available skills in the local catalog, optionally filtered by category.",
		ReadOnly:    true,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"category": map[string]any{"type": "string"},
			},
		},
	},
	{
		Name:        "skill_view",
		Description: "Read a skill's SKILL.md or a linked supporting file under references/, templates/, scripts/, or assets/.",
		ReadOnly:    true,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":      map[string]any{"type": "string"},
				"file_path": map[string]any{"type": "string"},
			},
			"required": []string{"name"},
		},
	},
	{
		Name:        "skill_manage",
		Description: "Create, edit, patch, delete, write_file, or remove_file on a skill (requires ModeRW and operator approval).",
		ReadOnly:    false,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":       map[string]any{"type": "string", "enum": []string{"create", "edit", "patch", "delete", "write_file", "remove_file"}},
				"name":         map[string]any{"type": "string"},
				"category":     map[string]any{"type": "string"},
				"content":      map[string]any{"type": "string"},
				"old_string":   map[string]any{"type": "string"},
				"new_string":   map[string]any{"type": "string"},
				"replace_all":  map[string]any{"type": "boolean"},
				"file_path":    map[string]any{"type": "string"},
				"file_content": map[string]any{"type": "string"},
			},
			"required": []string{"action", "name"},
		},
	},
	{
		Name:        "memory_manage",
		Description: "Atomically add, patch, or remove entries in MEMORY.md or USER.md (requires ModeRW).",
		ReadOnly:    false,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target": map[string]any{"type": "string", "enum": []string{"memory", "user"}},
				"operations": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"action":   map[string]any{"type": "string", "enum": []string{"add", "patch", "remove"}},
							"content":  map[string]any{"type": "string"},
							"old_text": map[string]any{"type": "string"},
						},
						"required": []string{"action"},
					},
				},
				"action":   map[string]any{"type": "string", "enum": []string{"add", "patch", "remove"}},
				"content":  map[string]any{"type": "string"},
				"old_text": map[string]any{"type": "string"},
			},
			"required": []string{"target"},
		},
	},
}

// NewServer validates config and constructs a Server bound strictly to 127.0.0.1.
func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.BearerToken) == "" {
		return nil, fmt.Errorf("mcpserver: BearerToken is required")
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("mcpserver: invalid addr %q: %w", cfg.Addr, err)
	}
	if host != "127.0.0.1" {
		return nil, fmt.Errorf("mcpserver: must bind strictly to 127.0.0.1, got %q", host)
	}
	if cfg.Notes == nil && cfg.TelesenseHome != "" {
		cfg.Notes = learning.NewNotesStore(cfg.TelesenseHome)
	}

	s := &Server{cfg: cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		s.handleMCP(w, r, false)
	})
	mux.HandleFunc("/mcp-ro", func(w http.ResponseWriter, r *http.Request) {
		s.handleMCP(w, r, true)
	})

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s, nil
}

// Start binds strictly to 127.0.0.1 and serves HTTP in a background goroutine.
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp4", s.cfg.Addr)
	if err != nil {
		return "", err
	}
	s.listener = ln
	s.addr = ln.Addr().String()
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return s.addr, nil
}

// Addr returns the bound listener address (host:port).
func (s *Server) Addr() string {
	return s.addr
}

// Close gracefully shuts down the server.
func (s *Server) Close(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackHost(r.Host) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "service": "telesense-mcp"})
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request, forceRO bool) {
	// 0. Validate Host header (DNS rebinding defense).
	if !isLoopbackHost(r.Host) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}

	// 1. Validate Origin (reject cross-origin requests with 403).
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !isLoopbackOrigin(origin) {
		http.Error(w, "forbidden cross-origin request", http.StatusForbidden)
		return
	}

	// 2. Validate Bearer auth (401 on missing/invalid). Never advertise OAuth.
	token, ok := extractBearer(r.Header.Get("Authorization"))
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("missing or invalid bearer token"))
		return
	}

	isPrimary := subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.BearerToken)) == 1
	isWorker := false
	if !isPrimary && s.cfg.Workers != nil {
		_, isWorker = s.cfg.Workers.ValidateWorkerToken(token)
	}
	if !isPrimary && !isWorker {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauthorized"))
		return
	}

	// 3. Auto-downgrade to MODE_RO if worker token, depth >= 1, or /mcp-ro path.
	mode := ModeRW
	if forceRO || isWorker || headerDepth(r) >= 1 {
		mode = ModeRO
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeRPCError(w, nil, -32700, "parse error: "+err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Telesense-Mode", string(mode))

	switch req.Method {
	case "initialize":
		_ = json.NewEncoder(w).Encode(rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]any{"name": "telesense", "version": "0.0.1"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			},
		})
	case "tools/list":
		var tools []toolDef
		for _, t := range allTools {
			if isRuleTool(t.Name) && s.cfg.Rules == nil {
				continue
			}
			if isSkillTool(t.Name) && s.cfg.Skills == nil {
				continue
			}
			if t.Name == "memory_manage" && s.cfg.Memory == nil {
				continue
			}
			if mode == ModeRO && !t.ReadOnly {
				continue
			}
			tools = append(tools, t)
		}
		_ = json.NewEncoder(w).Encode(rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": tools},
		})
	case "tools/call":
		callCtx := r.Context()
		if isWorker || headerDepth(r) >= 1 {
			callCtx = WithUnattended(callCtx)
		}
		s.handleToolCall(w, callCtx, req, mode)
	default:
		writeRPCError(w, req.ID, -32601, "method not found: "+req.Method)
	}
}

func (s *Server) handleToolCall(w http.ResponseWriter, ctx context.Context, req rpcRequest, mode AccessMode) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeRPCError(w, req.ID, -32602, "invalid params: "+err.Error())
		return
	}

	def, found := findTool(params.Name)
	if !found {
		writeRPCError(w, req.ID, -32602, "unknown tool: "+params.Name)
		return
	}
	if mode == ModeRO && !def.ReadOnly {
		writeRPCError(w, req.ID, -32001, "tool denied in MODE_RO: "+params.Name)
		return
	}

	out, err := s.dispatchTool(ctx, params.Name, params.Arguments)
	if err != nil {
		writeRPCError(w, req.ID, -32000, err.Error())
		return
	}

	raw, _ := json.Marshal(out)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": string(raw)},
			},
		},
	})
}

func (s *Server) dispatchTool(ctx context.Context, name string, args map[string]any) (any, error) {
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}

	switch name {
	case "memory_search":
		return s.searchMemories(str("query"))
	case "sessions_search":
		if s.cfg.DB == nil {
			return nil, fmt.Errorf("db not configured")
		}
		limit := 20
		if v, ok := args["limit"].(float64); ok && v > 0 {
			limit = int(v)
		}
		if limit > 100 {
			limit = 100
		}
		hits, err := s.cfg.DB.SearchMessagesFiltered(ctx, store.MessageSearchOpts{
			Query:            str("query"),
			ExcludeSessionID: str("exclude_session_id"),
			Limit:            limit,
		})
		if err != nil {
			return nil, err
		}
		red := redact.NewRedactor()
		for i := range hits {
			hits[i].Snippet = red.RedactString(hits[i].Snippet)
		}
		return hits, nil
	case "project_notes_index":
		if s.cfg.Notes == nil {
			return nil, fmt.Errorf("notes store not configured")
		}
		text, err := s.cfg.Notes.ReadIndex()
		return map[string]string{"content": text}, err
	case "project_notes_read":
		if s.cfg.Notes == nil {
			return nil, fmt.Errorf("notes store not configured")
		}
		text, err := s.cfg.Notes.ReadNote(str("project_id"))
		return map[string]string{"content": text}, err
	case "project_notes_update":
		if s.cfg.Notes == nil {
			return nil, fmt.Errorf("notes store not configured")
		}
		if err := s.cfg.Notes.UpdateNote(str("project_id"), str("content"), str("summary")); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "project_id": str("project_id")}, nil
	case "delegate_task":
		if s.cfg.Workers == nil {
			return nil, fmt.Errorf("worker manager not configured")
		}
		payload := str("payload")
		goalText := strings.TrimSpace(str("goal"))
		if goalText != "" {
			var outSchema json.RawMessage
			if raw, ok := args["output_schema"]; ok && raw != nil {
				if sVal, isStr := raw.(string); isStr {
					outSchema = json.RawMessage(strings.TrimSpace(sVal))
				} else if b, mErr := json.Marshal(raw); mErr == nil {
					outSchema = b
				}
			}
			spec := hub.DelegationSpec{
				Goal:         goalText,
				Context:      str("context"),
				Group:        str("group"),
				OutputSchema: outSchema,
			}
			if err := hub.ValidateDelegationSpec(spec, false); err != nil {
				return nil, err
			}
			b, err := json.Marshal(spec)
			if err != nil {
				return nil, err
			}
			payload = string(b)
		} else if trimmed := strings.TrimSpace(payload); strings.HasPrefix(trimmed, "{") {
			var rawMap map[string]json.RawMessage
			if err := json.Unmarshal([]byte(trimmed), &rawMap); err == nil {
				if _, hasGoal := rawMap["goal"]; hasGoal {
					var spec hub.DelegationSpec
					if err := json.Unmarshal([]byte(trimmed), &spec); err != nil {
						return nil, fmt.Errorf("invalid delegation payload: %w", err)
					}
					if err := hub.ValidateDelegationSpec(spec, false); err != nil {
						return nil, err
					}
					goalText = strings.TrimSpace(spec.Goal)
				}
			}
		}
		d, err := s.cfg.Workers.Plan(ctx, str("session_id"), str("parent_task"), str("worker_engine"), payload)
		if err != nil {
			return nil, err
		}
		if goalText == "" {
			goalText = strings.TrimSpace(str("parent_task"))
		}
		s.cfg.Workers.RecordDelegationStart(d.ID, d.SessionID, d.WorkerEngine, goalText)
		return d, nil
	case "cronjob_manage":
		return s.manageCron(ctx, args)
	case "rule_list":
		if s.cfg.Rules == nil {
			return nil, fmt.Errorf("rule manager not configured")
		}
		return s.cfg.Rules.ListRules(ctx)
	case "rule_pin":
		if s.cfg.Rules == nil {
			return nil, fmt.Errorf("rule manager not configured")
		}
		if err := s.requireApproval(ctx, name, args); err != nil {
			return nil, err
		}
		if err := s.cfg.Rules.PinRule(ctx, str("rule")); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "rule": str("rule")}, nil
	case "skill_pin":
		if s.cfg.Rules == nil {
			return nil, fmt.Errorf("rule manager not configured")
		}
		if err := s.requireApproval(ctx, name, args); err != nil {
			return nil, err
		}
		if err := s.cfg.Rules.PinSkill(ctx, str("name"), str("content")); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "name": str("name")}, nil
	case "rule_unpin":
		if s.cfg.Rules == nil {
			return nil, fmt.Errorf("rule manager not configured")
		}
		if err := s.requireApproval(ctx, name, args); err != nil {
			return nil, err
		}
		if err := s.cfg.Rules.UnpinRule(ctx, str("rule")); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "rule": str("rule")}, nil
	case "skills_list":
		if s.cfg.Skills == nil {
			return nil, fmt.Errorf("skill manager not configured")
		}
		return s.cfg.Skills.ListSkills(ctx, str("category"))
	case "skill_view":
		if s.cfg.Skills == nil {
			return nil, fmt.Errorf("skill manager not configured")
		}
		return s.cfg.Skills.ViewSkill(ctx, str("name"), str("file_path"))
	case "skill_manage":
		if s.cfg.Skills == nil {
			return nil, fmt.Errorf("skill manager not configured")
		}
		if err := s.requireApproval(ctx, name, args); err != nil {
			return nil, err
		}
		replaceAll, _ := args["replace_all"].(bool)
		op := core.SkillManageOp{
			Action:      str("action"),
			Name:        str("name"),
			Category:    str("category"),
			Content:     str("content"),
			OldString:   str("old_string"),
			NewString:   str("new_string"),
			ReplaceAll:  replaceAll,
			FilePath:    str("file_path"),
			FileContent: str("file_content"),
		}
		return s.cfg.Skills.ManageSkill(ctx, op)
	case "memory_manage":
		if s.cfg.Memory == nil {
			return nil, fmt.Errorf("memory store not configured")
		}
		target := str("target")
		ops, err := parseMemoryOps(args)
		if err != nil {
			return nil, err
		}
		hasMut := false
		for _, op := range ops {
			act := strings.ToLower(strings.TrimSpace(op.Action))
			if act == "patch" || act == "remove" {
				hasMut = true
				break
			}
		}
		if hasMut && isUnattendedContext(ctx) {
			if err := s.requireApproval(ctx, name, args); err != nil {
				return nil, err
			}
		}
		return s.cfg.Memory.ApplyBatch(target, ops)
	default:
		return nil, fmt.Errorf("unhandled tool: %s", name)
	}
}

func (s *Server) requireApproval(ctx context.Context, toolName string, args map[string]any) error {
	if s.cfg.ApprovalFunc == nil {
		return fmt.Errorf("%s denied: operator approval required (fail-closed)", toolName)
	}
	approved, err := s.cfg.ApprovalFunc(ctx, toolName, args)
	if err != nil {
		return fmt.Errorf("%s denied: approval error: %w", toolName, err)
	}
	if !approved {
		return fmt.Errorf("%s denied: operator rejected", toolName)
	}
	return nil
}

func isRuleTool(name string) bool {
	switch name {
	case "rule_list", "rule_pin", "skill_pin", "rule_unpin":
		return true
	default:
		return false
	}
}

func isSkillTool(name string) bool {
	switch name {
	case "skills_list", "skill_view", "skill_manage":
		return true
	default:
		return false
	}
}

type contextKey int

const unattendedContextKey contextKey = 1

// WithUnattended marks a context as unattended/worker-originated so mutating
// memory_manage operations (patch/remove) enforce operator approval.
func WithUnattended(ctx context.Context) context.Context {
	return context.WithValue(ctx, unattendedContextKey, true)
}

func isUnattendedContext(ctx context.Context) bool {
	if v, ok := ctx.Value(unattendedContextKey).(bool); ok && v {
		return true
	}
	if raw := strings.TrimSpace(os.Getenv(hub.EnvWorkerDepth)); raw != "" {
		if n, err := strconv.Atoi(raw); err != nil || n >= 1 {
			return true
		}
	}
	return false
}

func parseMemoryOps(args map[string]any) ([]learning.MemoryOp, error) {
	if rawOps, ok := args["operations"]; ok && rawOps != nil {
		b, err := json.Marshal(rawOps)
		if err != nil {
			return nil, fmt.Errorf("invalid operations: %w", err)
		}
		var ops []struct {
			Action  string `json:"action"`
			Content string `json:"content"`
			OldText string `json:"old_text"`
		}
		if err := json.Unmarshal(b, &ops); err != nil {
			return nil, fmt.Errorf("invalid operations array: %w", err)
		}
		out := make([]learning.MemoryOp, 0, len(ops))
		for _, op := range ops {
			out = append(out, learning.MemoryOp{
				Action:  op.Action,
				Content: op.Content,
				OldText: op.OldText,
			})
		}
		return out, nil
	}
	action, _ := args["action"].(string)
	content, _ := args["content"].(string)
	oldText, _ := args["old_text"].(string)
	if strings.TrimSpace(action) == "" {
		return nil, fmt.Errorf("memory_manage requires operations array or action")
	}
	return []learning.MemoryOp{{
		Action:  action,
		Content: content,
		OldText: oldText,
	}}, nil
}

func (s *Server) searchMemories(query string) (any, error) {
	if s.cfg.TelesenseHome == "" && s.cfg.Memory == nil {
		return map[string]any{"matches": []string{}}, nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	red := redact.NewRedactor()
	var matches []map[string]any
	targets := []struct {
		target string
		name   string
	}{
		{target: "memory", name: "MEMORY.md"},
		{target: "user", name: "USER.md"},
	}
	for _, t := range targets {
		var content string
		if s.cfg.Memory != nil {
			raw, _, _, err := s.cfg.Memory.LoadSnapshot(t.target)
			if err != nil {
				continue
			}
			content = raw
		} else {
			p := filepath.Join(s.cfg.TelesenseHome, "memories", t.name)
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			content = string(b)
		}
		for i, line := range strings.Split(content, "\n") {
			if q == "" || strings.Contains(strings.ToLower(line), q) {
				matches = append(matches, map[string]any{"file": t.name, "line": i + 1, "text": red.RedactString(line)})
			}
		}
	}
	return map[string]any{"matches": matches}, nil
}

func (s *Server) manageCron(ctx context.Context, args map[string]any) (any, error) {
	if s.cfg.DB == nil {
		return nil, fmt.Errorf("db not configured")
	}
	action, _ := args["action"].(string)
	switch action {
	case "list":
		return s.cfg.DB.ListCronJobs(ctx)
	case "create":
		name, _ := args["name"].(string)
		sched, _ := args["schedule"].(string)
		cmd, _ := args["command"].(string)
		cls := policy.ClassifyTool(policy.ToolRequest{
			Harness:  "mcp",
			ToolName: "bash",
			Command:  cmd,
		})
		if cls.Tier >= policy.Tier2Risky {
			return nil, fmt.Errorf("cronjob_manage command rejected by policy (%s): %s", cls.RuleID, cls.Reason)
		}
		enabled := true
		if b, ok := args["enabled"].(bool); ok {
			enabled = b
		}
		j := &store.CronJob{Name: name, Schedule: sched, Command: cmd, Enabled: enabled}
		if err := s.cfg.DB.CreateCronJob(ctx, j); err != nil {
			return nil, err
		}
		return j, nil
	case "set_enabled":
		id, _ := args["id"].(string)
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("cronjob_manage set_enabled requires id")
		}
		enabled, _ := args["enabled"].(bool)
		if enabled {
			var cmd string
			err := s.cfg.DB.SQL().QueryRowContext(ctx, `SELECT command FROM cron_jobs WHERE id = ?`, id).Scan(&cmd)
			if errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("cron job %q not found", id)
			}
			if err != nil {
				return nil, err
			}
			cls := policy.ClassifyTool(policy.ToolRequest{
				Harness:  "mcp",
				ToolName: "bash",
				Command:  cmd,
			})
			if cls.Tier >= policy.Tier2Risky {
				return nil, fmt.Errorf("cronjob_manage command rejected by policy (%s): %s", cls.RuleID, cls.Reason)
			}
		}
		flag := 0
		if enabled {
			flag = 1
		}
		res, err := s.cfg.DB.SQL().ExecContext(ctx, `UPDATE cron_jobs SET enabled = ? WHERE id = ?`, flag, id)
		if err != nil {
			return nil, err
		}
		if n, raErr := res.RowsAffected(); raErr == nil && n == 0 {
			return nil, fmt.Errorf("cron job %q not found", id)
		}
		return map[string]any{"ok": true, "id": id, "enabled": enabled}, nil
	default:
		return nil, fmt.Errorf("unsupported cronjob_manage action %q", action)
	}
}

func findTool(name string) (toolDef, bool) {
	for _, t := range allTools {
		if t.Name == name {
			return t, true
		}
	}
	return toolDef{}, false
}

func extractBearer(authHeader string) (string, bool) {
	parts := strings.SplitN(strings.TrimSpace(authHeader), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	return tok, tok != ""
}

func isLoopbackHostName(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	return h == "127.0.0.1" || strings.EqualFold(h, "localhost") || h == "::1"
}

func isLoopbackHost(hostport string) bool {
	hp := strings.TrimSpace(hostport)
	if hp == "" {
		return false
	}
	host, _, err := net.SplitHostPort(hp)
	if err != nil {
		host = hp
	}
	return isLoopbackHostName(host)
}

func isLoopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return isLoopbackHostName(u.Hostname())
}

func headerDepth(r *http.Request) int {
	raw := strings.TrimSpace(r.Header.Get(HeaderWorkerDepth))
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 1
	}
	return n
}

func writeRPCError(w http.ResponseWriter, id any, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	})
}
