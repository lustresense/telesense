package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lustresense/telesense/internal/autorakit"
	"github.com/lustresense/telesense/internal/calibrate"
	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/cron"
	"github.com/lustresense/telesense/internal/daemon"
	"github.com/lustresense/telesense/internal/driver"
	"github.com/lustresense/telesense/internal/driver/agy"
	"github.com/lustresense/telesense/internal/driver/claude"
	"github.com/lustresense/telesense/internal/driver/codex"
	"github.com/lustresense/telesense/internal/driver/gemini"
	"github.com/lustresense/telesense/internal/driver/manifest"
	"github.com/lustresense/telesense/internal/driver/omp"
	"github.com/lustresense/telesense/internal/hostctx"
	"github.com/lustresense/telesense/internal/hub"
	"github.com/lustresense/telesense/internal/learning"
	"github.com/lustresense/telesense/internal/mcpserver"
	"github.com/lustresense/telesense/internal/policy"
	"github.com/lustresense/telesense/internal/redact"
	"github.com/lustresense/telesense/internal/secrets"
	"github.com/lustresense/telesense/internal/store"
	"github.com/lustresense/telesense/internal/telegram"
	"github.com/lustresense/telesense/internal/ui/web"
)

const (
	// Version is the current TeleSense release version.
	Version = "0.0.1"

	metaOwnerUserID = "owner_user_id"
	metaActiveEng   = "active_engine"
	metaActiveMode  = "active_mode"

	defaultEngine       = "agy"
	defaultMode         = string(mcpserver.ModeRW)
	idleReapInterval    = 1 * time.Hour
	defaultIdleCutoff   = 1 * time.Hour
	maxRecentLogEntries = 50
	memoryNudgeInterval = 10
)

// ApprovalRequest is the JSON payload accepted by POST /internal/approve.
// It mirrors policy.ToolRequest plus optional classification metadata.
type ApprovalRequest struct {
	Harness        string   `json:"harness,omitempty"`
	ToolName       string   `json:"tool_name,omitempty"`
	Command        string   `json:"command,omitempty"`
	Args           []string `json:"args,omitempty"`
	Paths          []string `json:"paths,omitempty"`
	RawInput       string   `json:"raw_input,omitempty"`
	BrainstormMode bool     `json:"brainstorm_mode,omitempty"`
	LocalHostKind  string   `json:"local_host_kind,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	RuleID         string   `json:"rule_id,omitempty"`
}

// ApprovalResponse is the JSON payload returned by POST /internal/approve.
type ApprovalResponse struct {
	Approved bool   `json:"approved"`
	Reason   string `json:"reason,omitempty"`
}

// ApprovalPromptFunc is a pluggable handler for POST /internal/approve (used in tests or custom UIs).
type ApprovalPromptFunc func(ctx context.Context, req ApprovalRequest) (bool, string)

// Config configures the integrated TeleSense App.
type Config struct {
	HomeDir            string
	WorkDir            string
	ProjectsDir        string
	Version            string
	LogLevel           slog.Level
	SkipLock           bool
	TelegramBaseURL    string
	HTTPClient         *http.Client
	AutoRakitGenerator autorakit.GeneratorFunc
	ApprovalPromptFunc ApprovalPromptFunc
	CronRunner         cron.JobRunner
	DisableWeb         bool
	DisableMCP         bool
	PollTimeoutSec     int
	PollRetryDelay     time.Duration
}

type frozenMemories struct {
	memoryMD    string
	userMD      string
	skillsBlock string
	skillNames  []string
}

// RuntimeFile is persisted at ~/.telesense/runtime.json with mode 0600.
type RuntimeFile struct {
	PID         int    `json:"pid"`
	MCPAddr     string `json:"mcp_addr"`
	MCPURL      string `json:"mcp_url"`
	WebURL      string `json:"web_url"`
	ApprovalURL string `json:"approval_url,omitempty"`
	Version     string `json:"version"`
	StartedAt   string `json:"started_at"`
}

type activeTurnStat struct {
	SessionID   string
	Engine      string
	Model       string
	CurrentTool string
	ToolCalls   int
	StartedAt   time.Time
}

type cachedModelList struct {
	Engine string
	Models []DiscoveredModel
}

// App wires all TeleSense subsystems into a single cohesive runtime.
type App struct {
	cfg          Config
	Daemon       *daemon.Daemon
	Registry     *driver.Registry
	Sessions     *hub.SessionManager
	Workers      *hub.WorkerManager
	Notes        *learning.NotesStore
	Memory       *learning.MemoryStore
	ForkRunner   *learning.ForkRunner
	MCP          *mcpserver.Server
	Web          *web.Server
	Scheduler    *cron.Scheduler
	Admission    *telegram.Admission
	Gateway      *telegram.Gateway
	LiveUsage    *LiveUsageManager
	rulesAdapter *appRuleManager

	mu               sync.RWMutex
	memMu            sync.Mutex
	gwLifecycleMu    sync.Mutex
	activeEngine     string
	activeMode       string
	mcpBearerToken   string
	botConfigured    bool
	pairingCode      string
	gatewayStatus    string
	mcpAddr          string
	mcpURL           string
	webURL           string
	approvalURL      string
	approvalSrv      *http.Server
	approvalLn       net.Listener
	topicSessions    map[telegram.TopicKey]string
	pendingCarryover map[telegram.TopicKey]string
	activeHandles    map[telegram.TopicKey]driver.SessionHandle
	activeTurns      map[telegram.TopicKey]activeTurnStat
	frozenMem        map[string]frozenMemories
	sessionTurns     map[string]int
	forkCancels      map[string]context.CancelFunc
	uiProjCache      map[telegram.TopicKey][]ProjectCandidate
	uiModelCache     map[telegram.TopicKey]cachedModelList
	recentLogs       []string

	seqMu      sync.Mutex
	sessionSeq map[string]int

	runCtx          context.Context
	runCancel       context.CancelFunc
	telegramCancel  context.CancelFunc
	liveUsageCancel context.CancelFunc
	gwDone          chan struct{}
	luDone          chan struct{}
	wg              sync.WaitGroup
}

// New constructs and wires an App instance without starting background loops.
func New(cfg Config) (*App, error) {
	if cfg.HomeDir == "" {
		h, err := core.ResolveHomeDir()
		if err != nil {
			return nil, fmt.Errorf("app: resolve home dir: %w", err)
		}
		cfg.HomeDir = h
	}
	if cfg.WorkDir == "" {
		if wd, err := os.Getwd(); err == nil {
			cfg.WorkDir = wd
		}
	}
	if strings.TrimSpace(cfg.ProjectsDir) == "" {
		if v := strings.TrimSpace(os.Getenv("TELESENSE_PROJECTS_DIR")); v != "" {
			cfg.ProjectsDir = v
		} else if v := strings.TrimSpace(os.Getenv("AGY_TG_PROJECTS_DIR")); v != "" {
			cfg.ProjectsDir = v
		}
	}
	if cfg.Version == "" {
		cfg.Version = Version
	}

	if err := core.EnsureHomeLayout(cfg.HomeDir); err != nil {
		return nil, fmt.Errorf("app: ensure home layout: %w", err)
	}

	redactor := redact.NewRedactor()
	d, err := daemon.New(daemon.Config{
		HomeDir:  cfg.HomeDir,
		Version:  cfg.Version,
		LogLevel: cfg.LogLevel,
		Redactor: redactor,
		SkipLock: cfg.SkipLock,
	})
	if err != nil {
		return nil, fmt.Errorf("app: init daemon: %w", err)
	}

	// Load or initialize secrets bundle (MCP bearer token + optional Telegram bot token).
	bundle, err := d.Secrets.Load()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			_ = d.Close()
			return nil, fmt.Errorf("app: load secrets bundle: %w", err)
		}
		bundle = &secrets.Bundle{}
	}
	if strings.TrimSpace(bundle.MCPBearerToken) == "" {
		tok, genErr := randomHex(32)
		if genErr != nil {
			_ = d.Close()
			return nil, fmt.Errorf("app: generate mcp bearer token: %w", genErr)
		}
		bundle.MCPBearerToken = tok
		if saveErr := d.Secrets.Save(bundle); saveErr != nil {
			_ = d.Close()
			return nil, fmt.Errorf("app: persist generated mcp bearer token: %w", saveErr)
		}
	}
	d.Redactor.RegisterSecret(bundle.MCPBearerToken)
	if bundle.TelegramBotToken != "" {
		d.Redactor.RegisterSecret(bundle.TelegramBotToken)
	}

	// Restore persisted metadata from hub.db.
	ctx := context.Background()
	var ownerID int64
	if rawOwner, ok, err := d.DB.GetMeta(ctx, metaOwnerUserID); err == nil && ok {
		if parsed, parseErr := strconv.ParseInt(strings.TrimSpace(rawOwner), 10, 64); parseErr == nil && parsed > 0 {
			ownerID = parsed
		}
	}
	activeEng := defaultEngine
	if savedEng, ok, err := d.DB.GetMeta(ctx, metaActiveEng); err == nil && ok && strings.TrimSpace(savedEng) != "" {
		activeEng = strings.ToLower(strings.TrimSpace(savedEng))
	}
	activeMode := defaultMode
	if savedMode, ok, err := d.DB.GetMeta(ctx, metaActiveMode); err == nil && ok && strings.TrimSpace(savedMode) != "" {
		activeMode = strings.ToUpper(strings.TrimSpace(savedMode))
	}

	// Register Big 5 + Extended 4 + user TOML manifests.
	reg := driver.NewRegistry()
	registerAllDrivers(reg, filepath.Join(cfg.HomeDir, "harnesses"), d.Logger)

	if _, ok := reg.Get(activeEng); !ok {
		activeEng = defaultEngine
	}

	sessions := hub.NewSessionManager(d.DB, reg, nil)
	workers := hub.NewWorkerManager(d.DB, 4)
	notes := learning.NewNotesStore(cfg.HomeDir)
	memory := learning.NewMemoryStore(cfg.HomeDir, func(s string) []string {
		return core.ScanForThreats(s, core.ScopeStrict)
	})
	rulesAdapter := &appRuleManager{homeDir: cfg.HomeDir}

	cronRunner := cfg.CronRunner
	if cronRunner == nil {
		cronRunner = cron.NewExecRunner(cfg.HomeDir, d.Redactor.RedactString)
	}
	scheduler := cron.NewScheduler(d.DB, cronRunner, 30*time.Second)
	scheduler.SetHomeDir(cfg.HomeDir)

	admission := telegram.NewAdmission(ownerID)

	a := &App{
		cfg:              cfg,
		Daemon:           d,
		Registry:         reg,
		Sessions:         sessions,
		Workers:          workers,
		Notes:            notes,
		Memory:           memory,
		rulesAdapter:     rulesAdapter,
		Scheduler:        scheduler,
		Admission:        admission,
		activeEngine:     activeEng,
		activeMode:       activeMode,
		mcpBearerToken:   bundle.MCPBearerToken,
		botConfigured:    strings.TrimSpace(bundle.TelegramBotToken) != "",
		gatewayStatus:    "stopped",
		topicSessions:    make(map[telegram.TopicKey]string),
		pendingCarryover: make(map[telegram.TopicKey]string),
		activeHandles:    make(map[telegram.TopicKey]driver.SessionHandle),
		activeTurns:      make(map[telegram.TopicKey]activeTurnStat),
		frozenMem:        make(map[string]frozenMemories),
		sessionTurns:     make(map[string]int),
		forkCancels:      make(map[string]context.CancelFunc),
		uiProjCache:      make(map[telegram.TopicKey][]ProjectCandidate),
		uiModelCache:     make(map[telegram.TopicKey]cachedModelList),
		sessionSeq:       make(map[string]int),
	}

	a.ForkRunner = learning.NewForkRunner(learning.BackgroundForkFunc(a.runBackgroundLearningReview), 2)

	if !cfg.DisableMCP {
		mcpSrv, err := mcpserver.NewServer(mcpserver.Config{
			Addr:          "127.0.0.1:0",
			BearerToken:   bundle.MCPBearerToken,
			TelesenseHome: cfg.HomeDir,
			DB:            d.DB,
			Rules:         rulesAdapter,
			Skills:        rulesAdapter,
			Workers:       workers,
			Notes:         notes,
			Memory:        memory,
			ApprovalFunc:  a.requestMCPApproval,
		})
		if err != nil {
			_ = d.Close()
			return nil, fmt.Errorf("app: init mcp server: %w", err)
		}
		a.MCP = mcpSrv
	}

	if !cfg.DisableWeb {
		a.Web = web.NewServer(a)
		a.Web.SetAuthFile(filepath.Join(cfg.HomeDir, "web_auth.json"))
	}

	if strings.TrimSpace(bundle.TelegramBotToken) != "" {
		a.Gateway = a.buildGateway(strings.TrimSpace(bundle.TelegramBotToken))
		a.initOrRefreshLiveUsage(a.Gateway.Client())
		a.gatewayStatus = "configured"
	}

	a.recordLog(fmt.Sprintf("initialized telesense v%s (engine=%s, drivers=%d)", cfg.Version, a.activeEngine, len(reg.List())))
	return a, nil
}

type dbOffsetStore struct {
	db *store.DB
}

func (s dbOffsetStore) GetKV(key string) (string, error) {
	if s.db == nil {
		return "", nil
	}
	val, ok, err := s.db.GetMeta(context.Background(), key)
	if err != nil || !ok {
		return "", err
	}
	return val, nil
}

func (s dbOffsetStore) SetKV(key, val string) error {
	if s.db == nil {
		return nil
	}
	return s.db.SetMeta(context.Background(), key, val)
}

func (a *App) initOrRefreshLiveUsage(cli *telegram.Client) {
	if cli == nil {
		return
	}
	agyBin := a.calibratedBinaryPath("agy")
	if agyBin == "" {
		agyBin = "agy"
	}
	a.mu.Lock()
	if a.LiveUsage == nil {
		a.LiveUsage = NewLiveUsageManager(agyBin, a.cfg.HomeDir, a.Daemon.DB, cli)
		a.LiveUsage.SetBusyFn(a.Sessions.HasAnyActiveTurn)
	} else {
		a.LiveUsage.SetSender(NewTelegramLiveUsageSender(cli))
		a.LiveUsage.SetBusyFn(a.Sessions.HasAnyActiveTurn)
	}
	a.mu.Unlock()
}

func registerAllDrivers(reg *driver.Registry, harnessDir string, logger *slog.Logger) {
	// Big 5 native drivers.
	reg.Register(omp.New())
	reg.Register(agy.New())
	reg.Register(claude.New())
	reg.Register(codex.New())
	reg.Register(gemini.New())

	// Extended 4 declarative catalog.
	for _, m := range manifest.ExtendedCatalog() {
		reg.Register(manifest.New(m))
	}

	// User-defined ~/.telesense/harnesses/*.toml manifests.
	reloadManifestDir(reg, harnessDir, logger)
}

func reloadManifestDir(reg *driver.Registry, harnessDir string, logger *slog.Logger) {
	drivers, err := manifest.LoadDir(harnessDir)
	if err != nil {
		if logger != nil {
			logger.Warn("failed to load harness manifests", "dir", harnessDir, "error", err.Error())
		}
		return
	}
	for _, d := range drivers {
		reg.Register(d)
	}
}

func (a *App) buildGateway(botToken string) *telegram.Gateway {
	opts := make([]telegram.ClientOption, 0, 2)
	if strings.TrimSpace(a.cfg.TelegramBaseURL) != "" {
		opts = append(opts, telegram.WithBaseURL(a.cfg.TelegramBaseURL))
	}
	if a.cfg.HTTPClient != nil {
		opts = append(opts, telegram.WithHTTPClient(a.cfg.HTTPClient))
	}
	client := telegram.NewClient(botToken, opts...)
	return telegram.NewGateway(telegram.GatewayConfig{
		Client:                 client,
		Admission:              a.Admission,
		Router:                 a,
		CommandHandler:         a,
		ExtendedCommandHandler: a,
		UICallbackHandler:      a,
		PairingHandler:         a,
		ApprovalHandler:        a,
		OffsetStore:            dbOffsetStore{db: a.Daemon.DB},
		PollTimeoutSec:         a.cfg.PollTimeoutSec,
		PollRetryDelay:         a.cfg.PollRetryDelay,
	})
}

// Start boots MCP, Web UI, runtime.json, cron scheduler, idle reaper, and Telegram gateway.
func (a *App) Start(ctx context.Context) error {
	a.mu.Lock()
	if a.runCancel != nil {
		a.mu.Unlock()
		return errors.New("app: already started")
	}
	runCtx, runCancel := context.WithCancel(ctx)
	a.runCtx = runCtx
	a.runCancel = runCancel
	a.mu.Unlock()

	if recovered, err := a.Sessions.RecoverOnBoot(runCtx); err != nil {
		a.Daemon.Logger.Warn("session recovery warning", "error", err.Error())
	} else if len(recovered) > 0 {
		a.recordLog(fmt.Sprintf("recovered %d interrupted session(s)", len(recovered)))
	}
	if err := core.SyncOMPAppendSystemPrompt(a.cfg.HomeDir, ""); err != nil {
		a.Daemon.Logger.Warn("omp system prompt sync warning", "error", err.Error())
	}

	if a.MCP != nil {
		addr, err := a.MCP.Start()
		if err != nil {
			a.Close(context.Background())
			return fmt.Errorf("app: start mcp server: %w", err)
		}
		a.mu.Lock()
		a.mcpAddr = addr
		a.mcpURL = "http://" + addr + "/mcp"
		a.mu.Unlock()
		a.recordLog("mcp server listening on " + addr)
	}

	if a.Web != nil {
		url, err := a.Web.Start()
		if err != nil {
			a.Close(context.Background())
			return fmt.Errorf("app: start web server: %w", err)
		}
		a.mu.Lock()
		a.webURL = url
		a.mu.Unlock()
		a.recordLog("web ui listening on " + url)
	}

	if err := a.startApprovalServer(); err != nil {
		a.Close(context.Background())
		return fmt.Errorf("app: start approval server: %w", err)
	}

	if err := a.writeRuntimeJSON(); err != nil {
		a.Daemon.Logger.Warn("failed to write runtime.json", "error", err.Error())
	}

	// Start cron scheduler loop.
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		_ = a.Scheduler.Run(runCtx)
	}()

	// Start 1h idle session reaper & inbound cache cleanup loop.
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		ticker := time.NewTicker(idleReapInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case now := <-ticker.C:
				if reaped, err := a.Sessions.ReapIdle(runCtx, now.Add(-defaultIdleCutoff)); err != nil {
					a.Daemon.Logger.Warn("idle reaper failed", "error", err.Error())
				} else if len(reaped) > 0 {
					a.recordLog(fmt.Sprintf("reaped %d idle session(s)", len(reaped)))
				}
				cacheDir := filepath.Join(a.cfg.HomeDir, "cache", "inbound")
				if removed, err := CleanInboundCache(cacheDir, 7*24*time.Hour); err != nil {
					a.Daemon.Logger.Warn("inbound cache cleanup failed", "error", err.Error())
				} else if removed > 0 {
					a.recordLog(fmt.Sprintf("cleaned %d expired inbound cache file(s)", removed))
				}
				if pruned, err := a.Daemon.DB.PruneOldData(runCtx, 10000, 7*24*time.Hour); err != nil {
					a.Daemon.Logger.Warn("db prune failed", "error", err.Error())
				} else if pruned > 0 {
					a.recordLog(fmt.Sprintf("pruned %d old db row(s)", pruned))
				}
			}
		}
	}()

	// Start Telegram gateway if configured.
	a.mu.RLock()
	gw := a.Gateway
	a.mu.RUnlock()
	if gw != nil {
		a.startGatewayLocked(gw)
	}

	return nil
}

func (a *App) currentGateway() *telegram.Gateway {
	a.mu.RLock()
	gw := a.Gateway
	a.mu.RUnlock()
	return gw
}

func (a *App) startGatewayLocked(gw *telegram.Gateway) {
	a.gwLifecycleMu.Lock()
	defer a.gwLifecycleMu.Unlock()

	a.mu.Lock()
	if a.Gateway != gw {
		a.mu.Unlock()
		return
	}
	if a.telegramCancel != nil {
		a.telegramCancel()
		a.telegramCancel = nil
	}
	if a.liveUsageCancel != nil {
		a.liveUsageCancel()
		a.liveUsageCancel = nil
	}
	oldGWDone := a.gwDone
	oldLUDone := a.luDone
	a.gwDone = nil
	a.luDone = nil
	a.mu.Unlock()

	waitDone := func(ch chan struct{}, timeout time.Duration) {
		if ch == nil {
			return
		}
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-ch:
		case <-timer.C:
		}
	}
	waitDone(oldGWDone, 2*time.Second)
	waitDone(oldLUDone, 2*time.Second)

	a.mu.Lock()
	if a.Gateway != gw {
		a.mu.Unlock()
		return
	}
	base := a.runCtx
	if base == nil {
		a.mu.Unlock()
		return
	}
	gwCtx, gwCancel := context.WithCancel(base)
	a.telegramCancel = gwCancel
	a.gatewayStatus = "running"
	gwDone := make(chan struct{})
	a.gwDone = gwDone

	lu := a.LiveUsage
	var luCtx context.Context
	var luDone chan struct{}
	if lu != nil {
		var luCancel context.CancelFunc
		luCtx, luCancel = context.WithCancel(base)
		a.liveUsageCancel = luCancel
		luDone = make(chan struct{})
		a.luDone = luDone
	}
	cli := gw.Client()
	if lu != nil {
		a.wg.Add(1)
	}
	if cli != nil {
		a.wg.Add(1)
	}
	a.wg.Add(1)
	a.mu.Unlock()

	if lu != nil {
		go func() {
			defer a.wg.Done()
			defer close(luDone)
			lu.RunLoop(luCtx)
		}()
	}

	if cli != nil {
		go func() {
			defer a.wg.Done()
			cmdCtx, cancel := context.WithTimeout(gwCtx, 10*time.Second)
			defer cancel()
			if err := cli.SetMyCommands(cmdCtx, telegram.DefaultBotCommands()); err != nil {
				a.Daemon.Logger.Warn("failed to register telegram bot commands", "error", err.Error())
			}
		}()
	}

	a.recordLog("telegram gateway started")
	go func() {
		defer a.wg.Done()
		defer close(gwDone)
		err := gw.Run(gwCtx)
		a.mu.Lock()
		if a.Gateway == gw && a.gwDone == gwDone {
			if a.gatewayStatus == "paused_on_device" && (err == nil || errors.Is(err, context.Canceled)) {
				// Preserve intentional On Device pause state.
			} else if err != nil && !errors.Is(err, context.Canceled) {
				a.gatewayStatus = "error"
				a.Daemon.Logger.Warn("telegram gateway stopped with error", "error", err.Error())
			} else {
				a.gatewayStatus = "stopped"
			}
		}
		a.mu.Unlock()
	}()
}

// CleanInboundCache removes regular files older than maxAge from cacheDir,
// skipping directories, symlinks, and non-regular files.
func CleanInboundCache(cacheDir string, maxAge time.Duration) (int, error) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		full := filepath.Join(cacheDir, entry.Name())
		info, lerr := os.Lstat(full)
		if lerr != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if info.ModTime().Before(cutoff) {
			if rerr := os.Remove(full); rerr == nil {
				removed++
			}
		}
	}
	return removed, nil
}

// RuntimeJSONPath returns ~/.telesense/runtime.json.
func (a *App) RuntimeJSONPath() string {
	return filepath.Join(a.cfg.HomeDir, "runtime.json")
}

// MCPBearerToken returns the active loopback MCP bearer token.
func (a *App) MCPBearerToken() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.mcpBearerToken
}

// ApprovalURL returns the active loopback approval bridge URL.
func (a *App) ApprovalURL() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.approvalURL
}

func (a *App) startApprovalServer() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen 127.0.0.1:0: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/approve", a.handleApproveHTTP)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      policy.MaxApprovalWait + 15*time.Second,
		IdleTimeout:       60 * time.Second,
	}

	url := "http://" + ln.Addr().String() + "/internal/approve"
	a.mu.Lock()
	a.approvalLn = ln
	a.approvalSrv = srv
	a.approvalURL = url
	a.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.Daemon.Logger.Warn("approval bridge server stopped with error", "error", err.Error())
		}
	}()
	a.recordLog("approval bridge listening on " + url)
	return nil
}

func (a *App) handleApproveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Constant-time Bearer token check against MCPBearerToken.
	expected := a.MCPBearerToken()
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if expected == "" || !strings.HasPrefix(authHeader, prefix) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(ApprovalResponse{Approved: false, Reason: "unauthorized"})
		return
	}
	got := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
	if len(got) != len(expected) || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(ApprovalResponse{Approved: false, Reason: "unauthorized"})
		return
	}

	var req ApprovalRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(ApprovalResponse{Approved: false, Reason: "invalid json payload"})
		return
	}

	// Pluggable prompt function (primarily for deterministic testing).
	if a.cfg.ApprovalPromptFunc != nil {
		ctx, cancel := context.WithTimeout(r.Context(), policy.MaxApprovalWait)
		defer cancel()
		ok, reason := a.cfg.ApprovalPromptFunc(ctx, req)
		_ = json.NewEncoder(w).Encode(ApprovalResponse{Approved: ok, Reason: reason})
		return
	}

	// Default live path: post inline approval keyboard to paired Telegram owner.
	a.mu.RLock()
	gw := a.Gateway
	a.mu.RUnlock()
	ownerID := a.Admission.OwnerID()
	if gw == nil || gw.Client() == nil || ownerID <= 0 {
		_ = json.NewEncoder(w).Encode(ApprovalResponse{
			Approved: false,
			Reason:   "telegram gateway not active or paired",
		})
		return
	}

	summary := req.Reason
	if summary == "" {
		summary = fmt.Sprintf("Approve %s tool %s?", req.Harness, req.ToolName)
	}
	detail := req.Command
	if detail == "" && len(req.Paths) > 0 {
		detail = strings.Join(req.Paths, ", ")
	}
	if detail == "" {
		detail = req.RawInput
	}
	if len(detail) > 1000 {
		detail = detail[:1000] + "..."
	}

	pending := gw.Approvals().Register(ownerID, 0, summary, detail)
	_ = a.Daemon.DB.CreatePendingApproval(r.Context(), &store.PendingApproval{
		ID:      pending.ID,
		Kind:    "tool_hook",
		Summary: a.Daemon.Redactor.RedactString(summary),
		Payload: a.Daemon.Redactor.RedactString(detail),
	})

	kb, err := telegram.BuildApprovalKeyboard(pending.ID)
	if err != nil {
		pending.Resolve(telegram.ApprovalDeny)
		_ = a.Daemon.DB.ResolveApproval(context.Background(), pending.ID, "denied")
		_ = json.NewEncoder(w).Encode(ApprovalResponse{Approved: false, Reason: fmt.Sprintf("build keyboard failed: %v", err)})
		return
	}

	text := fmt.Sprintf("Approval Required\n\n%s\n\n%s", a.Daemon.Redactor.RedactString(summary), a.Daemon.Redactor.RedactString(detail))
	if _, err := gw.Client().SendMessage(r.Context(), telegram.SendMessageRequest{
		ChatID:      ownerID,
		Text:        text,
		ReplyMarkup: kb,
	}); err != nil {
		pending.Resolve(telegram.ApprovalDeny)
		_ = a.Daemon.DB.ResolveApproval(context.Background(), pending.ID, "denied")
		_ = json.NewEncoder(w).Encode(ApprovalResponse{Approved: false, Reason: fmt.Sprintf("send telegram prompt failed: %v", err)})
		return
	}

	waitCtx, cancel := context.WithTimeout(r.Context(), policy.MaxApprovalWait)
	defer cancel()
	choiceCh := make(chan telegram.ApprovalChoice, 1)
	go func() {
		choiceCh <- pending.Wait()
	}()

	select {
	case <-waitCtx.Done():
		pending.Resolve(telegram.ApprovalDeny)
		_ = a.Daemon.DB.ResolveApproval(context.Background(), pending.ID, "denied")
		_ = json.NewEncoder(w).Encode(ApprovalResponse{Approved: false, Reason: "approval timed out or cancelled"})
	case choice := <-choiceCh:
		approved := choice == telegram.ApprovalOnce || choice == telegram.ApprovalSession
		reason := fmt.Sprintf("operator decision: %s", choice)
		_ = json.NewEncoder(w).Encode(ApprovalResponse{Approved: approved, Reason: reason})
	}
}

func (a *App) requestMCPApproval(ctx context.Context, toolName string, args map[string]any) (bool, error) {
	gw := a.currentGateway()
	ownerID := a.Admission.OwnerID()
	if gw == nil || gw.Client() == nil || ownerID <= 0 {
		return false, errors.New("telegram gateway not active or paired")
	}

	summary := fmt.Sprintf("Approve MCP tool %s?", toolName)
	var detail string
	if len(args) > 0 {
		if raw, err := json.Marshal(args); err == nil {
			detail = string(raw)
		}
	}
	if len(detail) > 1000 {
		detail = detail[:1000] + "..."
	}

	pending := gw.Approvals().Register(ownerID, 0, summary, detail)
	_ = a.Daemon.DB.CreatePendingApproval(ctx, &store.PendingApproval{
		ID:      pending.ID,
		Kind:    "mcp_tool",
		Summary: a.Daemon.Redactor.RedactString(summary),
		Payload: a.Daemon.Redactor.RedactString(detail),
	})

	kb, err := telegram.BuildApprovalKeyboard(pending.ID)
	if err != nil {
		pending.Resolve(telegram.ApprovalDeny)
		_ = a.Daemon.DB.ResolveApproval(context.Background(), pending.ID, "denied")
		return false, fmt.Errorf("build keyboard failed: %w", err)
	}

	text := fmt.Sprintf("Approval Required\n\n%s", a.Daemon.Redactor.RedactString(summary))
	if detail != "" {
		text += "\n\n" + a.Daemon.Redactor.RedactString(detail)
	}
	if _, err := gw.Client().SendMessage(ctx, telegram.SendMessageRequest{
		ChatID:      ownerID,
		Text:        text,
		ReplyMarkup: kb,
	}); err != nil {
		pending.Resolve(telegram.ApprovalDeny)
		_ = a.Daemon.DB.ResolveApproval(context.Background(), pending.ID, "denied")
		return false, fmt.Errorf("send telegram prompt failed: %w", err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, policy.MaxApprovalWait)
	defer cancel()
	choiceCh := make(chan telegram.ApprovalChoice, 1)
	go func() {
		choiceCh <- pending.Wait()
	}()

	select {
	case <-waitCtx.Done():
		pending.Resolve(telegram.ApprovalDeny)
		_ = a.Daemon.DB.ResolveApproval(context.Background(), pending.ID, "denied")
		return false, fmt.Errorf("approval timed out or cancelled")
	case choice := <-choiceCh:
		return choice == telegram.ApprovalOnce || choice == telegram.ApprovalSession, nil
	}
}

func (a *App) writeRuntimeJSON() error {
	a.mu.RLock()
	rf := RuntimeFile{
		PID:         os.Getpid(),
		MCPAddr:     a.mcpAddr,
		MCPURL:      a.mcpURL,
		WebURL:      a.webURL,
		ApprovalURL: a.approvalURL,
		Version:     a.cfg.Version,
		StartedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	a.mu.RUnlock()

	data, err := json.MarshalIndent(rf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := a.RuntimeJSONPath()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-runtime-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// Close gracefully shuts down all servers, background loops, and daemon resources.
func (a *App) Close(ctx context.Context) error {
	a.mu.Lock()
	if a.telegramCancel != nil {
		a.telegramCancel()
		a.telegramCancel = nil
	}
	if a.liveUsageCancel != nil {
		a.liveUsageCancel()
		a.liveUsageCancel = nil
	}
	if a.runCancel != nil {
		a.runCancel()
		a.runCancel = nil
	}
	a.runCtx = nil
	forkCancels := make([]context.CancelFunc, 0, len(a.forkCancels))
	for k, fn := range a.forkCancels {
		if fn != nil {
			forkCancels = append(forkCancels, fn)
		}
		delete(a.forkCancels, k)
	}
	approvalSrv := a.approvalSrv
	a.approvalSrv = nil
	a.approvalLn = nil
	handles := make([]driver.SessionHandle, 0, len(a.activeHandles))
	for k, h := range a.activeHandles {
		handles = append(handles, h)
		delete(a.activeHandles, k)
	}
	a.mu.Unlock()

	for _, fn := range forkCancels {
		fn()
	}
	for _, h := range handles {
		_ = h.Close()
	}

	var errs []error
	if approvalSrv != nil {
		if err := approvalSrv.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if a.Web != nil {
		if err := a.Web.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if a.MCP != nil {
		if err := a.MCP.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	done := make(chan struct{})
	go func() {
		a.wg.Wait()
		if a.ForkRunner != nil {
			a.ForkRunner.Wait()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}

	_ = os.Remove(a.RuntimeJSONPath())
	if a.Daemon != nil {
		if err := a.Daemon.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (a *App) recordLog(msg string) {
	scrubbed := a.Daemon.Redactor.RedactString(msg)
	entry := fmt.Sprintf("[%s] %s", time.Now().UTC().Format(time.RFC3339), scrubbed)
	a.mu.Lock()
	a.recentLogs = append(a.recentLogs, entry)
	if len(a.recentLogs) > maxRecentLogEntries {
		a.recentLogs = a.recentLogs[len(a.recentLogs)-maxRecentLogEntries:]
	}
	a.mu.Unlock()
	if a.Daemon != nil && a.Daemon.Logger != nil {
		a.Daemon.Logger.Info(scrubbed)
	}
}

func (a *App) availableDriverNames() []string {
	list := a.Registry.List()
	names := make([]string, 0, len(list))
	for _, d := range list {
		names = append(names, d.Name())
	}
	sort.Strings(names)
	return names
}

func (a *App) calibratedCLIs() []string {
	capsPath := filepath.Join(a.cfg.HomeDir, "capabilities.json")
	raw, err := os.ReadFile(capsPath)
	if err != nil {
		return nil
	}
	var caps calibrate.CapabilitiesFile
	if err := json.Unmarshal(raw, &caps); err != nil {
		return nil
	}
	var found []string
	for name, b := range caps.Binaries {
		if b.Found && b.BinaryPath != "" {
			found = append(found, name)
		}
	}
	sort.Strings(found)
	return found
}

// ---------- web.ControlAPI implementation ----------

var _ web.ControlAPI = (*App)(nil)

func (a *App) Status(_ context.Context) (web.StatusSnapshot, error) {
	a.mu.RLock()
	activeEng := a.activeEngine
	gwStatus := a.gatewayStatus
	pairCode := a.pairingCode
	botCfg := a.botConfigured
	logs := make([]string, len(a.recentLogs))
	copy(logs, a.recentLogs)
	var sessionID string
	for _, sid := range a.topicSessions {
		sessionID = sid
		break
	}
	a.mu.RUnlock()

	paired := a.Admission.OwnerID() > 0
	if paired {
		pairCode = ""
	}
	rules, _ := core.LoadRules(a.cfg.HomeDir)
	lockedBlock, _ := core.RenderLockedRulesBlock(a.cfg.HomeDir, rules)
	asmRes, _ := core.AssembleContextWithMeta(core.ContextConfig{
		HomeDir:          a.cfg.HomeDir,
		WorkDir:          a.cfg.WorkDir,
		LockedRulesBlock: lockedBlock,
		SkillsIndex:      strings.Join(core.ListSkillsIndex(a.cfg.HomeDir), ", "),
	})
	var activeSess []web.SessionItem
	if a.Sessions != nil {
		for _, ls := range a.Sessions.ListLiveSessions() {
			activeSess = append(activeSess, web.SessionItem{
				ID:      ls.ID,
				Engine:  ls.Engine,
				Working: ls.Working,
				IdleSec: ls.IdleSec,
			})
		}
	}
	runMode := "remote"
	if gwStatus == "paused_on_device" {
		runMode = "on_device"
	}
	webAddr := ""
	if a.Web != nil {
		webAddr = strings.TrimPrefix(a.Web.BaseURL(), "http://")
	}
	return web.StatusSnapshot{
		FirstRun:       !paired || !botCfg,
		ActiveEngine:   activeEng,
		SessionID:      sessionID,
		RAMMB:          daemon.CurrentRAMMB(),
		GatewayStatus:  gwStatus,
		Paired:         paired,
		PairingCode:    pairCode,
		BotConfigured:  botCfg,
		AvailableCLIs:  a.availableDriverNames(),
		CalibratedCLIs: a.calibratedCLIs(),
		RecentLogs:     logs,
		UptimeSeconds:  int64(a.Daemon.Uptime().Seconds()),
		Version:        a.cfg.Version,
		PrefixHash:     asmRes.PrefixHash,
		RulesCount:     len(rules),
		PrefixBytes:    len(asmRes.Prefix),
		PrefixMaxBytes: 0,
		RunMode:        runMode,
		WebAddr:        webAddr,
		ActiveSessions: activeSess,
	}, nil
}

func readOptionalFileString(path string) string {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func writeAtomic0600(path, content string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink %s", filepath.Base(path))
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".telesense-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// GetMemoryFiles returns the real live contents of SOUL.md, USER.md, MEMORY.md, and RULES.md.
func (a *App) GetMemoryFiles(_ context.Context) (web.MemoryFiles, error) {
	return web.MemoryFiles{
		Soul:   readOptionalFileString(filepath.Join(a.cfg.HomeDir, "SOUL.md")),
		User:   readOptionalFileString(filepath.Join(a.cfg.HomeDir, "memories", "USER.md")),
		Memory: readOptionalFileString(filepath.Join(a.cfg.HomeDir, "memories", "MEMORY.md")),
		Rules:  readOptionalFileString(filepath.Join(a.cfg.HomeDir, "RULES.md")),
	}, nil
}

// SaveMemoryFiles validates limits, atomically writes SOUL/USER/MEMORY/RULES, and re-syncs OMP prompts.
func (a *App) SaveMemoryFiles(_ context.Context, files web.MemoryFiles) error {
	a.memMu.Lock()
	defer a.memMu.Unlock()
	if len(files.Soul) > 32768 {
		return fmt.Errorf("SOUL.md melebihi batas 32.768 byte (%d B)", len(files.Soul))
	}
	if n := utf8.RuneCountInString(files.User); n > learning.DefaultUserRuneLimit {
		return fmt.Errorf("USER.md melebihi batas %d karakter (%d)", learning.DefaultUserRuneLimit, n)
	}
	if n := utf8.RuneCountInString(files.Memory); n > learning.DefaultMemoryRuneLimit {
		return fmt.Errorf("MEMORY.md melebihi batas %d karakter (%d)", learning.DefaultMemoryRuneLimit, n)
	}
	if len(files.Rules) > 32768 {
		return fmt.Errorf("RULES.md melebihi batas 32.768 byte (%d B)", len(files.Rules))
	}

	if threats := core.ScanForThreats(files.User, core.ScopeStrict); len(threats) > 0 {
		return fmt.Errorf("USER.md ditolak threat scanner: %s", strings.Join(threats, ", "))
	}
	if threats := core.ScanForThreats(files.Memory, core.ScopeStrict); len(threats) > 0 {
		return fmt.Errorf("MEMORY.md ditolak threat scanner: %s", strings.Join(threats, ", "))
	}
	memDir := filepath.Join(a.cfg.HomeDir, "memories")
	if fi, err := os.Lstat(memDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write through symlink memories directory")
	}
	if err := writeAtomic0600(filepath.Join(a.cfg.HomeDir, "SOUL.md"), files.Soul); err != nil {
		return fmt.Errorf("save SOUL.md: %w", err)
	}
	if err := writeAtomic0600(filepath.Join(a.cfg.HomeDir, "memories", "USER.md"), files.User); err != nil {
		return fmt.Errorf("save USER.md: %w", err)
	}
	if err := writeAtomic0600(filepath.Join(a.cfg.HomeDir, "memories", "MEMORY.md"), files.Memory); err != nil {
		return fmt.Errorf("save MEMORY.md: %w", err)
	}
	rulesPath := filepath.Join(a.cfg.HomeDir, "RULES.md")
	if strings.TrimSpace(files.Rules) == "" {
		if err := os.Remove(rulesPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("clear RULES.md: %w", err)
		}
	} else {
		if err := writeAtomic0600(rulesPath, files.Rules); err != nil {
			return fmt.Errorf("save RULES.md: %w", err)
		}
	}
	if syncErr := core.SyncOMPAppendSystemPrompt(a.cfg.HomeDir, ""); syncErr != nil {
		a.Daemon.Logger.Warn("failed to sync OMP APPEND_SYSTEM.md", "error", syncErr.Error())
		return fmt.Errorf("memori tersimpan, tapi gagal sinkronisasi ke OMP: %w", syncErr)
	}
	a.recordLog("updated memory files (SOUL/USER/MEMORY/RULES) via Web UI")
	return nil
}

// SetRunMode switches TeleSense between "remote" (Telegram active) and "on_device" (Telegram paused).
func (a *App) SetRunMode(ctx context.Context, mode string) error {
	mode = strings.TrimSpace(strings.ToLower(mode))
	if mode != "remote" && mode != "on_device" {
		return fmt.Errorf("invalid run mode %q (expected 'remote' or 'on_device')", mode)
	}
	if mode == "on_device" {
		a.gwLifecycleMu.Lock()
		a.mu.Lock()
		if a.telegramCancel != nil {
			a.telegramCancel()
			a.telegramCancel = nil
		}
		if a.liveUsageCancel != nil {
			a.liveUsageCancel()
			a.liveUsageCancel = nil
		}
		oldGWDone := a.gwDone
		oldLUDone := a.luDone
		a.gwDone = nil
		a.luDone = nil
		a.gatewayStatus = "paused_on_device"
		a.mu.Unlock()

		waitDone := func(ch chan struct{}, timeout time.Duration) {
			if ch == nil {
				return
			}
			timer := time.NewTimer(timeout)
			defer timer.Stop()
			select {
			case <-ch:
			case <-timer.C:
			}
		}
		waitDone(oldGWDone, 2*time.Second)
		waitDone(oldLUDone, 2*time.Second)
		a.gwLifecycleMu.Unlock()

		if a.Sessions != nil {
			_, _ = a.Sessions.ReapIdle(ctx, time.Now().Add(time.Second))
		}
		a.recordLog("switched mode to on_device (telegram paused, idle sessions reaped)")
		return nil
	}
	a.mu.RLock()
	gw := a.Gateway
	a.mu.RUnlock()
	if gw != nil {
		a.startGatewayLocked(gw)
	} else {
		a.mu.Lock()
		a.gatewayStatus = "idle"
		a.mu.Unlock()
	}
	a.recordLog("switched mode to remote (telegram active)")
	return nil
}

// ReapIdleNow immediately closes all currently idle child agent processes without touching active turns.
func (a *App) ReapIdleNow(ctx context.Context) (web.ReapResponse, error) {
	if a.Sessions == nil {
		return web.ReapResponse{Reaped: 0}, nil
	}
	reaped, err := a.Sessions.ReapIdle(ctx, time.Now().Add(time.Second))
	if err != nil {
		return web.ReapResponse{Reaped: len(reaped)}, err
	}
	if len(reaped) > 0 {
		a.recordLog(fmt.Sprintf("reaped %d idle agent session(s) via Web UI", len(reaped)))
	}
	return web.ReapResponse{Reaped: len(reaped)}, nil
}

func (a *App) Pair(_ context.Context, req web.PairRequest) (web.PairResponse, error) {
	resp := web.PairResponse{
		Paired: a.Admission.OwnerID() > 0,
	}
	if req.ImportFromHermes {
		userHome, err := os.UserHomeDir()
		if err != nil {
			return resp, err
		}
		hermesHome := filepath.Join(userHome, ".hermes")
		report, err := learning.ImportFromHermes(hermesHome, a.cfg.HomeDir, false)
		if err != nil {
			return resp, fmt.Errorf("import from hermes: %w", err)
		}
		if report != nil {
			resp.Copied = report.Copied
			resp.Skipped = report.Skipped
			resp.Warnings = report.Warnings
			resp.Imported = len(report.Copied) > 0
		}
		a.recordLog(fmt.Sprintf("hermes import complete (copied=%d, skipped=%d, warnings=%d)", len(resp.Copied), len(resp.Skipped), len(resp.Warnings)))
	}
	if resp.Paired {
		if resp.Imported {
			resp.Message = fmt.Sprintf("Already paired. Imported %d file(s) from Hermes.", len(resp.Copied))
		} else {
			resp.Message = "Already paired."
		}
		return resp, nil
	}
	code, err := a.Admission.GeneratePairingCode()
	if err != nil {
		return resp, err
	}
	a.mu.Lock()
	a.pairingCode = code
	a.mu.Unlock()
	resp.PairingCode = code
	resp.Message = fmt.Sprintf("Send /start %s to your Telegram bot to pair.", code)
	a.recordLog("generated new 6-digit pairing code")
	return resp, nil
}

func (a *App) Calibrate(ctx context.Context, req web.CalibrateRequest) (web.CalibrateResponse, error) {
	userHome, err := os.UserHomeDir()
	if err != nil {
		return web.CalibrateResponse{}, err
	}
	a.mu.RLock()
	mcpURL := a.mcpURL
	a.mu.RUnlock()
	if mcpURL == "" {
		mcpURL = "http://127.0.0.1:7420/mcp"
	}

	exeCmd := "telesense"
	if exe, exeErr := os.Executable(); exeErr == nil && strings.TrimSpace(exe) != "" {
		base := strings.ToLower(filepath.Base(exe))
		if strings.HasPrefix(base, "telesense-app") {
			cliName := "telesense"
			if strings.HasSuffix(base, ".exe") {
				cliName = "telesense.exe"
			}
			sibling := filepath.Join(filepath.Dir(exe), cliName)
			if _, statErr := os.Stat(sibling); statErr == nil {
				exe = sibling
			}
		}
		exeCmd = exe
	}
	res, err := calibrate.Calibrate(calibrate.Options{
		HomeDir:       userHome,
		TelesenseHome: a.cfg.HomeDir,
		HTTPURL:       mcpURL,
		MCPCommand:    exeCmd,
	})
	if err != nil {
		return web.CalibrateResponse{}, err
	}

	names := req.CLIs
	if len(names) == 0 {
		names = calibrate.KnownHarnesses
	}
	caps := calibrate.ScanAndProbe(ctx, names, calibrate.DefaultInstallRoots())
	capsPath := filepath.Join(a.cfg.HomeDir, "capabilities.json")
	if writeErr := calibrate.WriteCapabilitiesAtomic(capsPath, caps); writeErr != nil {
		return web.CalibrateResponse{}, fmt.Errorf("write capabilities.json: %w", writeErr)
	}

	// Live hot-reload of user TOML manifests.
	reloadManifestDir(a.Registry, filepath.Join(a.cfg.HomeDir, "harnesses"), a.Daemon.Logger)
	a.recordLog(fmt.Sprintf("calibrated %d file(s), %d backup(s)", len(res.PatchedFiles), len(res.BackupsMade)))

	return web.CalibrateResponse{
		PatchedFiles: res.PatchedFiles,
		BackupsMade:  res.BackupsMade,
		Message:      fmt.Sprintf("Calibrated %d file(s).", len(res.PatchedFiles)),
	}, nil
}

func (a *App) AutoRakit(ctx context.Context, req web.AutoRakitRequest) (web.AutoRakitResponse, error) {
	if strings.TrimSpace(req.BinaryPath) == "" {
		return web.AutoRakitResponse{}, errors.New("binary_path is required")
	}
	if strings.TrimSpace(req.Mode) != "" || len(req.Args) > 0 || len(req.SmokeArgs) > 0 {
		return web.AutoRakitResponse{}, errors.New("manual overrides (mode, args, smoke_args) are not supported by autorakit yet")
	}
	gen := a.cfg.AutoRakitGenerator
	if gen == nil {
		gen = a.defaultAutoRakitGenerator()
	}
	harnessDir := filepath.Join(a.cfg.HomeDir, "harnesses")
	res, err := autorakit.Run(ctx, autorakit.Options{
		BinaryPath: req.BinaryPath,
		OutputDir:  harnessDir,
		Generator:  gen,
	})
	if err != nil {
		return web.AutoRakitResponse{}, err
	}
	reloadManifestDir(a.Registry, harnessDir, a.Daemon.Logger)
	a.recordLog(fmt.Sprintf("auto-rakit registered harness %q", res.Manifest.Name))
	return web.AutoRakitResponse{
		Name:        res.Manifest.Name,
		TOMLPath:    res.TOMLPath,
		SmokeOutput: res.SmokeOutput,
		Message:     fmt.Sprintf("Registered %s", res.Manifest.Name),
	}, nil
}

func (a *App) calibratedBinaryPath(name string) string {
	capsPath := filepath.Join(a.cfg.HomeDir, "capabilities.json")
	raw, err := os.ReadFile(capsPath)
	if err != nil {
		return ""
	}
	var caps calibrate.CapabilitiesFile
	if err := json.Unmarshal(raw, &caps); err != nil {
		return ""
	}
	if b, ok := caps.Binaries[name]; ok && b.Found && strings.TrimSpace(b.BinaryPath) != "" {
		return b.BinaryPath
	}
	return ""
}

func (a *App) defaultAutoRakitGenerator() autorakit.GeneratorFunc {
	return func(ctx context.Context, binaryName, helpOutput string) ([]byte, error) {
		a.mu.RLock()
		eng := a.activeEngine
		a.mu.RUnlock()

		drv, ok := a.Registry.Get(eng)
		if !ok {
			return nil, fmt.Errorf("no active driver %q calibrated for auto-rakit", eng)
		}

		binaryPath := a.calibratedBinaryPath(eng)
		if binaryPath == "" {
			if bn := strings.TrimSpace(drv.Capabilities().BinaryName); bn != "" {
				if p, err := exec.LookPath(bn); err == nil {
					binaryPath = p
				}
			}
		}
		if binaryPath == "" {
			return nil, fmt.Errorf("no calibrated active driver found for auto-rakit (engine=%q); run calibrate first", eng)
		}

		if len(helpOutput) > 16<<10 {
			helpOutput = helpOutput[:16<<10]
		}
		prompt := fmt.Sprintf(
			"Output ONLY a strict JSON object (no markdown fences, no commentary) describing a TeleSense CLI manifest for binary %q.\n"+
				"Required fields: name, binary, args (array using only {{prompt}}, {{session_id}}, {{workdir}}, {{model}}, {{mcp_config}}).\n"+
				"Optional fields: smoke_args, mode.\n\n"+
				"--help output:\n%s",
			binaryName,
			helpOutput,
		)

		var out strings.Builder
		sink := driver.AbsorbSinkFunc(func(_ context.Context, evt driver.TurnEvent) {
			switch evt.Type {
			case driver.EventTextDelta:
				out.WriteString(evt.Text)
			case driver.EventTurnResult:
				if out.Len() == 0 && evt.Text != "" {
					out.WriteString(evt.Text)
				}
			}
		})

		handle, err := drv.Start(ctx, driver.SpawnRequest{
			SessionID:  "autorakit-" + uuid.NewString(),
			Workdir:    a.cfg.WorkDir,
			BinaryPath: binaryPath,
			Prompt:     prompt,
			ExtraEnv:   []string{"TELESENSE_HOME=" + a.cfg.HomeDir},
			Timeout:    60 * time.Second,
		}, sink)
		if err != nil {
			return nil, fmt.Errorf("autorakit default generator start %s failed: %w", eng, err)
		}
		defer func() { _ = handle.Close() }()

		if err := handle.SendPrompt(ctx, prompt); err != nil {
			return nil, fmt.Errorf("autorakit default generator send prompt %s failed: %w", eng, err)
		}
		if err := handle.Wait(ctx); err != nil {
			return nil, fmt.Errorf("autorakit default generator wait %s failed: %w", eng, err)
		}

		raw := strings.TrimSpace(out.String())
		if raw == "" {
			return nil, fmt.Errorf("autorakit default generator %s returned empty output", eng)
		}
		return []byte(raw), nil
	}
}

func (a *App) Doctor(ctx context.Context) ([]web.DoctorCheck, error) {
	a.mu.RLock()
	mcpAddr := a.mcpAddr
	a.mu.RUnlock()
	healthURL := "http://127.0.0.1:7420/health"
	if mcpAddr != "" {
		healthURL = "http://" + mcpAddr + "/health"
	}
	tgURL := "https://api.telegram.org"
	if a.cfg.TelegramBaseURL != "" {
		tgURL = a.cfg.TelegramBaseURL
	}
	results := daemon.RunDoctor(ctx, daemon.DoctorOptions{
		HomeDir:        a.cfg.HomeDir,
		DBPath:         filepath.Join(a.cfg.HomeDir, "hub.db"),
		SecretsDir:     filepath.Join(a.cfg.HomeDir, "secrets"),
		MCPHealthURL:   healthURL,
		TelegramAPIURL: tgURL,
		KnownCLIs:      a.availableDriverNames(),
		HTTPClient:     a.cfg.HTTPClient,
	})
	checks := make([]web.DoctorCheck, 0, len(results))
	for _, r := range results {
		checks = append(checks, web.DoctorCheck{
			Name:   r.Name,
			Status: r.Status,
			Detail: r.Detail,
		})
	}
	return checks, nil
}

func (a *App) SwitchEngine(ctx context.Context, engine string) error {
	eng := normalizeEngineName(engine)
	if _, ok := a.Registry.Get(eng); !ok {
		return fmt.Errorf("unknown engine %q", engine)
	}
	if err := a.Daemon.DB.SetMeta(ctx, metaActiveEng, eng); err != nil {
		return err
	}
	a.mu.Lock()
	a.activeEngine = eng
	a.uiModelCache = make(map[telegram.TopicKey]cachedModelList)
	a.mu.Unlock()
	a.recordLog("switched active engine to " + eng)
	return nil
}

func (a *App) SaveToken(_ context.Context, token string) error {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return errors.New("bot token cannot be empty")
	}
	a.memMu.Lock()
	bundle, err := a.Daemon.Secrets.Load()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.memMu.Unlock()
			return fmt.Errorf("load secrets bundle: %w", err)
		}
		bundle = &secrets.Bundle{}
	}
	if bundle.MCPBearerToken == "" {
		bundle.MCPBearerToken = a.MCPBearerToken()
	}
	bundle.TelegramBotToken = tok
	if err := a.Daemon.Secrets.Save(bundle); err != nil {
		a.memMu.Unlock()
		return err
	}
	a.Daemon.Redactor.RegisterSecret(tok)

	gw := a.buildGateway(tok)
	a.initOrRefreshLiveUsage(gw.Client())
	a.mu.Lock()
	a.Gateway = gw
	a.botConfigured = true
	started := a.runCtx != nil
	a.mu.Unlock()
	a.memMu.Unlock()

	if started {
		a.startGatewayLocked(gw)
	}
	a.recordLog("saved telegram bot token and refreshed gateway")
	return nil
}

// ---------- telegram.Router / CommandHandler / PairingHandler / ApprovalHandler ----------

var (
	_ telegram.Router                 = (*App)(nil)
	_ telegram.CommandHandler         = (*App)(nil)
	_ telegram.ExtendedCommandHandler = (*App)(nil)
	_ telegram.UICallbackHandler      = (*App)(nil)
	_ telegram.PairingHandler         = (*App)(nil)
	_ telegram.ApprovalHandler        = (*App)(nil)
)

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}

func (a *App) hasActiveHandle(key telegram.TopicKey) bool {
	a.mu.RLock()
	h := a.activeHandles[key]
	a.mu.RUnlock()
	return h != nil
}

func (a *App) activeEngineName() string {
	a.mu.RLock()
	eng := a.activeEngine
	a.mu.RUnlock()
	return eng
}

func (a *App) HandleMessage(ctx context.Context, key telegram.TopicKey, msg *telegram.Message, media *telegram.InboundMedia) (string, error) {
	if msg == nil {
		return "", nil
	}
	prompt := strings.TrimSpace(msg.Text)
	if prompt == "" {
		prompt = strings.TrimSpace(msg.Caption)
	}
	var mediaNotices []string
	var attachmentMarkers []string
	gw := a.currentGateway()
	destDir := filepath.Join(a.cfg.HomeDir, "cache", "inbound")

	if msg.HasExplicitReply() && msg.ReplyToMessage != nil {
		replyText := strings.TrimSpace(msg.ReplyToMessage.Text)
		if replyText == "" {
			replyText = strings.TrimSpace(msg.ReplyToMessage.Caption)
		}
		if replyText != "" {
			quoted := fmt.Sprintf("[Replying to: %s]", truncateRunes(replyText, 400))
			if prompt == "" {
				prompt = quoted
			} else {
				prompt = quoted + "\n\n" + prompt
			}
		}
		if gw != nil && gw.Client() != nil {
			for idx, rm := range telegram.ExtractAllInboundMedia(msg.ReplyToMessage) {
				if strings.TrimSpace(rm.FileID) == "" {
					continue
				}
				prefix := fmt.Sprintf("chat%d-reply-%d-%d", key.ChatID, msg.ReplyToMessage.MessageID, idx)
				localPath, err := gw.Client().DownloadMedia(ctx, rm.FileID, destDir, prefix, rm.FileName, telegram.DefaultMaxMediaBytes)
				if err != nil {
					a.Daemon.Logger.Warn("reply media download failed", "file_id", rm.FileID, "error", err.Error())
					mediaNotices = append(mediaNotices, a.Daemon.Redactor.RedactString(fmt.Sprintf("[Media Warning: failed to download reply attachment: %v]", err)))
					continue
				}
				attachmentMarkers = append(attachmentMarkers, telegram.FormatInboundAttachmentLine(localPath, rm.MimeType))
			}
		}
	}

	mainMedia := telegram.ExtractAllInboundMedia(msg)
	if len(mainMedia) == 0 && media != nil {
		mainMedia = []telegram.InboundMedia{*media}
	}
	if gw != nil && gw.Client() != nil {
		for idx, item := range mainMedia {
			if strings.TrimSpace(item.FileID) == "" {
				continue
			}
			prefix := fmt.Sprintf("chat%d-m%d-%d", key.ChatID, msg.MessageID, idx)
			localPath, err := gw.Client().DownloadMedia(ctx, item.FileID, destDir, prefix, item.FileName, telegram.DefaultMaxMediaBytes)
			if err != nil {
				a.Daemon.Logger.Warn("inbound media download failed", "file_id", item.FileID, "error", err.Error())
				mediaNotices = append(mediaNotices, a.Daemon.Redactor.RedactString(fmt.Sprintf("[Media Warning: failed to download attachment: %v]", err)))
				continue
			}
			attachmentMarkers = append(attachmentMarkers, telegram.FormatInboundAttachmentLine(localPath, item.MimeType))
		}
	}

	if len(attachmentMarkers) > 0 {
		markersBlock := strings.Join(attachmentMarkers, "\n")
		if prompt == "" {
			prompt = markersBlock
		} else {
			prompt = markersBlock + "\n\n" + prompt
		}
	}
	mediaNotice := strings.Join(mediaNotices, "\n")
	if prompt == "" {
		if mediaNotice != "" {
			return mediaNotice, nil
		}
		return "Received empty message.", nil
	}
	if mediaNotice != "" {
		prompt = mediaNotice + "\n\n" + prompt
	}
	RecordTelegramChannel(a.cfg.HomeDir, msg, key, msg.TopicTitle())
	if roomCtx := BuildTelegramRoomContext(a.cfg.HomeDir, msg, key); roomCtx != "" {
		prompt = roomCtx + "\n\n" + prompt
	}
	return a.runPromptForTopic(ctx, key, prompt)
}

func (a *App) HandleNewSession(ctx context.Context, key telegram.TopicKey, args string) (string, error) {
	if a.hasActiveHandle(key) {
		return "Sedang ada turn aktif di topic ini. Gunakan /stop dulu sebelum memulai sesi baru.", nil
	}
	// Hermes parity rule: /new ALWAYS stays on the currently active engine without prompting!
	a.mu.Lock()
	eng := a.activeEngine
	delete(a.pendingCarryover, key)
	a.mu.Unlock()

	sess, err := a.createTopicSession(ctx, key, eng)
	if err != nil {
		return "", err
	}
	a.recordLog(fmt.Sprintf("new session %s on engine %s (topic=%s)", sess.ID, eng, key.String()))
	if strings.TrimSpace(args) != "" {
		return a.runPromptForTopic(ctx, key, strings.TrimSpace(args))
	}
	return fmt.Sprintf("Started new session `%s` on active engine `%s`.", sess.ID, eng), nil
}

func (a *App) HandleEngineCommand(ctx context.Context, key telegram.TopicKey, engine string, args string) (string, error) {
	eng := normalizeEngineName(engine)
	if err := a.SwitchEngine(ctx, eng); err != nil {
		return "", err
	}
	a.mu.RLock()
	curSID := a.topicSessions[key]
	a.mu.RUnlock()
	if curSID != "" {
		if sess, err := a.Daemon.DB.GetSession(ctx, curSID); err != nil || sess == nil || sess.Engine != eng {
			a.mu.Lock()
			if a.topicSessions[key] == curSID {
				if err == nil && sess != nil && sess.Engine != eng {
					a.pendingCarryover[key] = curSID
				}
				delete(a.topicSessions, key)
			}
			a.mu.Unlock()
		}
	}
	if strings.TrimSpace(args) != "" {
		return a.runPromptForTopic(ctx, key, strings.TrimSpace(args))
	}
	return fmt.Sprintf("Switched active engine to `%s`.", eng), nil
}

func (a *App) HandleCommand(ctx context.Context, key telegram.TopicKey, command string, args string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(command)) {
	case "help":
		cmds := telegram.DefaultBotCommands()
		var b strings.Builder
		b.WriteString("TeleSense Commands:\n")
		for _, c := range cmds {
			fmt.Fprintf(&b, "/%s - %s\n", c.Command, c.Description)
		}
		return strings.TrimSpace(b.String()), nil

	case "status":
		snap, err := a.Status(ctx)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf(
			"TeleSense v%s\nEngine: %s\nGateway: %s\nPaired: %v\nRAM: %.1f MiB\nDrivers: %s",
			snap.Version, snap.ActiveEngine, snap.GatewayStatus, snap.Paired, snap.RAMMB, strings.Join(snap.AvailableCLIs, ", "),
		), nil

	case "calibrate":
		res, err := a.Calibrate(ctx, web.CalibrateRequest{})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Calibrated %d file(s) (%d backup(s)).", len(res.PatchedFiles), len(res.BackupsMade)), nil

	case "doctor":
		checks, err := a.Doctor(ctx)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		b.WriteString("Doctor Diagnostics:\n")
		for _, ch := range checks {
			fmt.Fprintf(&b, "- [%s] %s: %s\n", strings.ToUpper(ch.Status), ch.Name, ch.Detail)
		}
		return strings.TrimSpace(b.String()), nil

	case "memory":
		return a.buildMemorySummary(), nil

	case "skills":
		skillsDir := filepath.Join(a.cfg.HomeDir, "skills")
		entries, err := os.ReadDir(skillsDir)
		if err != nil {
			if os.IsNotExist(err) {
				return "No skills installed yet.", nil
			}
			return "", err
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		if len(names) == 0 {
			return "No skills installed yet.", nil
		}
		sort.Strings(names)
		return "Installed skills: " + strings.Join(names, ", "), nil

	case "cron":
		jobs, err := a.Daemon.DB.ListCronJobs(ctx)
		if err != nil {
			return "", err
		}
		if len(jobs) == 0 {
			return "No cron jobs scheduled.", nil
		}
		var b strings.Builder
		b.WriteString("Scheduled Jobs:\n")
		for _, j := range jobs {
			fmt.Fprintf(&b, "- %s (%s) enabled=%v\n", j.Name, j.Schedule, j.Enabled)
		}
		return strings.TrimSpace(b.String()), nil

	case "mode":
		mode := strings.ToUpper(strings.TrimSpace(args))
		if mode == "" {
			a.mu.RLock()
			curr := a.activeMode
			a.mu.RUnlock()
			return fmt.Sprintf("Current execution mode: %s", curr), nil
		}
		if mode == "RW" {
			mode = string(mcpserver.ModeRW)
		} else if mode == "RO" {
			mode = string(mcpserver.ModeRO)
		}
		if mode != string(mcpserver.ModeRW) && mode != string(mcpserver.ModeRO) {
			return "", fmt.Errorf("invalid mode %q (expected MODE_RW or MODE_RO)", args)
		}
		if err := a.Daemon.DB.SetMeta(ctx, metaActiveMode, mode); err != nil {
			return "", err
		}
		a.mu.Lock()
		a.activeMode = mode
		a.mu.Unlock()
		return fmt.Sprintf("Switched execution mode to %s.", mode), nil

	default:
		return fmt.Sprintf("Unknown command /%s for topic %s.", command, key.String()), nil
	}
}

func (a *App) HandleReset(ctx context.Context, key telegram.TopicKey) (string, error) {
	a.Sessions.BumpStopGen(key.String())
	a.mu.Lock()
	sid := a.topicSessions[key]
	delete(a.topicSessions, key)
	delete(a.pendingCarryover, key)
	handle := a.activeHandles[key]
	delete(a.activeHandles, key)
	delete(a.activeTurns, key)
	a.mu.Unlock()

	if handle != nil {
		_ = handle.Close()
	}
	if sid != "" {
		a.seqMu.Lock()
		delete(a.sessionSeq, sid)
		a.seqMu.Unlock()
		a.clearFrozenMemories(ctx, sid)
		_ = a.Sessions.FinalizeAndAbsorb(ctx, sid)
	}
	return fmt.Sprintf("Reset topic %s.", key.String()), nil
}

func (a *App) HandleStop(_ context.Context, key telegram.TopicKey) (string, error) {
	a.Sessions.BumpStopGen(key.String())
	a.mu.RLock()
	handle := a.activeHandles[key]
	a.mu.RUnlock()
	if handle != nil {
		if stopper, ok := handle.(interface{ StopByUser() error }); ok {
			_ = stopper.StopByUser()
		} else {
			_ = handle.Cancel()
		}
		return "Stopped active turn.", nil
	}
	return "No active turn running.", nil
}

func (a *App) HandleDynamicCommand(ctx context.Context, key telegram.TopicKey, command string, args string) (string, bool, error) {
	name := normalizeEngineName(command)
	if _, ok := a.Registry.Get(name); !ok {
		return "", false, nil
	}
	reply, err := a.HandleEngineCommand(ctx, key, name, args)
	return reply, true, err
}

func chatThreadStrings(key telegram.TopicKey) (string, string) {
	return strconv.FormatInt(key.ChatID, 10), strconv.FormatInt(key.ThreadID, 10)
}

func topicModelMetaKey(chat, thread string) string {
	return "topic_model:" + chat + ":" + thread
}

func topicModelMetaKeyForEngine(chat, thread, engine string) string {
	eng := normalizeEngineName(engine)
	if eng == "" {
		return topicModelMetaKey(chat, thread)
	}
	return "topic_model:" + eng + ":" + chat + ":" + thread
}

func topicReasoningMetaKey(chat, thread string) string {
	return "topic_reasoning:" + chat + ":" + thread
}

func (a *App) userHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	return a.cfg.HomeDir
}

func (a *App) resolveTopicWorkDir(ctx context.Context, key telegram.TopicKey, topicTitle string) (string, string) {
	chat, thread := chatThreadStrings(key)
	home := a.userHomeDir()
	fallbackLabel := filepath.Base(a.cfg.WorkDir)
	if fallbackLabel == "" || fallbackLabel == "." {
		fallbackLabel = "default"
	}
	label, dir := ResolveTopicWorkDir(ctx, a.Daemon.DB, a.cfg.ProjectsDir, home, chat, thread, topicTitle, fallbackLabel)
	if filepath.Clean(dir) == filepath.Clean(home) && a.cfg.WorkDir != "" {
		return fallbackLabel, a.cfg.WorkDir
	}
	return label, dir
}

func (a *App) topicModel(ctx context.Context, key telegram.TopicKey) string {
	chat, thread := chatThreadStrings(key)
	eng := a.activeEngineName()
	if v, ok, err := a.Daemon.DB.GetMeta(ctx, topicModelMetaKeyForEngine(chat, thread, eng)); err == nil && ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func (a *App) topicReasoning(ctx context.Context, key telegram.TopicKey) bool {
	chat, thread := chatThreadStrings(key)
	if v, ok, err := a.Daemon.DB.GetMeta(ctx, topicReasoningMetaKey(chat, thread)); err == nil && ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "on", "true", "1", "yes":
			return true
		}
	}
	return false
}

func (a *App) setTopicReasoning(ctx context.Context, key telegram.TopicKey, on bool) error {
	chat, thread := chatThreadStrings(key)
	val := "off"
	if on {
		val = "on"
	}
	return a.Daemon.DB.SetMeta(ctx, topicReasoningMetaKey(chat, thread), val)
}

func (a *App) buildDashboard(ctx context.Context, key telegram.TopicKey) (string, telegram.InlineKeyboardMarkup) {
	a.mu.RLock()
	eng := a.activeEngine
	mode := a.activeMode
	sid := a.topicSessions[key]
	a.mu.RUnlock()

	project, workDir := a.resolveTopicWorkDir(ctx, key, "")
	model := a.topicModel(ctx, key)
	if model == "" {
		model = "default"
	}
	reasonOn := a.topicReasoning(ctx, key)
	reasonLabel := "OFF"
	if reasonOn {
		reasonLabel = "ON"
	}
	if sid == "" {
		sid = "-"
	} else {
		sid = shortSessionID(sid)
	}
	text := fmt.Sprintf(
		"⚙️ <b>TeleSense v%s</b>\n<blockquote><b>Engine:</b> <code>%s</code> · <b>Mode:</b> <code>%s</code>\n<b>Project:</b> <code>%s</code>\n<b>Folder:</b> <code>%s</code>\n<b>Session:</b> <code>%s</code>\n<b>Model:</b> <code>%s</code>\n<b>Reasoning:</b> <code>%s</code></blockquote>",
		html.EscapeString(a.cfg.Version),
		html.EscapeString(eng),
		html.EscapeString(mode),
		html.EscapeString(project),
		html.EscapeString(workDir),
		html.EscapeString(sid),
		html.EscapeString(model),
		html.EscapeString(reasonLabel),
	)
	return text, BuildDashboardMarkupForEngine(reasonOn, eng)
}

func (a *App) resumeTopicSession(ctx context.Context, key telegram.TopicKey, arg string) (string, error) {
	if a.hasActiveHandle(key) {
		return "Sedang ada turn aktif di topic ini. Gunakan /stop dulu sebelum berpindah sesi.", nil
	}
	target := strings.TrimSpace(arg)
	if target == "" {
		return "", fmt.Errorf("usage: /resume <number|session_id>")
	}
	var sess *store.Session
	if idx, err := strconv.Atoi(target); err == nil && idx >= 1 {
		list, err := a.Daemon.DB.ListSessions(ctx, 8)
		if err != nil {
			return "", err
		}
		if idx > len(list) {
			return "", fmt.Errorf("session #%d not found (available: %d)", idx, len(list))
		}
		s := list[idx-1]
		sess = &s
	} else {
		if s, err := a.Daemon.DB.GetSession(ctx, target); err == nil && s != nil {
			sess = s
		} else {
			list, lerr := a.Daemon.DB.ListSessions(ctx, 50)
			if lerr == nil {
				for i := range list {
					if strings.HasPrefix(list[i].ID, target) {
						s := list[i]
						sess = &s
						break
					}
				}
			}
		}
	}
	if sess == nil {
		return "", fmt.Errorf("session %q not found", target)
	}
	if sess.Status == store.SessionStatusAbsorbing {
		return "", fmt.Errorf("session %q is currently absorbing and cannot be resumed", shortSessionID(sess.ID))
	}
	_, knownEngine := a.Registry.Get(sess.Engine)
	a.mu.Lock()
	a.topicSessions[key] = sess.ID
	delete(a.uiModelCache, key)
	if knownEngine {
		if a.activeEngine != sess.Engine {
			a.uiModelCache = make(map[telegram.TopicKey]cachedModelList)
		}
		a.activeEngine = sess.Engine
	}
	a.mu.Unlock()
	if knownEngine {
		_ = a.Daemon.DB.SetMeta(ctx, metaActiveEng, sess.Engine)
	}
	return fmt.Sprintf("Resumed session `%s` [%s] (%s).", shortSessionID(sess.ID), sess.Engine, sess.Status), nil
}

func (a *App) cacheModelCandidates(key telegram.TopicKey, models []DiscoveredModel) {
	eng := a.activeEngineName()
	a.mu.Lock()
	if len(models) == 0 {
		delete(a.uiModelCache, key)
	} else {
		cp := make([]DiscoveredModel, len(models))
		copy(cp, models)
		a.uiModelCache[key] = cachedModelList{
			Engine: eng,
			Models: cp,
		}
	}
	a.mu.Unlock()
}

func (a *App) getCachedModelCandidates(key telegram.TopicKey) cachedModelList {
	a.mu.RLock()
	defer a.mu.RUnlock()
	src := a.uiModelCache[key]
	if len(src.Models) == 0 {
		return cachedModelList{Engine: src.Engine}
	}
	cp := make([]DiscoveredModel, len(src.Models))
	copy(cp, src.Models)
	return cachedModelList{
		Engine: src.Engine,
		Models: cp,
	}
}

func (a *App) modelCatalogForTopic(ctx context.Context, key telegram.TopicKey, forceRefresh bool) (string, ModelCatalog) {
	eng := a.activeEngineName()
	bin := a.calibratedBinaryPath(eng)
	if bin == "" {
		bin = eng
	}
	_, workDir := a.resolveTopicWorkDir(ctx, key, "")
	if workDir == "" {
		workDir = a.cfg.WorkDir
	}
	catalog := GetModelCatalog(ctx, a.Daemon.DB, eng, bin, workDir, a.userHomeDir(), forceRefresh)
	return eng, catalog
}

func (a *App) applyTopicModel(ctx context.Context, key telegram.TopicKey, raw string) (string, error) {
	if a.hasActiveHandle(key) {
		return "Sedang ada turn aktif di topic ini. Gunakan /stop dulu sebelum mengganti model.", nil
	}
	chat, thread := chatThreadStrings(key)
	eng, catalog := a.modelCatalogForTopic(ctx, key, false)
	resolved, matched, err := ResolveModelForEngine(raw, eng, catalog)
	if err != nil {
		return "", err
	}
	metaKey := topicModelMetaKeyForEngine(chat, thread, eng)
	if resolved == nil {
		if err := a.Daemon.DB.SetMeta(ctx, metaKey, ""); err != nil {
			return "", err
		}
		return "Model reset to default.", nil
	}
	modelID := *resolved
	if !matched && eng == "agy" {
		agyBin := a.calibratedBinaryPath("agy")
		if agyBin == "" {
			agyBin = "agy"
		}
		_, workDir := a.resolveTopicWorkDir(ctx, key, "")
		if workDir == "" {
			workDir = a.cfg.WorkDir
		}
		if verr := ValidateRawModelAgainstCLI(ctx, agyBin, workDir, modelID); verr != nil {
			return "", verr
		}
	}
	if err := a.Daemon.DB.SetMeta(ctx, metaKey, modelID); err != nil {
		return "", err
	}
	return fmt.Sprintf("Model set to `%s`.", modelID), nil
}

func (a *App) OnForumTopicEvent(ctx context.Context, key telegram.TopicKey, title string) {
	trimmedTitle := strings.TrimSpace(title)
	if trimmedTitle == "" {
		return
	}
	RecordTelegramChannel(a.cfg.HomeDir, nil, key, trimmedTitle)
	chat, thread := chatThreadStrings(key)
	if existing, ok, err := a.Daemon.DB.GetMeta(ctx, topicDirMetaKey(chat, thread)); err == nil && ok && strings.TrimSpace(existing) != "" {
		_ = a.Daemon.DB.SetMeta(ctx, topicTitleMetaKey(chat, thread), trimmedTitle)
		a.recordLog(fmt.Sprintf("forum topic %s renamed/created title=%q preserving dir=%s", key.String(), trimmedTitle, existing))
		return
	}
	label, dir := a.resolveTopicWorkDir(ctx, key, trimmedTitle)
	a.recordLog(fmt.Sprintf("forum topic %s renamed/created title=%q project=%s dir=%s", key.String(), trimmedTitle, label, dir))
}

func (a *App) HandleExtendedCommand(ctx context.Context, key telegram.TopicKey, command string, args string) (telegram.CommandResponse, bool, error) {
	chat, thread := chatThreadStrings(key)
	cmd := strings.ToLower(strings.TrimSpace(command))
	trimmed := strings.TrimSpace(args)

	switch cmd {
	case "menu":
		text, markup := a.buildDashboard(ctx, key)
		return telegram.CommandResponse{Text: text, ReplyMarkup: &markup, RawHTML: true, Handled: true}, true, nil

	case "busy":
		eng := a.activeEngineName()
		midMode := driver.MidTurnGatewayQueue
		if drv, ok := a.Registry.Get(eng); ok && drv.Capabilities().MidTurnMode != "" {
			midMode = drv.Capabilities().MidTurnMode
		}
		text := fmt.Sprintf(
			"🔀 <b>Busy Input Mode</b> · <code>%s</code>\n<b>Mode kalibrasi:</b> <code>%s</code>\n\n<blockquote><b>Profil CLI (Calibrate)</b>\n• <code>omp</code> · <b>native_steer</b> (redirect langsung)\n• <code>agy</code> / <code>claude</code> · <b>stdin_queue</b> (zero-ACP FIFO)\n• <code>codex</code> / <code>gemini</code> · <b>gateway_queue</b></blockquote>\n\n<i>Gunakan <code>/stop</code> kapan saja untuk membatalkan turn aktif.</i>",
			html.EscapeString(eng),
			html.EscapeString(midMode),
		)
		return telegram.CommandResponse{Text: text, RawHTML: true, Handled: true}, true, nil

	case "agents":
		text := a.BuildAgentsView(ctx, key)
		markup := BuildAgentsMarkup()
		return telegram.CommandResponse{Text: text, ReplyMarkup: &markup, Handled: true}, true, nil

	case "project", "cd", "workspace":
		home := a.userHomeDir()
		if trimmed == "" {
			proj, workDir := a.resolveTopicWorkDir(ctx, key, "")
			text, markup, cands := BuildProjectView(a.cfg.ProjectsDir, home, proj, workDir, 10)
			a.cacheProjectCandidates(key, cands)
			return telegram.CommandResponse{Text: text, ReplyMarkup: &markup, RawHTML: true, Handled: true}, true, nil
		}
		if a.hasActiveHandle(key) {
			return telegram.CommandResponse{Text: "Sedang ada turn aktif di topic ini. Gunakan /stop dulu sebelum mengganti project.", Handled: true}, true, nil
		}
		if strings.EqualFold(trimmed, "reset") || strings.EqualFold(trimmed, "home") || strings.EqualFold(trimmed, "default") {
			if err := a.Daemon.DB.SetMeta(ctx, topicDirMetaKey(chat, thread), ""); err != nil {
				return telegram.CommandResponse{Handled: true}, true, err
			}
			return telegram.CommandResponse{Text: fmt.Sprintf("Reset topic directory to default: %s", a.cfg.WorkDir), Handled: true}, true, nil
		}
		selected, err := ResolveProjectSelection(a.cfg.ProjectsDir, home, trimmed)
		if err != nil {
			return telegram.CommandResponse{Handled: true}, true, err
		}
		if err := a.Daemon.DB.SetMeta(ctx, topicDirMetaKey(chat, thread), selected); err != nil {
			return telegram.CommandResponse{Handled: true}, true, err
		}
		return telegram.CommandResponse{Text: fmt.Sprintf("Project bound: %s\nDir: %s", filepath.Base(selected), selected), Handled: true}, true, nil

	case "sessions":
		proj, _ := a.resolveTopicWorkDir(ctx, key, "")
		a.mu.RLock()
		activeSID := a.topicSessions[key]
		a.mu.RUnlock()
		text, markup := BuildSessionsView(ctx, a.Daemon.DB, proj, activeSID, 8)
		return telegram.CommandResponse{Text: text, ReplyMarkup: &markup, RawHTML: true, Handled: true}, true, nil

	case "resume":
		msg, err := a.resumeTopicSession(ctx, key, trimmed)
		if err != nil {
			return telegram.CommandResponse{Handled: true}, true, err
		}
		return telegram.CommandResponse{Text: msg, Handled: true}, true, nil

	case "model":
		if trimmed == "" {
			eng, catalog := a.modelCatalogForTopic(ctx, key, false)
			text, markup, shown := BuildModelViewForEngine(ctx, a.Daemon.DB, topicModelMetaKeyForEngine(chat, thread, eng), eng, catalog)
			a.cacheModelCandidates(key, shown)
			return telegram.CommandResponse{Text: text, ReplyMarkup: &markup, RawHTML: true, Handled: true}, true, nil
		}
		if strings.EqualFold(trimmed, "refresh") {
			eng, catalog := a.modelCatalogForTopic(ctx, key, true)
			text, markup, shown := BuildModelViewForEngine(ctx, a.Daemon.DB, topicModelMetaKeyForEngine(chat, thread, eng), eng, catalog)
			a.cacheModelCandidates(key, shown)
			return telegram.CommandResponse{Text: text, ReplyMarkup: &markup, RawHTML: true, Handled: true}, true, nil
		}
		if strings.EqualFold(trimmed, "list") || strings.HasPrefix(strings.ToLower(trimmed), "list ") {
			filter := ""
			if len(trimmed) > 4 {
				filter = strings.TrimSpace(trimmed[4:])
			}
			eng, catalog := a.modelCatalogForTopic(ctx, key, false)
			return telegram.CommandResponse{Text: FormatModelCatalogTextFiltered(eng, catalog, filter), Handled: true}, true, nil
		}
		msg, err := a.applyTopicModel(ctx, key, trimmed)
		if err != nil {
			return telegram.CommandResponse{Handled: true}, true, err
		}
		return telegram.CommandResponse{Text: msg, Handled: true}, true, nil

	case "usage":
		if eng := a.activeEngineName(); eng != "agy" {
			return telegram.CommandResponse{
				Text:    fmt.Sprintf("📊 <b>/usage</b> hanya tersedia untuk engine <code>agy</code> <i>(engine aktif: <code>%s</code>)</i>.", html.EscapeString(eng)),
				RawHTML: true,
				Handled: true,
			}, true, nil
		}
		a.mu.RLock()
		lu := a.LiveUsage
		a.mu.RUnlock()
		if lu != nil {
			direct, reply, err := lu.Trigger(ctx, chat, thread, trimmed)
			if err != nil {
				return telegram.CommandResponse{Handled: true}, true, err
			}
			if direct {
				return telegram.CommandResponse{Handled: true}, true, nil
			}
			return telegram.CommandResponse{Text: reply, RawHTML: true, Handled: true}, true, nil
		}
		agyBin := a.calibratedBinaryPath("agy")
		if agyBin == "" {
			agyBin = "agy"
		}
		raw, err := FetchUsageRaw(ctx, agyBin, a.cfg.HomeDir)
		if err != nil {
			return telegram.CommandResponse{Handled: true}, true, err
		}
		txt, err := FormatUsageOutput(raw, time.Now())
		if err != nil {
			return telegram.CommandResponse{Handled: true}, true, err
		}
		return telegram.CommandResponse{Text: txt, RawHTML: true, Handled: true}, true, nil

	case "rules", "rule":
		resp, err := a.handleRuleCommand(ctx, key, trimmed)
		if err == nil && resp.Handled {
			resp.RawHTML = true
		}
		return resp, true, err

	case "skill":
		resp, err := a.handleSkillCommand(ctx, key, trimmed)
		return resp, true, err

	case "skills":
		text, markup := BuildSkillsView(filepath.Join(a.cfg.HomeDir, "skills"))
		return telegram.CommandResponse{Text: text, ReplyMarkup: &markup, RawHTML: true, Handled: true}, true, nil

	case "reasoning", "thinking":
		var next bool
		switch strings.ToLower(trimmed) {
		case "":
			next = !a.topicReasoning(ctx, key)
		case "on", "true", "1", "yes":
			next = true
		case "off", "false", "0", "no", "default", "reset":
			next = false
		default:
			return telegram.CommandResponse{Handled: true}, true, fmt.Errorf("usage: /reasoning [on|off|default|reset]")
		}
		if err := a.setTopicReasoning(ctx, key, next); err != nil {
			return telegram.CommandResponse{Handled: true}, true, err
		}
		state := "OFF"
		if next {
			state = "ON"
		}
		return telegram.CommandResponse{Text: fmt.Sprintf("Reasoning: %s", state), Handled: true}, true, nil
	}

	return telegram.CommandResponse{}, false, nil
}

func (a *App) editCallbackMessage(ctx context.Context, cq *telegram.CallbackQuery, text string, markup *telegram.InlineKeyboardMarkup) error {
	gw := a.currentGateway()
	if gw == nil || gw.Client() == nil || cq == nil || cq.Message == nil || cq.Message.MessageID == 0 {
		return nil
	}
	const truncSuffix = "\n... (truncated)"
	if telegram.UTF16Len(text) > telegram.MaxMessageUTF16Len {
		budget := telegram.MaxMessageUTF16Len - telegram.UTF16Len(truncSuffix)
		text = telegram.TruncateUTF16(text, budget) + truncSuffix
	}
	_, err := gw.Client().EditMessageRaw(ctx, cq.Message.Chat.ID, cq.Message.MessageID, text, telegram.ParseModeHTML, markup)
	if err != nil && telegram.IsParseEntityError(err) {
		_, err = gw.Client().EditMessageRaw(ctx, cq.Message.Chat.ID, cq.Message.MessageID, telegram.StripHTMLToPlain(text), "", markup)
	}
	return err
}

func (a *App) answerCallback(ctx context.Context, cq *telegram.CallbackQuery, text string, showAlert bool) {
	gw := a.currentGateway()
	if gw == nil || gw.Client() == nil || cq == nil || cq.ID == "" {
		return
	}
	_ = gw.Client().AnswerCallbackQuery(ctx, telegram.AnswerCallbackQueryRequest{
		CallbackQueryID: cq.ID,
		Text:            text,
		ShowAlert:       showAlert,
	})
}

func formatUptimeShort(d time.Duration) string {
	secs := int(d.Seconds())
	if secs < 0 {
		secs = 0
	}
	if secs < 60 {
		return fmt.Sprintf("%ds", secs)
	}
	if secs < 3600 {
		return fmt.Sprintf("%dm %ds", secs/60, secs%60)
	}
	return fmt.Sprintf("%dh %dm", secs/3600, (secs%3600)/60)
}

func formatDelegationStatus(s hub.ActiveDelegationStat, now time.Time) string {
	status := s.Status
	if status == "" {
		status = "running"
	}
	var quiet time.Duration
	if !s.LastActivityAt.IsZero() {
		quiet = now.Sub(s.LastActivityAt)
	} else if !s.StartedAt.IsZero() {
		quiet = now.Sub(s.StartedAt)
	}
	if quiet < 0 {
		quiet = 0
	}
	switch {
	case status == "stalling":
		return fmt.Sprintf("stalling (no progress %ds)", int(quiet.Seconds()))
	case status == "running" && !s.LastActivityAt.IsZero() && quiet >= 60*time.Second:
		return fmt.Sprintf("running · quiet %ds", int(quiet.Seconds()))
	default:
		return status
	}
}

// BuildAgentsView formats the live /agents status report covering active turns,
// background delegations, and running background jobs (cron + review forks).
func (a *App) BuildAgentsView(_ context.Context, currentKey telegram.TopicKey) string {
	const maxItems = 12
	const truncSuffix = "\n... (truncated)"
	now := time.Now().UTC()
	red := redact.NewRedactor()
	if a.Daemon != nil && a.Daemon.Redactor != nil {
		red = a.Daemon.Redactor
	}

	type turnEntry struct {
		key  telegram.TopicKey
		stat activeTurnStat
	}

	a.mu.RLock()
	turns := make([]turnEntry, 0, len(a.activeTurns))
	for k, st := range a.activeTurns {
		turns = append(turns, turnEntry{key: k, stat: st})
	}
	forkCount := len(a.forkCancels)
	a.mu.RUnlock()

	sort.Slice(turns, func(i, j int) bool {
		if !turns[i].stat.StartedAt.Equal(turns[j].stat.StartedAt) {
			return turns[i].stat.StartedAt.Before(turns[j].stat.StartedAt)
		}
		return turns[i].key.String() < turns[j].key.String()
	})

	var delegations []hub.ActiveDelegationStat
	if a.Workers != nil {
		delegations = a.Workers.ListActiveStats()
	}

	var cronJobs []cron.ActiveJobStat
	if a.Scheduler != nil {
		cronJobs = a.Scheduler.ActiveJobs()
	}

	var b strings.Builder
	b.WriteString("🤖 Active Agents & Background Jobs")

	// Section 1: Active agents
	fmt.Fprintf(&b, "\n\nActive agents (%d)", len(turns))
	shownTurns := turns
	if len(shownTurns) > maxItems {
		shownTurns = shownTurns[:maxItems]
	}
	for i, te := range shownTurns {
		st := te.stat
		uptime := formatUptimeShort(now.Sub(st.StartedAt))
		parts := []string{
			fmt.Sprintf("#%d", i+1),
			te.key.String(),
		}
		if st.Engine != "" {
			parts = append(parts, st.Engine)
		}
		if st.Model != "" {
			parts = append(parts, st.Model)
		}
		parts = append(parts, uptime)
		if st.SessionID != "" {
			parts = append(parts, st.SessionID)
		}
		if st.CurrentTool != "" {
			parts = append(parts, "tool: "+red.RedactString(st.CurrentTool))
		}
		parts = append(parts, fmt.Sprintf("%d tools", st.ToolCalls))
		line := strings.Join(parts, " · ")
		if te.key == currentKey {
			line += " (this chat)"
		}
		b.WriteString("\n")
		b.WriteString(line)
	}
	if len(turns) > maxItems {
		fmt.Fprintf(&b, "\n... and %d more", len(turns)-maxItems)
	}

	// Section 2: Background delegations (hidden when empty, matching Hermes)
	if len(delegations) > 0 {
		fmt.Fprintf(&b, "\n\nBackground delegations (%d)", len(delegations))
		shownDel := delegations
		if len(shownDel) > maxItems {
			shownDel = shownDel[:maxItems]
		}
		for _, s := range shownDel {
			status := formatDelegationStatus(s, now)
			parts := []string{s.DelegationID}
			if s.WorkerEngine != "" {
				parts = append(parts, s.WorkerEngine)
			}
			parts = append(parts, status)
			if g := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(red.RedactString(s.Goal), "\r", " "), "\n", " ")); g != "" {
				if r := []rune(g); len(r) > 70 {
					g = string(r[:67]) + "..."
				}
				parts = append(parts, g)
			}
			if s.CurrentTool != "" {
				parts = append(parts, "tool: "+red.RedactString(s.CurrentTool))
			}
			parts = append(parts, fmt.Sprintf("%d tools", s.ToolCalls))
			parts = append(parts, formatUptimeShort(now.Sub(s.StartedAt)))
			b.WriteString("\n- ")
			b.WriteString(strings.Join(parts, " · "))
		}
		if len(delegations) > maxItems {
			fmt.Fprintf(&b, "\n... and %d more", len(delegations)-maxItems)
		}
	}

	// Section 3: Running background jobs (cron + review forks)
	totalJobs := len(cronJobs) + forkCount
	fmt.Fprintf(&b, "\n\nRunning background jobs (%d)", totalJobs)
	jobLines := make([]string, 0, len(cronJobs)+1)
	for _, j := range cronJobs {
		uptime := formatUptimeShort(now.Sub(j.StartedAt))
		name := strings.TrimSpace(red.RedactString(j.Name))
		if name == "" {
			jobLines = append(jobLines, fmt.Sprintf("- %s · %s", j.JobID, uptime))
		} else {
			jobLines = append(jobLines, fmt.Sprintf("- %s · %s · %s", j.JobID, name, uptime))
		}
	}
	if forkCount > 0 {
		jobLines = append(jobLines, fmt.Sprintf("- background review forks: %d active", forkCount))
	}
	shownJobs := jobLines
	if len(shownJobs) > maxItems {
		shownJobs = shownJobs[:maxItems]
	}
	for _, l := range shownJobs {
		b.WriteString("\n")
		b.WriteString(l)
	}
	if len(jobLines) > maxItems {
		fmt.Fprintf(&b, "\n... and %d more", len(jobLines)-maxItems)
	}

	if len(turns) == 0 && len(delegations) == 0 && totalJobs == 0 {
		b.WriteString("\n\nNo active agents, subagents, or background jobs.")
	}

	out := b.String()
	if telegram.UTF16Len(out) > telegram.MaxMessageUTF16Len {
		budget := telegram.MaxMessageUTF16Len - telegram.UTF16Len(truncSuffix)
		out = telegram.TruncateUTF16(out, budget) + truncSuffix
	}
	return out
}

func (a *App) HandleUICallback(ctx context.Context, cq *telegram.CallbackQuery) (bool, error) {
	if cq == nil || cq.Message == nil {
		return false, nil
	}
	key := telegram.TopicKeyFromMessage(cq.Message)
	chat, thread := chatThreadStrings(key)
	data := strings.TrimSpace(cq.Data)
	home := a.userHomeDir()
	gw := a.currentGateway()

	switch {
	case data == "ui:stop" || strings.HasPrefix(data, "ui:stop:") || data == "ts:stop" || strings.HasPrefix(data, "ts:stop:"):
		var targetSID string
		if strings.HasPrefix(data, "ui:stop:") {
			targetSID = strings.TrimSpace(strings.TrimPrefix(data, "ui:stop:"))
		} else if strings.HasPrefix(data, "ts:stop:") {
			targetSID = strings.TrimSpace(strings.TrimPrefix(data, "ts:stop:"))
		}
		if targetSID != "" {
			a.mu.RLock()
			handle := a.activeHandles[key]
			a.mu.RUnlock()
			if handle == nil || handle.SessionID() != targetSID {
				a.answerCallback(ctx, cq, "Turn already finished.", false)
				return true, nil
			}
		}
		reply, err := a.HandleStop(ctx, key)
		if err != nil {
			return true, err
		}
		a.answerCallback(ctx, cq, reply, false)
		return true, nil

	case data == "ts:rules":
		text, markup := a.buildRulesMenu(ctx, key)
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, "Rules loaded.", false)
		return true, nil

	case data == "ts:skills":
		text, markup := BuildSkillsView(filepath.Join(a.cfg.HomeDir, "skills"))
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, "Skills loaded.", false)
		return true, nil

	case data == "ts:menu":
		text, markup := a.buildDashboard(ctx, key)
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, "Refreshed.", false)
		return true, nil

	case data == "ts:agents":
		text := a.BuildAgentsView(ctx, key)
		markup := BuildAgentsMarkup()
		if err := a.editCallbackMessage(ctx, cq, text, &markup); err != nil {
			a.answerCallback(ctx, cq, "Failed to refresh.", false)
			return true, nil
		}
		a.answerCallback(ctx, cq, "Refreshed.", false)
		return true, nil

	case data == "ts:new":
		reply, err := a.HandleNewSession(ctx, key, "")
		if err != nil {
			return true, err
		}
		a.answerCallback(ctx, cq, "New session started.", false)
		if gw != nil {
			_ = gw.SendReply(ctx, key, reply, nil)
		}
		return true, nil

	case data == "ts:project":
		proj, workDir := a.resolveTopicWorkDir(ctx, key, "")
		text, markup, cands := BuildProjectView(a.cfg.ProjectsDir, home, proj, workDir, 10)
		a.cacheProjectCandidates(key, cands)
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, "", false)
		return true, nil

	case strings.HasPrefix(data, "ts:pset:"):
		if a.hasActiveHandle(key) {
			a.answerCallback(ctx, cq, "Sedang ada turn aktif. Gunakan /stop dulu sebelum mengganti project.", true)
			return true, nil
		}
		idxStr := strings.TrimPrefix(data, "ts:pset:")
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 1 {
			return true, fmt.Errorf("invalid project selection")
		}
		cands := a.getCachedProjectCandidates(key)
		if len(cands) == 0 {
			cands = ListCandidateProjects(a.cfg.ProjectsDir, home, 10)
		}
		if idx > len(cands) {
			a.answerCallback(ctx, cq, "Daftar project sudah berubah atau kedaluwarsa. Buka /project lagi.", true)
			return true, nil
		}
		chosen := cands[idx-1]
		if err := a.Daemon.DB.SetMeta(ctx, topicDirMetaKey(chat, thread), chosen.Path); err != nil {
			return true, err
		}
		text, markup, updatedCands := BuildProjectView(a.cfg.ProjectsDir, home, chosen.Name, chosen.Path, 10)
		a.cacheProjectCandidates(key, updatedCands)
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, "Project: "+chosen.Name, false)
		return true, nil

	case data == "ts:preset":
		if a.hasActiveHandle(key) {
			a.answerCallback(ctx, cq, "Sedang ada turn aktif. Gunakan /stop dulu sebelum mengganti project.", true)
			return true, nil
		}
		if err := a.Daemon.DB.SetMeta(ctx, topicDirMetaKey(chat, thread), ""); err != nil {
			return true, err
		}
		proj, workDir := a.resolveTopicWorkDir(ctx, key, "")
		text, markup, cands := BuildProjectView(a.cfg.ProjectsDir, home, proj, workDir, 10)
		a.cacheProjectCandidates(key, cands)
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, "Project reset.", false)
		return true, nil

	case data == "ts:sessions":
		proj, _ := a.resolveTopicWorkDir(ctx, key, "")
		a.mu.RLock()
		activeSID := a.topicSessions[key]
		a.mu.RUnlock()
		text, markup := BuildSessionsView(ctx, a.Daemon.DB, proj, activeSID, 8)
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, "", false)
		return true, nil

	case strings.HasPrefix(data, "ts:resume:"):
		sid := strings.TrimPrefix(data, "ts:resume:")
		msg, err := a.resumeTopicSession(ctx, key, sid)
		if err != nil {
			return true, err
		}
		proj, _ := a.resolveTopicWorkDir(ctx, key, "")
		a.mu.RLock()
		activeSID := a.topicSessions[key]
		a.mu.RUnlock()
		text, markup := BuildSessionsView(ctx, a.Daemon.DB, proj, activeSID, 8)
		a.editCallbackMessage(ctx, cq, msg+"\n\n"+text, &markup)
		a.answerCallback(ctx, cq, "Resumed.", false)
		return true, nil

	case data == "ts:model":
		eng, catalog := a.modelCatalogForTopic(ctx, key, false)
		text, markup, shown := BuildModelViewForEngine(ctx, a.Daemon.DB, topicModelMetaKeyForEngine(chat, thread, eng), eng, catalog)
		a.cacheModelCandidates(key, shown)
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, "", false)
		return true, nil

	case data == "ts:mrefresh":
		eng, catalog := a.modelCatalogForTopic(ctx, key, true)
		text, markup, shown := BuildModelViewForEngine(ctx, a.Daemon.DB, topicModelMetaKeyForEngine(chat, thread, eng), eng, catalog)
		a.cacheModelCandidates(key, shown)
		a.editCallbackMessage(ctx, cq, text, &markup)
		a.answerCallback(ctx, cq, fmt.Sprintf("Model refreshed (%d).", len(catalog.Models)), false)
		return true, nil

	case strings.HasPrefix(data, "ts:midx:"):
		idxStr := strings.TrimPrefix(data, "ts:midx:")
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 1 {
			a.answerCallback(ctx, cq, "Pilihan model tidak valid.", true)
			return true, nil
		}
		cached := a.getCachedModelCandidates(key)
		if cached.Engine != "" && cached.Engine != a.activeEngineName() {
			a.answerCallback(ctx, cq, "Model list expired (engine changed). Run /model again.", true)
			return true, nil
		}
		models := cached.Models
		if idx > len(models) {
			a.answerCallback(ctx, cq, "Daftar model sudah berubah atau kedaluwarsa. Buka /model lagi.", true)
			return true, nil
		}
		chosen := models[idx-1]
		msg, err := a.applyTopicModel(ctx, key, chosen.ID)
		if err != nil {
			a.answerCallback(ctx, cq, err.Error(), true)
			return true, nil
		}
		eng, catalog := a.modelCatalogForTopic(ctx, key, false)
		text, markup, shown := BuildModelViewForEngine(ctx, a.Daemon.DB, topicModelMetaKeyForEngine(chat, thread, eng), eng, catalog)
		a.cacheModelCandidates(key, shown)
		a.editCallbackMessage(ctx, cq, msg+"\n\n"+text, &markup)
		a.answerCallback(ctx, cq, msg, false)
		return true, nil

	case strings.HasPrefix(data, "ts:mset:"):
		alias := strings.TrimPrefix(data, "ts:mset:")
		msg, err := a.applyTopicModel(ctx, key, alias)
		if err != nil {
			return true, err
		}
		eng, catalog := a.modelCatalogForTopic(ctx, key, false)
		text, markup, shown := BuildModelViewForEngine(ctx, a.Daemon.DB, topicModelMetaKeyForEngine(chat, thread, eng), eng, catalog)
		a.cacheModelCandidates(key, shown)
		a.editCallbackMessage(ctx, cq, msg+"\n\n"+text, &markup)
		a.answerCallback(ctx, cq, msg, false)
		return true, nil

	case data == "ts:mlist":
		eng, catalog := a.modelCatalogForTopic(ctx, key, false)
		list := FormatModelCatalogText(eng, catalog)
		a.answerCallback(ctx, cq, "Loaded models.", false)
		if gw != nil {
			_ = gw.SendReply(ctx, key, list, nil)
		}
		return true, nil

	case data == "ts:usage":
		if eng := a.activeEngineName(); eng != "agy" {
			a.answerCallback(ctx, cq, fmt.Sprintf("/usage hanya tersedia untuk engine agy (engine aktif: %s).", eng), true)
			return true, nil
		}
		a.mu.RLock()
		lu := a.LiveUsage
		a.mu.RUnlock()
		if lu != nil {
			direct, reply, err := lu.Trigger(ctx, chat, thread, "")
			if err != nil {
				return true, err
			}
			a.answerCallback(ctx, cq, "Usage updated.", false)
			if !direct && reply != "" && gw != nil {
				_ = gw.SendReply(ctx, key, reply, nil)
			}
			return true, nil
		}
		agyBin := a.calibratedBinaryPath("agy")
		if agyBin == "" {
			agyBin = "agy"
		}
		raw, err := FetchUsageRaw(ctx, agyBin, a.cfg.HomeDir)
		if err != nil {
			return true, err
		}
		txt, err := FormatUsageOutput(raw, time.Now())
		if err != nil {
			return true, err
		}
		a.answerCallback(ctx, cq, "Usage updated.", false)
		if txt != "" && gw != nil {
			_ = gw.SendReply(ctx, key, txt, nil)
		}
		return true, nil

	case data == "ts:reason":
		next := !a.topicReasoning(ctx, key)
		if err := a.setTopicReasoning(ctx, key, next); err != nil {
			return true, err
		}
		text, markup := a.buildDashboard(ctx, key)
		a.editCallbackMessage(ctx, cq, text, &markup)
		state := "OFF"
		if next {
			state = "ON"
		}
		a.answerCallback(ctx, cq, "Reasoning: "+state, false)
		return true, nil
	}

	return false, nil
}

func (a *App) OnPaired(ctx context.Context, userID int64, _ int64) error {
	if err := a.Daemon.DB.SetMeta(ctx, metaOwnerUserID, strconv.FormatInt(userID, 10)); err != nil {
		return err
	}
	a.mu.Lock()
	a.pairingCode = ""
	a.mu.Unlock()
	a.recordLog(fmt.Sprintf("paired telegram owner user_id=%d", userID))
	return nil
}

func (a *App) OnRejected(_ context.Context, userID int64, _ int64, reason error) error {
	a.recordLog(fmt.Sprintf("rejected telegram pairing user_id=%d reason=%v", userID, reason))
	return nil
}

func (a *App) OnApprovalDecision(ctx context.Context, pending *telegram.PendingApproval, choice telegram.ApprovalChoice) error {
	if pending == nil {
		return nil
	}
	status := "denied"
	if choice == telegram.ApprovalOnce || choice == telegram.ApprovalSession {
		status = "approved"
	}
	if err := a.Daemon.DB.ResolveApproval(ctx, pending.ID, status); err != nil {
		a.Daemon.Logger.Warn("resolve approval db error", "id", pending.ID, "error", err.Error())
	}
	a.recordLog(fmt.Sprintf("approval %s resolved: %s", pending.ID, choice))
	return nil
}

func (a *App) OnClarifyChoice(_ context.Context, pending *telegram.PendingClarify, index int, option string) error {
	id := ""
	if pending != nil {
		id = pending.ID
	}
	a.recordLog(fmt.Sprintf("clarify %s choice=%d (%s)", id, index, option))
	return nil
}

// ---------- internal turn helpers ----------

func (a *App) cacheProjectCandidates(key telegram.TopicKey, cands []ProjectCandidate) {
	cp := make([]ProjectCandidate, len(cands))
	copy(cp, cands)
	a.mu.Lock()
	if a.uiProjCache == nil {
		a.uiProjCache = make(map[telegram.TopicKey][]ProjectCandidate)
	}
	a.uiProjCache[key] = cp
	a.mu.Unlock()
}

func (a *App) getCachedProjectCandidates(key telegram.TopicKey) []ProjectCandidate {
	a.mu.RLock()
	cands := a.uiProjCache[key]
	a.mu.RUnlock()
	if len(cands) == 0 {
		return nil
	}
	cp := make([]ProjectCandidate, len(cands))
	copy(cp, cands)
	return cp
}

type frozenSkillsPayload struct {
	Block string   `json:"block"`
	Names []string `json:"names"`
}

func splitMemoryEntries(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	norm := strings.TrimPrefix(raw, "\xef\xbb\xbf")
	norm = strings.ReplaceAll(norm, "\r\n", "\n")
	parts := strings.Split(norm, learning.EntryDelimiter)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (a *App) getOrFreezeMemories(ctx context.Context, sessionID string) (string, string) {
	snap := a.getOrFreezeSessionSnapshot(ctx, sessionID)
	return snap.memoryMD, snap.userMD
}

func (a *App) getOrFreezeSessionSnapshot(ctx context.Context, sessionID string) frozenMemories {
	a.mu.RLock()
	if snap, ok := a.frozenMem[sessionID]; ok {
		a.mu.RUnlock()
		return snap
	}
	a.mu.RUnlock()

	memKey := "session_frozen_memory:" + sessionID
	userKey := "session_frozen_user:" + sessionID
	skillsKey := "session_frozen_skills:" + sessionID

	memVal, hasMem, _ := a.Daemon.DB.GetMeta(ctx, memKey)
	userVal, hasUser, _ := a.Daemon.DB.GetMeta(ctx, userKey)
	if !hasMem && !hasUser {
		readSafe := func(target, filename string) string {
			memDir := filepath.Join(a.cfg.HomeDir, "memories")
			if fi, err := os.Lstat(memDir); err != nil || fi.Mode()&os.ModeSymlink != 0 {
				return ""
			}
			if a.Memory != nil {
				if raw, _, _, err := a.Memory.LoadSnapshot(target); err == nil {
					v, _ := core.SanitizeMemoryBlock(raw, filename)
					return v
				}
				return ""
			}
			leaf := filepath.Join(memDir, filename)
			if fi, err := os.Lstat(leaf); err != nil || fi.Mode()&os.ModeSymlink != 0 {
				return ""
			}
			if b, err := os.ReadFile(leaf); err == nil {
				v, _ := core.SanitizeMemoryBlock(string(b), filename)
				return v
			}
			return ""
		}
		memVal = readSafe("memory", "MEMORY.md")
		userVal = readSafe("user", "USER.md")
		_ = a.Daemon.DB.SetMeta(ctx, memKey, memVal)
		_ = a.Daemon.DB.SetMeta(ctx, userKey, userVal)
	}

	var skillsBlock string
	var skillNames []string
	skillsRaw, hasSkills, _ := a.Daemon.DB.GetMeta(ctx, skillsKey)
	if hasSkills && strings.TrimSpace(skillsRaw) != "" {
		var sp frozenSkillsPayload
		if err := json.Unmarshal([]byte(skillsRaw), &sp); err == nil {
			skillsBlock = sp.Block
			skillNames = sp.Names
		}
	} else {
		catalog, _ := core.ListSkillsCatalog(a.cfg.HomeDir, "")
		skillsBlock = core.FormatSkillsIndexBlock(catalog)
		skillNames = make([]string, 0, len(catalog))
		for _, e := range catalog {
			skillNames = append(skillNames, e.Name)
		}
		if b, err := json.Marshal(frozenSkillsPayload{Block: skillsBlock, Names: skillNames}); err == nil {
			_ = a.Daemon.DB.SetMeta(ctx, skillsKey, string(b))
		}
	}

	snap := frozenMemories{
		memoryMD:    memVal,
		userMD:      userVal,
		skillsBlock: skillsBlock,
		skillNames:  skillNames,
	}
	a.mu.Lock()
	if a.frozenMem == nil {
		a.frozenMem = make(map[string]frozenMemories)
	}
	a.frozenMem[sessionID] = snap
	a.mu.Unlock()
	return snap
}

func (a *App) clearFrozenMemories(ctx context.Context, sessionID string) {
	if strings.TrimSpace(sessionID) == "" {
		return
	}
	var cancelFn context.CancelFunc
	a.mu.Lock()
	delete(a.frozenMem, sessionID)
	delete(a.sessionTurns, sessionID)
	if fn, ok := a.forkCancels[sessionID]; ok {
		cancelFn = fn
		delete(a.forkCancels, sessionID)
	}
	a.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	_, _ = a.Daemon.DB.SQL().ExecContext(ctx,
		`DELETE FROM kv_meta WHERE key IN (?, ?, ?)`,
		"session_frozen_memory:"+sessionID,
		"session_frozen_user:"+sessionID,
		"session_frozen_skills:"+sessionID,
	)
}

func (a *App) cancelBackgroundFork(sessionID string) {
	a.mu.Lock()
	fn, ok := a.forkCancels[sessionID]
	if ok {
		delete(a.forkCancels, sessionID)
	}
	a.mu.Unlock()
	if ok && fn != nil {
		fn()
	}
}

const backgroundReviewPromptTemplate = `Review the recent conversation transcript below and update durable memory or skills if appropriate.

TWO distinct memory stores under %s/memories/ (entry delimiter: \n§\n):
• USER.md (max 1375 chars): who the user is, standing preferences, communication/work style, and expectations about how you should behave.
• MEMORY.md (max 2200 chars): facts about the environment, tool quirks, project conventions, config gotchas, and important paths/endpoints.

Rules:
1. One fact goes to ONE store only, never both. If a file is near its char limit, condense or replace stale entries in place instead of letting it bloat.
2. Save ONLY facts grounded in this conversation. Never infer traits or turn a one-off request into a standing preference unless explicitly marked general.
3. Skill library (%s/skills/): if a non-trivial debugging pattern, reusable procedure, or repeated workflow correction emerged, update the relevant SKILL.md in place (class-level rule, no one-off incident logs).
4. Do not modify source repositories or send messages. If nothing is worth saving, reply "Nothing to save." and stop.

<recent_transcript>
%s
</recent_transcript>`

func (a *App) runBackgroundLearningReview(ctx context.Context, task learning.ForkTask) (string, error) {
	a.Daemon.Logger.Info("background memory review triggered", "session_id", task.SessionID, "turn", task.Metadata["turn"])
	a.recordLog(fmt.Sprintf("background memory review started for session %s (turn %s)", task.SessionID, task.Metadata["turn"]))

	if a.Daemon == nil || a.Daemon.DB == nil || a.Registry == nil {
		return "skipped", nil
	}
	msgs, err := a.Daemon.DB.ListRecentMessages(ctx, task.SessionID, 20)
	if err != nil || len(msgs) < 2 {
		return "skipped_empty", nil
	}

	eng := a.activeEngineName()
	if sess, serr := a.Daemon.DB.GetSession(ctx, task.SessionID); serr == nil && sess != nil && strings.TrimSpace(sess.Engine) != "" {
		eng = strings.TrimSpace(sess.Engine)
	}
	drv, ok := a.Registry.Get(eng)
	if !ok {
		return "skipped_no_driver", nil
	}
	binPath := a.calibratedBinaryPath(eng)
	if binPath == "" {
		return "skipped_no_binary", nil
	}

	var tb strings.Builder
	for _, m := range msgs {
		content := strings.TrimSpace(m.Content)
		if content == "" {
			continue
		}
		if r := []rune(content); len(r) > 600 {
			content = string(r[:599]) + "…"
		}
		content = strings.ReplaceAll(content, "</recent_transcript", "&lt;/recent_transcript")
		content = strings.ReplaceAll(content, "<recent_transcript", "&lt;recent_transcript")
		fmt.Fprintf(&tb, "[%s]: %s\n", m.Role, content)
	}
	if tb.Len() == 0 {
		return "skipped_empty", nil
	}

	prompt := fmt.Sprintf(backgroundReviewPromptTemplate, a.cfg.HomeDir, a.cfg.HomeDir, tb.String())
	reviewCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	req := driver.SpawnRequest{
		Workdir:    a.cfg.HomeDir,
		BinaryPath: binPath,
		Prompt:     prompt,
		Resume:     false,
		Timeout:    90 * time.Second,
		ExtraEnv:   []string{"TELESENSE_HOME=" + a.cfg.HomeDir},
	}

	evt, err := drv.RunTurn(reviewCtx, req, nil)
	if err != nil {
		a.Daemon.Logger.Warn("background memory review failed", "session_id", task.SessionID, "engine", eng, "error", err.Error())
		return "", err
	}
	_ = core.SyncOMPAppendSystemPrompt(a.cfg.HomeDir, "")
	summary := "completed"
	if evt != nil && strings.TrimSpace(evt.Text) != "" {
		summary = strings.TrimSpace(evt.Text)
		if r := []rune(summary); len(r) > 120 {
			summary = string(r[:119]) + "…"
		}
	}
	a.recordLog(fmt.Sprintf("background memory review finished for session %s (%s): %s", task.SessionID, eng, summary))
	return summary, nil
}

func (a *App) maybeTriggerMemoryNudge(ctx context.Context, sessionID string) {
	if a.ForkRunner == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	a.mu.Lock()
	if a.sessionTurns == nil {
		a.sessionTurns = make(map[string]int)
	}
	a.sessionTurns[sessionID]++
	turnCount := a.sessionTurns[sessionID]
	runCtx := a.runCtx
	a.mu.Unlock()

	if turnCount%memoryNudgeInterval != 0 {
		return
	}
	forkBase := ctx
	if runCtx != nil {
		forkBase = runCtx
	}
	forkCtx, cancel := context.WithCancel(forkBase)
	a.mu.Lock()
	if a.forkCancels == nil {
		a.forkCancels = make(map[string]context.CancelFunc)
	}
	if prev := a.forkCancels[sessionID]; prev != nil {
		prev()
	}
	a.forkCancels[sessionID] = cancel
	a.mu.Unlock()

	_ = a.ForkRunner.Submit(forkCtx, learning.ForkTask{
		SessionID: sessionID,
		ProjectID: filepath.Base(a.cfg.WorkDir),
		Prompt:    fmt.Sprintf("Review session %s after %d user turns for memory/skill updates.", sessionID, turnCount),
		Metadata:  map[string]string{"turn": strconv.Itoa(turnCount)},
	})
}

func (a *App) createTopicSession(ctx context.Context, key telegram.TopicKey, engine string) (*store.Session, error) {
	a.mu.RLock()
	prevSID := a.topicSessions[key]
	a.mu.RUnlock()
	if prevSID != "" {
		a.clearFrozenMemories(ctx, prevSID)
	}

	sess := &store.Session{
		ID:      uuid.NewString(),
		Engine:  engine,
		Project: filepath.Base(a.cfg.WorkDir),
		Status:  "live",
		Title:   fmt.Sprintf("%s-%s", engine, key.String()),
	}
	if err := a.Daemon.DB.CreateSession(ctx, sess); err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.topicSessions[key] = sess.ID
	a.mu.Unlock()
	return sess, nil
}

func (a *App) ensureTopicSession(ctx context.Context, key telegram.TopicKey) (*store.Session, error) {
	a.mu.RLock()
	sid := a.topicSessions[key]
	eng := a.activeEngine
	a.mu.RUnlock()

	if sid != "" {
		if sess, err := a.Daemon.DB.GetSession(ctx, sid); err == nil && sess != nil {
			if sess.Engine != eng {
				a.mu.Lock()
				if a.topicSessions[key] == sid {
					a.pendingCarryover[key] = sid
					delete(a.topicSessions, key)
				}
				a.mu.Unlock()
				a.clearFrozenMemories(ctx, sid)
				return a.createTopicSession(ctx, key, eng)
			}
			return sess, nil
		}
	}
	return a.createTopicSession(ctx, key, eng)
}

type cancellableHandle struct {
	sessionID string
	cancel    context.CancelFunc
	done      chan struct{}
	once      sync.Once
}

func (h *cancellableHandle) SessionID() string { return h.sessionID }
func (h *cancellableHandle) SendPrompt(_ context.Context, _ string) error {
	return errors.New("not supported on turn handle")
}
func (h *cancellableHandle) RespondUI(_ context.Context, _ string, _ map[string]any) error {
	return errors.New("not supported on turn handle")
}
func (h *cancellableHandle) finish() {
	h.once.Do(func() {
		if h.cancel != nil {
			h.cancel()
		}
		if h.done != nil {
			close(h.done)
		}
	})
}
func (h *cancellableHandle) Wait(ctx context.Context) error {
	if h.done == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (h *cancellableHandle) Cancel() error {
	h.finish()
	return nil
}
func (h *cancellableHandle) Close() error {
	h.finish()
	return nil
}

func (a *App) popPendingCarryover(key telegram.TopicKey) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	sid := a.pendingCarryover[key]
	if sid != "" {
		delete(a.pendingCarryover, key)
	}
	return sid
}

var carryoverTagBreakoutRE = regexp.MustCompile(`(?i)<\s*(/?)\s*(telesense_previous_conversation|telesense_system_prefix)`)

func (a *App) buildCarryoverContext(ctx context.Context, prevSID string) string {
	if prevSID == "" || a.Daemon == nil || a.Daemon.DB == nil {
		return ""
	}
	msgs, err := a.Daemon.DB.ListRecentMessages(ctx, prevSID, 50)
	if err != nil || len(msgs) == 0 {
		return ""
	}
	var nonEmpty []store.Message
	for _, m := range msgs {
		if strings.TrimSpace(m.Content) != "" {
			nonEmpty = append(nonEmpty, m)
		}
	}
	if len(nonEmpty) == 0 {
		return ""
	}
	if len(nonEmpty) > 10 {
		nonEmpty = nonEmpty[len(nonEmpty)-10:]
	}

	prevEngine := "unknown"
	if prevSess, sErr := a.Daemon.DB.GetSession(ctx, prevSID); sErr == nil && prevSess != nil && strings.TrimSpace(prevSess.Engine) != "" {
		prevEngine = prevSess.Engine
	}

	red := a.Daemon.Redactor
	if red == nil {
		red = redact.NewRedactor()
	}

	const maxTotalRunes = 6000
	formatted := make([]string, 0, len(nonEmpty))
	for _, m := range nonEmpty {
		role := strings.TrimSpace(m.Role)
		if role == "" {
			role = "user"
		}
		text := red.RedactString(strings.TrimSpace(m.Content))
		if text == "" {
			continue
		}
		text = carryoverTagBreakoutRE.ReplaceAllString(text, "&lt;${1}${2}")
		formatted = append(formatted, fmt.Sprintf("[%s]: %s", role, text))
	}
	if len(formatted) == 0 {
		return ""
	}

	// Keep the most recent lines within maxTotalRunes budget.
	totalRunes := 0
	startIdx := len(formatted)
	for i := len(formatted) - 1; i >= 0; i-- {
		lineRunes := len([]rune(formatted[i]))
		sep := 0
		if startIdx < len(formatted) {
			sep = 1
		}
		if totalRunes+sep+lineRunes > maxTotalRunes {
			if startIdx == len(formatted) {
				// Even the single newest message exceeds budget; truncate cleanly on rune boundary.
				r := []rune(formatted[i])
				if len(r) > maxTotalRunes {
					r = r[:maxTotalRunes-1]
					formatted[i] = string(r) + "…"
				}
				startIdx = i
			}
			break
		}
		totalRunes += sep + lineRunes
		startIdx = i
	}
	body := strings.Join(formatted[startIdx:], "\n")
	return fmt.Sprintf("<telesense_previous_conversation from_engine=%q session_id=%q>\n%s\n</telesense_previous_conversation>", prevEngine, prevSID, body)
}

func extractToolCallDetail(toolName string, toolInput map[string]any, fallback string) string {
	s := telegram.ExtractToolPreview(toolName, toolInput, fallback)
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if r := []rune(s); len(r) > 120 {
		return string(r[:119]) + "…"
	}
	return s
}

func (a *App) runPromptForTopic(ctx context.Context, key telegram.TopicKey, rawPrompt string) (string, error) {
	chat, thread := chatThreadStrings(key)
	defer func() {
		a.mu.RLock()
		lu := a.LiveUsage
		a.mu.RUnlock()
		if lu != nil {
			lu.RecordActivityAndWake(chat, thread, true)
		}
	}()

	startStopGen := a.Sessions.StopGen(key.String())

	sess, err := a.ensureTopicSession(ctx, key)
	if err != nil {
		return "", err
	}
	drv, ok := a.Registry.Get(sess.Engine)
	if !ok {
		return "", fmt.Errorf("driver %q not registered", sess.Engine)
	}

	a.Sessions.BeginAcquiring(sess.ID)
	acquiring := true
	endAcquiring := func() {
		if acquiring {
			acquiring = false
			a.Sessions.EndAcquiring(sess.ID)
		}
	}
	defer endAcquiring()

	_, workDir := a.resolveTopicWorkDir(ctx, key, "")
	if workDir == "" {
		workDir = a.cfg.WorkDir
	}
	model := a.topicModel(ctx, key)

	var refWarning string
	expanded, err := core.ExpandReferences(ctx, rawPrompt, core.ExpandConfig{
		WorkDir:    workDir,
		Redactor:   a.Daemon.Redactor,
		HTTPClient: a.cfg.HTTPClient,
	})
	if err != nil {
		a.Daemon.Logger.Warn("reference expansion warning", "session_id", sess.ID, "error", err.Error())
		refWarning = a.Daemon.Redactor.RedactString(fmt.Sprintf("[Reference Warning: %v]", err))
		expanded = rawPrompt
	}
	lockedRules, ruleLoadErr := core.LoadRules(a.cfg.HomeDir)
	if ruleLoadErr != nil {
		a.Daemon.Logger.Warn("load rules warning", "session_id", sess.ID, "error", ruleLoadErr.Error())
	}
	lockedBlock, ruleWarns := core.RenderLockedRulesBlock(a.cfg.HomeDir, lockedRules)
	for _, w := range ruleWarns {
		a.Daemon.Logger.Warn("locked rule warning", "session_id", sess.ID, "warning", w)
	}
	a.cancelBackgroundFork(sess.ID)
	snap := a.getOrFreezeSessionSnapshot(ctx, sess.ID)

	turnEphemeral := hostctx.FormatTurnTimestamp(time.Now())
	var deltaParts []string
	if a.Memory != nil {
		if _, liveMemEntries, _, mErr := a.Memory.LoadSnapshot("memory"); mErr == nil {
			if d := core.ComputeMemoryDelta("memory", splitMemoryEntries(snap.memoryMD), liveMemEntries); d != "" {
				deltaParts = append(deltaParts, d)
			}
		}
		if _, liveUserEntries, _, uErr := a.Memory.LoadSnapshot("user"); uErr == nil {
			if d := core.ComputeMemoryDelta("user", splitMemoryEntries(snap.userMD), liveUserEntries); d != "" {
				deltaParts = append(deltaParts, d)
			}
		}
	}
	if liveCatalog, sErr := core.ListSkillsCatalog(a.cfg.HomeDir, ""); sErr == nil {
		if d := core.ComputeSkillsDelta(snap.skillNames, liveCatalog); d != "" {
			deltaParts = append(deltaParts, d)
		}
	}
	if len(deltaParts) > 0 {
		turnEphemeral = turnEphemeral + "\n\n" + strings.Join(deltaParts, "\n\n")
	}

	asmRes, sysErr := core.AssembleContextWithMeta(core.ContextConfig{
		HomeDir:           a.cfg.HomeDir,
		WorkDir:           workDir,
		LockedRulesBlock:  lockedBlock,
		FrozenSkillsIndex: snap.skillsBlock,
		HasFrozenSkills:   true,
		FrozenMemoryMD:    snap.memoryMD,
		FrozenUserMD:      snap.userMD,
		HasFrozenMemories: true,
		TurnEphemeral:     turnEphemeral,
	})
	if sysErr != nil {
		a.Daemon.Logger.Warn("context assembly warning", "session_id", sess.ID, "error", sysErr.Error())
	}
	sysPrompt := asmRes.Prompt
	prefixHash := asmRes.PrefixHash

	a.appendMessage(ctx, sess.ID, "user", expanded)
	a.maybeTriggerMemoryNudge(ctx, sess.ID)

	turnCtx, turnCancel := context.WithCancel(ctx)
	defer turnCancel()
	turnHandle := &cancellableHandle{sessionID: sess.ID, cancel: turnCancel, done: make(chan struct{})}

	a.mu.Lock()
	a.activeHandles[key] = turnHandle
	a.mu.Unlock()
	defer func() {
		turnHandle.finish()
		a.mu.Lock()
		if a.activeHandles[key] == turnHandle {
			delete(a.activeHandles, key)
		}
		a.mu.Unlock()
	}()

	// Abort before tracking/spawning if user pressed /stop or /reset while acquiring/preparing.
	if a.Sessions.StopGen(key.String()) != startStopGen || turnCtx.Err() != nil {
		return "", context.Canceled
	}

	binaryPath := a.calibratedBinaryPath(sess.Engine)
	if trackErr := a.Sessions.TrackLive(turnCtx, sess, turnHandle, binaryPath); trackErr != nil {
		a.Daemon.Logger.Warn("track live session warning", "session_id", sess.ID, "error", trackErr.Error())
		if strings.Contains(trackErr.Error(), "cannot reactivate") {
			return "", context.Canceled
		}
	}

	activeSessID := sess.ID

	a.mu.Lock()
	a.activeTurns[key] = activeTurnStat{
		SessionID: activeSessID,
		Engine:    sess.Engine,
		Model:     model,
		StartedAt: time.Now().UTC(),
	}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if a.activeHandles[key] == turnHandle {
			delete(a.activeTurns, key)
		}
		a.mu.Unlock()
	}()

	// Load persisted native conversation ID for multi-turn /resume continuity.
	spawnSessionID := activeSessID
	resumeSession := false
	if nativeID, ok, metaErr := a.Daemon.DB.GetMeta(ctx, "session_native_id:"+activeSessID); metaErr == nil && ok {
		if nid := strings.TrimSpace(nativeID); nid != "" {
			spawnSessionID = nid
			resumeSession = true
		}
	}

	// Wire live single-bubble progress (tool calls, reasoning, typing, and [Stop] button).
	var bubble *telegram.ToolProgressBubble
	gw := a.currentGateway()
	if gw != nil && gw.Client() != nil {
		bubble = telegram.NewToolProgressBubble(gw.Client(), nil, key)
		bubble.SetStopCallback("ui:stop:" + activeSessID)
		bubble.SetShowReasoning(a.topicReasoning(ctx, key))
		bubble.StartTyping(turnCtx)

		hbDone := make(chan struct{})
		go func() {
			defer close(hbDone)
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			mins := 0
			for {
				select {
				case <-turnCtx.Done():
					return
				case <-ticker.C:
					mins++
					a.mu.RLock()
					st, ok := a.activeTurns[key]
					a.mu.RUnlock()
					if !ok {
						return
					}
					toolSuffix := ""
					if st.CurrentTool != "" {
						toolSuffix = " · " + st.CurrentTool
					}
					bubble.UpdateHeartbeat(turnCtx, fmt.Sprintf("⏳ Working · %d min · %d tools%s", mins, st.ToolCalls, toolSuffix))
				}
			}
		}()

		defer func() {
			// Cancel turnCtx first so any in-flight flushTimer/API call holding sendMu unblocks immediately.
			turnCancel()
			<-hbDone
			finCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			bubble.Finalize(finCtx)
		}()
	}

	var out strings.Builder
	var outMu sync.Mutex
	var turnStopped bool
	var sawProgress bool
	toolStartDetails := make(map[string]string)
	sink := driver.AbsorbSinkFunc(func(_ context.Context, evt driver.TurnEvent) {
		var toolDetail string
		var toolCallKey string
		var hadStartDetail bool
		outMu.Lock()
		switch evt.Type {
		case driver.EventTextDelta:
			out.WriteString(evt.Text)
			sawProgress = true
		case driver.EventTurnResult:
			if out.Len() == 0 && evt.Text != "" {
				out.WriteString(evt.Text)
				sawProgress = true
			}
		case driver.EventThinkingDelta:
			sawProgress = true
		case driver.EventToolStart:
			sawProgress = true
			toolCallKey = evt.ToolCallID
			if toolCallKey == "" {
				toolCallKey = evt.ToolName
			}
			toolDetail = extractToolCallDetail(evt.ToolName, evt.ToolInput, evt.Text)
			if toolDetail != "" {
				toolStartDetails[toolCallKey] = toolDetail
			}
			a.mu.Lock()
			if st, ok := a.activeTurns[key]; ok {
				st.CurrentTool = evt.ToolName
				st.ToolCalls++
				a.activeTurns[key] = st
			}
			a.mu.Unlock()
		case driver.EventToolEnd:
			sawProgress = true
			toolCallKey = evt.ToolCallID
			if toolCallKey == "" {
				toolCallKey = evt.ToolName
			}
			_, hadStartDetail = toolStartDetails[toolCallKey]
			delete(toolStartDetails, toolCallKey)
		case driver.EventTurnStopped:
			turnStopped = true
		}
		outMu.Unlock()

		if bubble != nil {
			switch evt.Type {
			case driver.EventThinkingDelta:
				if t := strings.TrimSpace(evt.Text); t != "" {
					bubble.UpdateThinking(turnCtx, "💭 "+t)
				}
			case driver.EventToolStart:
				bubble.Record(evt.ToolName, "running", toolDetail)
				bubble.Flush(turnCtx, false)
			case driver.EventToolEnd:
				st := "done"
				endDetail := ""
				if evt.IsError {
					st = "error"
					endDetail = strings.TrimSpace(evt.ErrorMessage)
					if endDetail == "" {
						endDetail = extractToolCallDetail(evt.ToolName, evt.ToolInput, evt.Text)
					}
				} else if !hadStartDetail {
					endDetail = extractToolCallDetail(evt.ToolName, evt.ToolInput, evt.Text)
				}
				bubble.Record(evt.ToolName, st, endDetail)
				bubble.Flush(turnCtx, false)
			}
		}
	})

	a.Sessions.BeginTurn(activeSessID)
	endAcquiring()
	defer a.Sessions.EndTurn(activeSessID)

	userTurnPrompt := expanded
	prevCarryoverSID := a.popPendingCarryover(key)
	if prevCarryoverSID != "" {
		if carryover := a.buildCarryoverContext(ctx, prevCarryoverSID); carryover != "" {
			userTurnPrompt = carryover + "\n\n" + expanded
		}
	}

	turnPrompt := userTurnPrompt
	sysPromptForDriver := sysPrompt
	prevHash, hasPrevHash, _ := a.Daemon.DB.GetMeta(ctx, "session_prefix_hash:"+activeSessID)
	prefixChanged := !hasPrevHash || prevHash != prefixHash
	switch sess.Engine {
	case "claude":
		// Avoid re-appending identical system prompt on resumed sessions.
		if resumeSession && !prefixChanged {
			sysPromptForDriver = ""
		}
	case "agy":
		// AGY receives canonical L0..L4 via SessionStart hook; keep sysPrompt empty to avoid double-inject.
		sysPromptForDriver = ""
	case "omp":
		// OMP natively loads ~/.omp/agent/APPEND_SYSTEM.md on every launch (TeleSense & terminal).
		// Sync canonical L0..L4 there to avoid double-injecting; fall back to --append-system-prompt if unwritable.
		if err := core.SyncOMPAppendSystemPrompt(a.cfg.HomeDir, asmRes.Prefix); err == nil {
			sysPromptForDriver = ""
		} else {
			sysPromptForDriver = asmRes.Prefix
		}
	default:
		// Ensure omp, codex, gemini, and manifest harnesses ALWAYS receive locked L0..L4 rules on turn 1 or hash change.
		if prefixChanged && strings.TrimSpace(asmRes.Prefix) != "" {
			shortHash := prefixHash[:minInt(12, len(prefixHash))]
			turnPrompt = fmt.Sprintf("<telesense_system_prefix hash=\"%s\">\n%s\n</telesense_system_prefix>\n\n%s", shortHash, asmRes.Prefix, userTurnPrompt)
		}
	}

	spawnReq := driver.SpawnRequest{
		SessionID:    spawnSessionID,
		Resume:       resumeSession,
		Workdir:      workDir,
		Model:        model,
		BinaryPath:   binaryPath,
		Prompt:       turnPrompt,
		SystemPrompt: sysPromptForDriver,
		ExtraEnv:     []string{"TELESENSE_HOME=" + a.cfg.HomeDir},
		OnSessionID: func(nativeID string) {
			nid := strings.TrimSpace(nativeID)
			if nid == "" || nid == activeSessID {
				return
			}
			_, _ = a.Daemon.DB.SQL().ExecContext(context.Background(),
				`UPDATE sessions SET updated_at = ? WHERE id = ?`,
				time.Now().UTC().Format(time.RFC3339Nano), activeSessID,
			)
			_ = a.Daemon.DB.SetMeta(context.Background(), "session_native_id:"+activeSessID, nid)
		},
	}
	res, err := drv.RunTurn(turnCtx, spawnReq, sink)

	outMu.Lock()
	hadProgress := sawProgress
	outMu.Unlock()
	if err != nil && resumeSession && !hadProgress && agy.IsStaleConversationErr(err, "") {
		a.Daemon.Logger.Warn("stale native conversation id detected; retrying with fresh session", "session_id", activeSessID, "native_id", spawnSessionID, "error", err.Error())
		_, _ = a.Daemon.DB.SQL().ExecContext(context.Background(), `DELETE FROM kv_meta WHERE key = ?`, "session_native_id:"+activeSessID)
		spawnReq.SessionID = activeSessID
		spawnReq.Resume = false
		if sess.Engine == "claude" {
			spawnReq.SystemPrompt = sysPrompt
		} else if sess.Engine != "agy" && sess.Engine != "omp" && !prefixChanged && strings.TrimSpace(asmRes.Prefix) != "" {
			shortHash := prefixHash[:minInt(12, len(prefixHash))]
			spawnReq.Prompt = fmt.Sprintf("<telesense_system_prefix hash=\"%s\">\n%s\n</telesense_system_prefix>\n\n%s", shortHash, asmRes.Prefix, userTurnPrompt)
		}
		res, err = drv.RunTurn(turnCtx, spawnReq, sink)
	}
	if res != nil {
		if nid := strings.TrimSpace(res.SessionID); nid != "" && nid != activeSessID {
			_ = a.Daemon.DB.SetMeta(context.Background(), "session_native_id:"+activeSessID, nid)
		}
	}
	if err == nil && prefixHash != "" {
		_ = a.Daemon.DB.SetMeta(context.Background(), "session_prefix_hash:"+activeSessID, prefixHash)
	}
	a.Sessions.Touch(activeSessID)

	outMu.Lock()
	reply := strings.TrimSpace(out.String())
	stopped := turnStopped
	hadProgress = sawProgress
	outMu.Unlock()

	if prevCarryoverSID != "" && !hadProgress && (err != nil || stopped || ctx.Err() != nil) {
		a.mu.Lock()
		if a.pendingCarryover[key] == "" {
			a.pendingCarryover[key] = prevCarryoverSID
		}
		a.mu.Unlock()
	}

	if stopped || (err != nil && errors.Is(err, context.Canceled) && a.Sessions.StopGen(key.String()) != startStopGen) {
		if err != nil {
			return "", context.Canceled
		}
		return "Turn stopped.", nil
	}
	if err != nil {
		if refWarning != "" {
			return refWarning, fmt.Errorf("engine %s run failed: %w", sess.Engine, err)
		}
		return "", fmt.Errorf("engine %s run failed: %w", sess.Engine, err)
	}

	if reply == "" && res != nil {
		reply = strings.TrimSpace(res.Text)
	}
	if reply == "" {
		reply = fmt.Sprintf("[%s on %s completed with no text output]", sess.Engine, runtime.GOOS)
	}
	if refWarning != "" {
		reply = refWarning + "\n\n" + reply
	}

	// Handle outbound MEDIA: lines in final reply.
	cleaned, mediaPaths := telegram.ExtractOutboundAttachmentsWithHome(reply, workDir, a.cfg.HomeDir, telegram.DefaultMaxMediaBytes)
	reply = cleaned
	if len(mediaPaths) > 0 && gw != nil && gw.Client() != nil {
		for _, p := range mediaPaths {
			if _, sendErr := gw.Client().SendDocumentFile(ctx, key.ChatID, key.ThreadID, p, "", true); sendErr != nil {
				a.Daemon.Logger.Warn("outbound media send failed", "path", p, "error", sendErr.Error())
				notice := a.Daemon.Redactor.RedactString(fmt.Sprintf("[Media Warning: failed to send attachment %s: %v]", filepath.Base(p), sendErr))
				if strings.TrimSpace(reply) == "" {
					reply = notice
				} else {
					reply = reply + "\n\n" + notice
				}
			}
		}
	}

	a.appendMessage(ctx, activeSessID, "assistant", reply)
	return reply, nil
}

func (a *App) appendMessage(ctx context.Context, sessionID, role, content string) {
	a.seqMu.Lock()
	defer a.seqMu.Unlock()

	seq, ok := a.sessionSeq[sessionID]
	if !ok {
		maxSeq, err := a.Daemon.DB.MaxMessageSeq(ctx, sessionID)
		if err != nil {
			a.Daemon.Logger.Warn("max message seq warning", "session_id", sessionID, "error", err.Error())
		} else {
			seq = maxSeq
		}
	}
	seq++
	a.sessionSeq[sessionID] = seq

	if err := a.Daemon.DB.AppendMessage(ctx, &store.Message{
		SessionID: sessionID,
		Seq:       seq,
		Role:      role,
		Content:   a.Daemon.Redactor.RedactString(content),
	}); err != nil {
		a.Daemon.Logger.Warn("append message warning", "session_id", sessionID, "seq", seq, "error", err.Error())
	}
}

func normalizeEngineName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "agi" {
		return "agy"
	}
	return n
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
