package agy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lustresense/telesense/internal/driver"
)

const DriverName = "agy"

// Driver implements the native AGY (Antigravity) persistent stream-json driver,
// matching agy-tg/internal/streamcli/parser.go & session.go 1:1.
type Driver struct {
	mu           sync.Mutex
	defaultState agyParserState
}

type agyParserState struct {
	streamedSteps     map[int]bool
	seenSteps         map[int]string
	seenStepHasParams map[int]bool
}

func (s *agyParserState) reset() {
	s.streamedSteps = make(map[int]bool)
	s.seenSteps = make(map[int]string)
	s.seenStepHasParams = make(map[int]bool)
}

func (s *agyParserState) markStreamed(stepIdx int) {
	if stepIdx < 0 {
		return
	}
	if s.streamedSteps == nil {
		s.streamedSteps = make(map[int]bool)
	}
	s.streamedSteps[stepIdx] = true
}

func (s *agyParserState) wasStreamed(stepIdx int) bool {
	if stepIdx < 0 || s.streamedSteps == nil {
		return false
	}
	return s.streamedSteps[stepIdx]
}

func (s *agyParserState) clearStep(stepIdx int) {
	if stepIdx < 0 {
		return
	}
	if s.streamedSteps != nil {
		delete(s.streamedSteps, stepIdx)
	}
	if s.seenSteps != nil {
		delete(s.seenSteps, stepIdx)
	}
	if s.seenStepHasParams != nil {
		delete(s.seenStepHasParams, stepIdx)
	}
}

// New returns a new AGY driver instance.
func New() *Driver { return &Driver{} }

func (d *Driver) Name() string { return DriverName }

func (d *Driver) Capabilities() driver.Capabilities {
	return driver.Capabilities{
		Name:               DriverName,
		DisplayName:        "AGY",
		Mode:               driver.ModePersistentStream,
		BinaryName:         "agy",
		SupportsResume:     true,
		SupportsMCP:        true,
		SupportsHooks:      true,
		SupportsStreaming:  true,
		SupportsCancel:     true,
		SupportsCleanup:    true,
		SupportsUIRequests: false,
		MidTurnMode:        driver.MidTurnStdinQueue,
	}
}

// BuildArgs builds the canonical non-ACP AGY persistent stream-json CLI arguments.
// Matches agy-tg/internal/streamcli/parser.go Args(model, resumeID).
// IMPORTANT: Never pass -p in persistent stream mode.
func (d *Driver) BuildArgs(req driver.SpawnRequest) []string {
	args := []string{
		"--dangerously-skip-permissions",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
	}
	if strings.TrimSpace(req.Model) != "" {
		args = append(args, "--model", strings.TrimSpace(req.Model))
	}
	if req.Resume && strings.TrimSpace(req.SessionID) != "" {
		args = append(args, "--conversation", strings.TrimSpace(req.SessionID))
	}
	args = append(args, req.ExtraArgs...)
	return args
}

// EncodeUserMessage formats a user prompt as AGY stream-json stdin frame.
// Matches agy-tg/internal/streamcli/session.go verbatim.
func EncodeUserMessage(prompt string) ([]byte, error) {
	return driver.MarshalJSONLine(map[string]any{
		"event": "user",
		"message": map[string]any{
			"content": prompt,
		},
	})
}

func (d *Driver) Start(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (driver.SessionHandle, error) {
	bin, err := driver.ResolveBinary(req.BinaryPath, "agy")
	if err != nil {
		return nil, err
	}
	args := d.BuildArgs(req)
	var state agyParserState
	parseFn := func(line []byte) ([]driver.TurnEvent, error) {
		return parseAGYLine(line, &state)
	}
	ps, err := driver.StartProcessSession(ctx, bin, args, req, parseFn, EncodeUserMessage, nil, sink)
	if err != nil {
		return nil, err
	}
	if req.Prompt != "" {
		if err := ps.SendPrompt(ctx, req.Prompt); err != nil {
			_ = ps.Close()
			return nil, err
		}
	}
	return ps, nil
}

// IsStaleConversationErr reports whether an error or stderr tail indicates that a
// resumed AGY conversation ID no longer exists on disk or remotely.
// Matches agy-tg/internal/router/dispatcher.go isStaleConversationErr.
func IsStaleConversationErr(err error, stderrTail string) bool {
	var parts []string
	if err != nil {
		parts = append(parts, err.Error())
	}
	if strings.TrimSpace(stderrTail) != "" {
		parts = append(parts, stderrTail)
	}
	low := strings.ToLower(strings.Join(parts, " "))
	return strings.Contains(low, "not found") && strings.Contains(low, "conversation")
}

func (d *Driver) runTurnOnce(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (*driver.TurnEvent, error, string) {
	h, err := d.Start(ctx, req, sink)
	if err != nil {
		return nil, err, ""
	}
	defer h.Close()
	var waitErr error
	var stderrTail string
	if ps, ok := h.(*driver.ProcessSession); ok {
		waitErr = ps.WaitTurn(ctx)
		stderrTail = ps.ErrTail()
		if res := ps.LastResult(); res != nil {
			return res, waitErr, stderrTail
		}
	} else {
		waitErr = h.Wait(ctx)
	}
	return &driver.TurnEvent{
		Type:      driver.EventTurnResult,
		SessionID: h.SessionID(),
		Timestamp: time.Now().UTC(),
	}, waitErr, stderrTail
}

func (d *Driver) RunTurn(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (*driver.TurnEvent, error) {
	var sawProgress atomic.Bool
	wrappedSink := driver.AbsorbSinkFunc(func(evCtx context.Context, ev driver.TurnEvent) {
		switch ev.Type {
		case driver.EventTextDelta, driver.EventThinkingDelta, driver.EventToolStart, driver.EventToolEnd, driver.EventTurnStopped:
			sawProgress.Store(true)
		case driver.EventTurnResult:
			if !ev.IsError && strings.TrimSpace(ev.Text) != "" {
				sawProgress.Store(true)
			}
		}
		if sink != nil {
			sink.OnEvent(evCtx, ev)
		}
	})
	res, waitErr, stderrTail := d.runTurnOnce(ctx, req, wrappedSink)
	if req.Resume && strings.TrimSpace(req.SessionID) != "" && ctx.Err() == nil && !sawProgress.Load() {
		resErrText := ""
		if res != nil && res.IsError {
			resErrText = res.ErrorMessage
		}
		if IsStaleConversationErr(waitErr, stderrTail+" "+resErrText) {
			fresh := req
			fresh.Resume = false
			fresh.SessionID = ""
			res, waitErr, _ = d.runTurnOnce(ctx, fresh, sink)
		}
	}
	return res, waitErr
}

// Cleanup deletes an AGY conversation via `agy conversations clean <id> --yes`.
func (d *Driver) Cleanup(ctx context.Context, binaryPath, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	if !isValidConvID(sessionID) {
		return fmt.Errorf("agy cleanup: invalid session id %q", sessionID)
	}
	bin, err := driver.ResolveBinary(binaryPath, "agy")
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, "conversations", "clean", sessionID, "--yes")
	cmd.Env = driver.SanitizeEnv(os.Environ(), nil)
	driver.ConfigureProcess(cmd)
	cmd.WaitDelay = 3 * time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("agy cleanup %s: %w: %s", sessionID, err, string(out))
	}
	return nil
}

func asInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return -1
	}
}

func parseAGYUsage(obj map[string]any) *driver.Usage {
	if obj == nil {
		return nil
	}
	var u driver.Usage
	var has bool
	if v := asInt(obj["input_tokens"]); v > 0 {
		u.InputTokens = int64(v)
		has = true
	}
	if v := asInt(obj["output_tokens"]); v > 0 {
		u.OutputTokens = int64(v)
		has = true
	}
	if v := asInt(obj["cached_tokens"]); v > 0 {
		u.CachedTokens = int64(v)
		has = true
	}
	if v := asInt(obj["thinking_tokens"]); v > 0 {
		u.ThinkingTokens = int64(v)
		has = true
	}
	if v := asInt(obj["total_tokens"]); v > 0 {
		u.TotalTokens = int64(v)
		has = true
	} else if u.InputTokens > 0 || u.OutputTokens > 0 {
		u.TotalTokens = u.InputTokens + u.OutputTokens
	}
	if !has {
		return nil
	}
	return &u
}

// ParseLine parses one real NDJSON line emitted by `agy --output-format stream-json`,
// matching agy-tg/internal/streamcli/parser.go 1:1.
func (d *Driver) ParseLine(line []byte) ([]driver.TurnEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return parseAGYLine(line, &d.defaultState)
}

func parseAGYLine(line []byte, state *agyParserState) ([]driver.TurnEvent, error) {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		return nil, nil
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		// Ignore non-JSON stdout noise cleanly (matches agy-tg/internal/streamcli/parser.go).
		return nil, nil
	}

	now := time.Now().UTC()
	raw := string(line)
	eventType, _ := root["event"].(string)
	topConvID, _ := root["conversation_id"].(string)

	switch eventType {
	case "init":
		state.reset()
		if topConvID == "" {
			if initObj, ok := root["init"].(map[string]any); ok {
				topConvID, _ = initObj["conversation_id"].(string)
			}
		}
		return []driver.TurnEvent{{
			Type:      driver.EventSessionInit,
			SessionID: strings.TrimSpace(topConvID),
			Timestamp: now,
			Raw:       raw,
		}}, nil

	case "step_update":
		su, _ := root["step_update"].(map[string]any)
		if su == nil {
			return []driver.TurnEvent{{Type: driver.EventRaw, SessionID: strings.TrimSpace(topConvID), Timestamp: now, Raw: raw}}, nil
		}
		convID, _ := su["conversation_id"].(string)
		if convID == "" {
			convID = topConvID
		}
		convID = strings.TrimSpace(convID)
		stepType, _ := su["step_type"].(string)
		stateRaw, _ := su["state"].(string)
		stateUpper := strings.ToUpper(strings.TrimSpace(stateRaw))
		stepIdx := asInt(su["step_index"])
		callID := ""
		if stepIdx >= 0 {
			callID = fmt.Sprintf("step-%d", stepIdx)
		}
		durSec, _ := su["duration_seconds"].(float64)
		var durationMS int64
		if durSec > 0 {
			durationMS = int64(durSec * 1000)
		}
		var usage *driver.Usage
		if usageObj, ok := su["usage"].(map[string]any); ok {
			if tt := asInt(usageObj["thinking_tokens"]); tt > 0 {
				usage = &driver.Usage{ThinkingTokens: int64(tt)}
			}
		}

		// Explicit reasoning/thinking updates emitted directly on step_update.
		if td, _ := su["thinking_delta"].(string); td != "" {
			return []driver.TurnEvent{{
				Type:       driver.EventThinkingDelta,
				SessionID:  convID,
				Text:       td,
				Usage:      usage,
				DurationMS: durationMS,
				Timestamp:  now,
				Raw:        raw,
			}}, nil
		}
		if th, _ := su["thinking"].(string); strings.TrimSpace(th) != "" {
			return []driver.TurnEvent{{
				Type:       driver.EventThinkingDelta,
				SessionID:  convID,
				Text:       strings.TrimSpace(th),
				Usage:      usage,
				DurationMS: durationMS,
				Timestamp:  now,
				Raw:        raw,
			}}, nil
		}

		switch stepType {
		case "thinking", "thought", "agent_thought":
			txt, _ := su["text"].(string)
			if txt == "" {
				txt, _ = su["text_delta"].(string)
			}
			if strings.TrimSpace(txt) != "" {
				return []driver.TurnEvent{{
					Type:       driver.EventThinkingDelta,
					SessionID:  convID,
					Text:       txt,
					Usage:      usage,
					DurationMS: durationMS,
					Timestamp:  now,
					Raw:        raw,
				}}, nil
			}
			return nil, nil

		case "agent_response":
			delta, _ := su["text_delta"].(string)
			if delta != "" {
				state.markStreamed(stepIdx)
				return []driver.TurnEvent{{
					Type:       driver.EventTextDelta,
					SessionID:  convID,
					Text:       delta,
					Usage:      usage,
					DurationMS: durationMS,
					Timestamp:  now,
					Raw:        raw,
				}}, nil
			}
			txt, _ := su["text"].(string)
			if stateUpper == "DONE" {
				alreadyStreamed := state.wasStreamed(stepIdx)
				state.clearStep(stepIdx)
				var events []driver.TurnEvent
				if usage != nil && usage.ThinkingTokens > 0 {
					var thinkText string
					if clean := lookupTranscriptThinking(convID, stepIdx); clean != "" {
						thinkText = "💭 " + clean
					} else if durSec > 0 {
						thinkText = fmt.Sprintf("💭 Berpikir (%.1fs, %d tok)", durSec, usage.ThinkingTokens)
					} else {
						thinkText = fmt.Sprintf("💭 Berpikir (%d tok)", usage.ThinkingTokens)
					}
					events = append(events, driver.TurnEvent{
						Type:       driver.EventThinkingDelta,
						SessionID:  convID,
						Text:       thinkText,
						Usage:      usage,
						DurationMS: durationMS,
						Timestamp:  now,
						Raw:        raw,
					})
				}
				if txt != "" && !alreadyStreamed {
					events = append(events, driver.TurnEvent{
						Type:       driver.EventTextDelta,
						SessionID:  convID,
						Text:       txt,
						Usage:      usage,
						DurationMS: durationMS,
						Timestamp:  now,
						Raw:        raw,
					})
					return events, nil
				}
				if len(events) > 0 {
					return events, nil
				}
				return []driver.TurnEvent{{
					Type:       driver.EventRaw,
					SessionID:  convID,
					Usage:      usage,
					DurationMS: durationMS,
					Timestamp:  now,
					Raw:        raw,
				}}, nil
			}
			if txt != "" {
				state.markStreamed(stepIdx)
				return []driver.TurnEvent{{
					Type:       driver.EventTextDelta,
					SessionID:  convID,
					Text:       txt,
					Usage:      usage,
					DurationMS: durationMS,
					Timestamp:  now,
					Raw:        raw,
				}}, nil
			}
			return nil, nil

		case "tool", "subagent":
			isErr := stateUpper == "ERROR" || stateUpper == "FAILED" || stateUpper == "CANCELED" || stateUpper == "CANCELLED"
			isDone := stateUpper == "DONE"
			isActive := stateUpper == "ACTIVE" || stateUpper == "RUNNING" || stateUpper == "PENDING"
			if !isActive && !isErr && !isDone {
				return nil, nil
			}

			toolInfo, _ := su["tool_info"].(map[string]any)
			rawName, _ := su["tool_name"].(string)
			if rawName == "" && toolInfo != nil {
				rawName, _ = toolInfo["name"].(string)
			}
			if rawName == "" {
				if stepType == "subagent" {
					rawName = "subagent"
				} else {
					rawName = "tool"
				}
			}

			var params map[string]any
			if toolInfo != nil {
				params, _ = toolInfo["parameters"].(map[string]any)
			}
			errMsg := ""
			if toolInfo != nil {
				if s, ok := toolInfo["error"].(string); ok {
					errMsg = strings.TrimSpace(s)
				}
			}
			if errMsg == "" {
				if s, ok := su["error"].(string); ok {
					errMsg = strings.TrimSpace(s)
				}
			}

			if isErr || isDone {
				state.clearStep(stepIdx)
				return []driver.TurnEvent{{
					Type:         driver.EventToolEnd,
					SessionID:    convID,
					ToolName:     rawName,
					ToolCallID:   callID,
					ToolInput:    params,
					IsError:      isErr,
					ErrorMessage: errMsg,
					Usage:        usage,
					DurationMS:   durationMS,
					Timestamp:    now,
					Raw:          raw,
				}}, nil
			}
			if stepIdx >= 0 {
				if state.seenSteps == nil {
					state.seenSteps = make(map[int]string)
				}
				if state.seenStepHasParams == nil {
					state.seenStepHasParams = make(map[int]bool)
				}
				hasParams := len(params) > 0
				if prev, ok := state.seenSteps[stepIdx]; ok && (prev == "ACTIVE" || prev == "RUNNING" || prev == "PENDING") {
					// If the earlier PENDING event arrived without parameters and this
					// RUNNING/ACTIVE update now carries file/command parameters, let it through.
					if state.seenStepHasParams[stepIdx] || !hasParams {
						return nil, nil
					}
				}
				state.seenSteps[stepIdx] = stateUpper
				if hasParams {
					state.seenStepHasParams[stepIdx] = true
				}
			}
			return []driver.TurnEvent{{
				Type:       driver.EventToolStart,
				SessionID:  convID,
				ToolName:   rawName,
				ToolCallID: callID,
				ToolInput:  params,
				Usage:      usage,
				DurationMS: durationMS,
				Timestamp:  now,
				Raw:        raw,
			}}, nil

		default:
			return nil, nil
		}

	case "result":
		state.reset()
		resObj, _ := root["result"].(map[string]any)
		convID := topConvID
		var status, response, errStr string
		var durationMS int64
		var usage *driver.Usage
		if resObj != nil {
			if cid, ok := resObj["conversation_id"].(string); ok && cid != "" {
				convID = cid
			}
			status, _ = resObj["status"].(string)
			response, _ = resObj["response"].(string)
			errStr, _ = resObj["error"].(string)
			if durSec, ok := resObj["duration_seconds"].(float64); ok && durSec > 0 {
				durationMS = int64(durSec * 1000)
			}
			if usageObj, ok := resObj["usage"].(map[string]any); ok {
				usage = parseAGYUsage(usageObj)
			}
		}
		if durationMS == 0 {
			if durSec, ok := root["duration_seconds"].(float64); ok && durSec > 0 {
				durationMS = int64(durSec * 1000)
			}
		}
		if usage == nil {
			if usageObj, ok := root["usage"].(map[string]any); ok {
				usage = parseAGYUsage(usageObj)
			}
		}
		statusUpper := strings.ToUpper(strings.TrimSpace(status))
		if statusUpper == "CANCELED" || statusUpper == "CANCELLED" {
			return []driver.TurnEvent{{
				Type:         driver.EventTurnStopped,
				SessionID:    strings.TrimSpace(convID),
				Text:         response,
				IsError:      false,
				ErrorMessage: strings.TrimSpace(errStr),
				Usage:        usage,
				DurationMS:   durationMS,
				Timestamp:    now,
				Raw:          raw,
			}}, nil
		}
		isErr := statusUpper == "ERROR" || statusUpper == "FAILED" || strings.TrimSpace(errStr) != ""
		return []driver.TurnEvent{{
			Type:         driver.EventTurnResult,
			SessionID:    strings.TrimSpace(convID),
			Text:         response,
			IsError:      isErr,
			ErrorMessage: strings.TrimSpace(errStr),
			Usage:        usage,
			DurationMS:   durationMS,
			Timestamp:    now,
			Raw:          raw,
		}}, nil

	default:
		return []driver.TurnEvent{{
			Type:      driver.EventRaw,
			SessionID: strings.TrimSpace(topConvID),
			Timestamp: now,
			Raw:       raw,
		}}, nil
	}
}
