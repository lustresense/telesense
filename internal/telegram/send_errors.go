package telegram

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sentinel errors returned by the Telegram Bot API client and gateway.
var (
	// ErrConflict409 indicates another getUpdates long-poll session is active for the same bot token.
	ErrConflict409 = errors.New("telegram: 409 conflict: terminated by other getUpdates request")
	// ErrForbidden indicates the bot was blocked, kicked, or lacks permission.
	ErrForbidden = errors.New("telegram: 403 forbidden")
	// ErrMessageNotModified indicates editMessageText did not change message content.
	ErrMessageNotModified = errors.New("telegram: message is not modified")
	// ErrMessageTooLong indicates text exceeds Telegram's 4096 UTF-16 code unit limit.
	ErrMessageTooLong = errors.New("telegram: message is too long")
	// ErrUnauthorized indicates the bot token is invalid or revoked.
	ErrUnauthorized = errors.New("telegram: 401 unauthorized")
	// ErrDraftUnsupported indicates the server does not support Bot API 9.5 sendMessageDraft.
	ErrDraftUnsupported = errors.New("telegram: sendMessageDraft unsupported")
)

// APIError represents an error returned by the Telegram Bot API.
type APIError struct {
	Method      string
	StatusCode  int
	ErrorCode   int
	Description string
	RetryAfter  int
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	code := e.ErrorCode
	if code == 0 {
		code = e.StatusCode
	}
	if e.RetryAfter > 0 {
		return fmt.Sprintf("telegram: %s failed (code=%d, retry_after=%ds): %s", e.Method, code, e.RetryAfter, e.Description)
	}
	return fmt.Sprintf("telegram: %s failed (code=%d): %s", e.Method, code, e.Description)
}

// Unwrap maps well-known HTTP/Telegram API codes to sentinel errors.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	code := e.ErrorCode
	if code == 0 {
		code = e.StatusCode
	}
	desc := strings.ToLower(e.Description)
	switch code {
	case 401:
		return ErrUnauthorized
	case 403:
		return ErrForbidden
	case 409:
		return ErrConflict409
	case 400:
		if strings.Contains(desc, "message is not modified") {
			return ErrMessageNotModified
		}
		if strings.Contains(desc, "message is too long") {
			return ErrMessageTooLong
		}
	}
	if e.Method == "sendMessageDraft" && (code == 404 || (code == 400 && strings.Contains(desc, "method"))) {
		return ErrDraftUnsupported
	}
	return nil
}

// FloodError is returned when Telegram enforces a RetryAfter exceeding the inline wait cap.
type FloodError struct {
	PeerKey    string
	RetryAfter time.Duration
	Method     string
	Cause      error
}

// Error implements the error interface.
func (e *FloodError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Method != "" {
		return fmt.Sprintf("telegram: flood control on %s for %s: retry after %s", e.Method, e.PeerKey, e.RetryAfter)
	}
	return fmt.Sprintf("telegram: flood control for %s: retry after %s", e.PeerKey, e.RetryAfter)
}

// Unwrap returns the underlying cause if any.
func (e *FloodError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// IsConflict409 reports whether err represents a Telegram 409 Conflict error.
func IsConflict409(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrConflict409) {
		return true
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode == 409 || apiErr.StatusCode == 409
	}
	return false
}

// RetryAfterDuration extracts a positive retry_after duration from err if present.
func RetryAfterDuration(err error) (time.Duration, bool) {
	if err == nil {
		return 0, false
	}
	var floodErr *FloodError
	if errors.As(err, &floodErr) && floodErr.RetryAfter > 0 {
		return floodErr.RetryAfter, true
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.RetryAfter > 0 {
		return time.Duration(apiErr.RetryAfter) * time.Second, true
	}
	return 0, false
}

// IsParseEntityError reports whether err is a Telegram formatting/entity parsing error.
func IsParseEntityError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	desc := strings.ToLower(apiErr.Description)
	return strings.Contains(desc, "can't parse entities") ||
		strings.Contains(desc, "cannot parse entities") ||
		strings.Contains(desc, "parse error") ||
		strings.Contains(desc, "unsupported start tag") ||
		strings.Contains(desc, "can't find end tag") ||
		strings.Contains(desc, "entity")
}

// IsMessageNotModified reports whether err indicates an edit made no changes.
func IsMessageNotModified(err error) bool {
	return errors.Is(err, ErrMessageNotModified)
}

// IsDraftUnsupported reports whether sendMessageDraft is unavailable on the endpoint.
func IsDraftUnsupported(err error) bool {
	if errors.Is(err, ErrDraftUnsupported) {
		return true
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	if apiErr.Method != "sendMessageDraft" {
		return false
	}
	code := apiErr.ErrorCode
	if code == 0 {
		code = apiErr.StatusCode
	}
	desc := strings.ToLower(apiErr.Description)
	return code == 404 || (code == 400 && (strings.Contains(desc, "not found") || strings.Contains(desc, "unknown method") || strings.Contains(desc, "unsupported")))
}

// IsDeadTopicError reports whether err indicates a forum topic/thread was deleted or closed.
func IsDeadTopicError(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	desc := strings.ToLower(apiErr.Description)
	return strings.Contains(desc, "message thread not found") ||
		strings.Contains(desc, "topic_deleted") ||
		strings.Contains(desc, "topic deleted") ||
		strings.Contains(desc, "topic_closed") ||
		strings.Contains(desc, "topic closed") ||
		strings.Contains(desc, "thread not found")
}
