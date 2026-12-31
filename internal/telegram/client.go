package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	reClientBotToken    = regexp.MustCompile(`/bot\d{6,}:[A-Za-z0-9_-]{20,}`)
	reClientBotTokenEnc = regexp.MustCompile(`(?i)/bot\d{6,}%3A[A-Za-z0-9_-]{20,}`)
	reSafeFileExt       = regexp.MustCompile(`^\.[A-Za-z0-9]{1,10}$`)
)

const (
	// DefaultBaseURL is the production Telegram Bot API endpoint.
	DefaultBaseURL = "https://api.telegram.org"
	// DefaultHTTPTimeout is the default client timeout for non-long-poll calls.
	DefaultHTTPTimeout = 30 * time.Second
	// DefaultUploadTimeout is the default timeout for streaming file uploads and downloads.
	DefaultUploadTimeout = 3 * time.Minute
	// DefaultPollTimeoutSeconds is the default getUpdates long-poll timeout.
	DefaultPollTimeoutSeconds = 25
)

// seedTelegramIPv4 mirrors Hermes's TelegramFallbackTransport seed IPs for
// networks where api.telegram.org IPv6 is blackholed or local DNS flaps.
var seedTelegramIPv4 = []string{"149.154.167.220", "149.154.166.110"}

func newTelegramTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return dialer.DialContext(ctx, network, addr)
			}
			// Always prefer IPv4 first with a short per-attempt timeout so
			// blackholed routes fail over quickly to seed IPv4 endpoints.
			dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			conn, err := dialer.DialContext(dctx, "tcp4", addr)
			cancel()
			if err == nil {
				return conn, nil
			}
			if strings.EqualFold(host, "api.telegram.org") {
				for _, ip := range seedTelegramIPv4 {
					sctx, scancel := context.WithTimeout(ctx, 4*time.Second)
					conn, err := dialer.DialContext(sctx, "tcp4", net.JoinHostPort(ip, port))
					scancel()
					if err == nil {
						return conn, nil
					}
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
}

// Client is a pure-Go stdlib net/http Telegram Bot API client.
type Client struct {
	token        string
	baseURL      string
	httpClient   *http.Client
	pollClient   *http.Client
	uploadClient *http.Client
	forumMu      sync.RWMutex
	forumChats   map[int64]bool
}

// MarkForumChat records whether a Telegram chat is a forum supergroup so
// chat actions like "typing" target the General topic (thread_id=1) instead of
// appearing on the outer supergroup header.
func (c *Client) MarkForumChat(chatID int64, isForum bool) {
	if c == nil || chatID == 0 || !isForum {
		return
	}
	c.forumMu.Lock()
	if c.forumChats == nil {
		c.forumChats = make(map[int64]bool)
	}
	c.forumChats[chatID] = true
	c.forumMu.Unlock()
}

// IsForumChat reports whether chatID has been observed as a Telegram forum chat.
func (c *Client) IsForumChat(chatID int64) bool {
	if c == nil || chatID == 0 {
		return false
	}
	c.forumMu.RLock()
	ok := c.forumChats[chatID]
	c.forumMu.RUnlock()
	return ok
}

// ClientOption configures a Client.
type ClientOption func(*Client)

// WithBaseURL overrides the Telegram Bot API base URL (e.g., for httptest.Server).
func WithBaseURL(rawURL string) ClientOption {
	return func(c *Client) {
		c.baseURL = strings.TrimRight(rawURL, "/")
	}
}

// WithHTTPClient overrides the underlying HTTP client.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
			pollHC := *hc
			if pollHC.Timeout > 0 && pollHC.Timeout < 60*time.Second {
				pollHC.Timeout = 60 * time.Second
			}
			c.pollClient = &pollHC
			uploadHC := *hc
			if uploadHC.Timeout > 0 && uploadHC.Timeout < DefaultUploadTimeout {
				uploadHC.Timeout = DefaultUploadTimeout
			}
			c.uploadClient = &uploadHC
		}
	}
}

// NewClient constructs a Telegram Bot API client for the given bot token.
func NewClient(token string, opts ...ClientOption) *Client {
	tr := newTelegramTransport()
	c := &Client{
		token:   strings.TrimSpace(token),
		baseURL: DefaultBaseURL,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   DefaultHTTPTimeout,
		},
		pollClient: &http.Client{
			Transport: tr,
			Timeout:   60 * time.Second,
		},
		uploadClient: &http.Client{
			Transport: tr,
			Timeout:   DefaultUploadTimeout,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// CloseIdleConnections drops pooled keep-alive sockets (useful after laptop sleep/network switch).
func (c *Client) CloseIdleConnections() {
	if c == nil {
		return
	}
	if c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
	if c.pollClient != nil {
		c.pollClient.CloseIdleConnections()
	}
	if c.uploadClient != nil {
		c.uploadClient.CloseIdleConnections()
	}
}

// BaseURL returns the configured API base URL.
func (c *Client) BaseURL() string {
	return c.baseURL
}

func (c *Client) scrubString(s string) string {
	if s == "" {
		return ""
	}
	out := s
	if c != nil && c.token != "" {
		out = strings.ReplaceAll(out, c.token, "[BOT_TOKEN]")
		if q := url.QueryEscape(c.token); q != c.token {
			out = strings.ReplaceAll(out, q, "[BOT_TOKEN]")
		}
		if p := url.PathEscape(c.token); p != c.token {
			out = strings.ReplaceAll(out, p, "[BOT_TOKEN]")
		}
	}
	out = reClientBotToken.ReplaceAllString(out, "/bot[REDACTED_TOKEN]")
	out = reClientBotTokenEnc.ReplaceAllString(out, "/bot[REDACTED_TOKEN]")
	return out
}

func (c *Client) scrub(err error) error {
	if err == nil {
		return nil
	}
	orig := err.Error()
	msg := c.scrubString(orig)
	if msg == orig {
		return err
	}
	return errors.New(msg)
}

func (c *Client) endpoint(method string) string {
	return fmt.Sprintf("%s/bot%s/%s", c.baseURL, c.token, method)
}

type apiEnvelope struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result,omitempty"`
	ErrorCode   int             `json:"error_code,omitempty"`
	Description string          `json:"description,omitempty"`
	Parameters  *struct {
		RetryAfter int `json:"retry_after,omitempty"`
	} `json:"parameters,omitempty"`
}

func isThreadNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		code := apiErr.ErrorCode
		if code == 0 {
			code = apiErr.StatusCode
		}
		return code == 400 && strings.Contains(strings.ToLower(apiErr.Description), "message thread not found")
	}
	return false
}

func sleepRetryCtx(ctx context.Context, d time.Duration) error {
	return sleepWithContext(ctx, d)
}

func (c *Client) doJSON(ctx context.Context, hc *http.Client, method string, payload any, out any) error {
	retryTransient := method != "getUpdates" && method != "sendChatAction" && method != "setMyCommands"
	return c.doJSONWithOpts(ctx, hc, method, payload, out, retryTransient)
}

func (c *Client) doJSONWithOpts(ctx context.Context, hc *http.Client, method string, payload any, out any, retryTransient bool) error {
	var rawReq []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("telegram: marshal %s: %w", method, err)
		}
		rawReq = b
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		var body io.Reader
		if rawReq != nil {
			body = bytes.NewReader(rawReq)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(method), body)
		if err != nil {
			return fmt.Errorf("telegram: build request %s: %w", method, c.scrub(err))
		}
		if rawReq != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json")

		resp, err := hc.Do(req)
		if err != nil {
			scrubbed := c.scrub(err)
			if retryTransient && attempt < 2 && ctx.Err() == nil {
				backoff := 500 * time.Millisecond
				if attempt == 1 {
					backoff = 1500 * time.Millisecond
				}
				if sleepRetryCtx(ctx, backoff) == nil {
					lastErr = scrubbed
					continue
				}
			}
			return fmt.Errorf("telegram: call %s: %w", method, scrubbed)
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			scrubbed := c.scrub(readErr)
			if retryTransient && attempt < 2 && ctx.Err() == nil {
				backoff := 500 * time.Millisecond
				if attempt == 1 {
					backoff = 1500 * time.Millisecond
				}
				if sleepRetryCtx(ctx, backoff) == nil {
					lastErr = scrubbed
					continue
				}
			}
			return fmt.Errorf("telegram: read %s response: %w", method, scrubbed)
		}

		var env apiEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			if retryTransient && resp.StatusCode >= 500 && attempt < 2 && ctx.Err() == nil {
				backoff := 500 * time.Millisecond
				if attempt == 1 {
					backoff = 1500 * time.Millisecond
				}
				if sleepRetryCtx(ctx, backoff) == nil {
					lastErr = err
					continue
				}
			}
			if resp.StatusCode >= 400 {
				return &APIError{
					Method:      method,
					StatusCode:  resp.StatusCode,
					ErrorCode:   resp.StatusCode,
					Description: c.scrubString(strings.TrimSpace(string(raw))),
				}
			}
			return fmt.Errorf("telegram: decode %s envelope: %w", method, c.scrub(err))
		}

		if !env.OK || resp.StatusCode >= 400 {
			apiErr := &APIError{
				Method:      method,
				StatusCode:  resp.StatusCode,
				ErrorCode:   env.ErrorCode,
				Description: c.scrubString(env.Description),
			}
			if apiErr.ErrorCode == 0 {
				apiErr.ErrorCode = resp.StatusCode
			}
			if env.Parameters != nil && env.Parameters.RetryAfter > 0 {
				apiErr.RetryAfter = env.Parameters.RetryAfter
			}
			if retryTransient && apiErr.ErrorCode == 429 && apiErr.RetryAfter > 0 {
				wait := time.Duration(apiErr.RetryAfter) * time.Second
				if wait > 15*time.Second {
					return &FloodError{
						PeerKey:    method,
						RetryAfter: wait,
						Method:     method,
						Cause:      apiErr,
					}
				}
				if attempt < 2 {
					if err := sleepRetryCtx(ctx, wait); err != nil {
						return err
					}
					lastErr = apiErr
					continue
				}
			}
			if retryTransient && (resp.StatusCode >= 500 || apiErr.ErrorCode >= 500) && attempt < 2 && ctx.Err() == nil {
				backoff := 500 * time.Millisecond
				if attempt == 1 {
					backoff = 1500 * time.Millisecond
				}
				if sleepRetryCtx(ctx, backoff) == nil {
					lastErr = apiErr
					continue
				}
			}
			return apiErr
		}

		if out != nil && len(env.Result) > 0 && string(env.Result) != "null" {
			if err := json.Unmarshal(env.Result, out); err != nil {
				return fmt.Errorf("telegram: decode %s result: %w", method, err)
			}
		}
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("telegram: %s failed after retries", method)
}

// --- Bot API core types ---

// User represents a Telegram user or bot.
type User struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name,omitempty"`
	Username  string `json:"username,omitempty"`
}

// Chat represents a Telegram chat.
type Chat struct {
	ID       int64  `json:"id"`
	Type     string `json:"type"`
	Title    string `json:"title,omitempty"`
	Username string `json:"username,omitempty"`
	IsForum  bool   `json:"is_forum,omitempty"`
}

// Document represents a general file attached to a message.
type Document struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id,omitempty"`
	FileName     string `json:"file_name,omitempty"`
	MimeType     string `json:"mime_type,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
}

// PhotoSize represents one size of a photo.
type PhotoSize struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id,omitempty"`
	Width        int    `json:"width,omitempty"`
	Height       int    `json:"height,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
}

// Voice represents a voice note.
type Voice struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id,omitempty"`
	Duration     int    `json:"duration,omitempty"`
	MimeType     string `json:"mime_type,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
}

// Audio represents an audio file.
type Audio struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id,omitempty"`
	Duration     int    `json:"duration,omitempty"`
	FileName     string `json:"file_name,omitempty"`
	MimeType     string `json:"mime_type,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
}

// MediaFile represents a video, animation, or video note attachment.
type MediaFile struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id,omitempty"`
	FileName     string `json:"file_name,omitempty"`
	MimeType     string `json:"mime_type,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
}

// ForumTopicEvent carries Telegram forum topic creation or rename metadata.
type ForumTopicEvent struct {
	Name string `json:"name,omitempty"`
}

// Message represents a Telegram message (text, media, forum topic, reply).
type Message struct {
	MessageID         int64            `json:"message_id"`
	MessageThreadID   int64            `json:"message_thread_id,omitempty"`
	MediaGroupID      string           `json:"media_group_id,omitempty"`
	From              *User            `json:"from,omitempty"`
	SenderChat        *Chat            `json:"sender_chat,omitempty"`
	Chat              Chat             `json:"chat"`
	Date              int64            `json:"date,omitempty"`
	ForwardOrigin     json.RawMessage  `json:"forward_origin,omitempty"`
	ForwardDate       int64            `json:"forward_date,omitempty"`
	Text              string           `json:"text,omitempty"`
	Caption           string           `json:"caption,omitempty"`
	Document          *Document        `json:"document,omitempty"`
	Photo             []PhotoSize      `json:"photo,omitempty"`
	Video             *MediaFile       `json:"video,omitempty"`
	Audio             *Audio           `json:"audio,omitempty"`
	Voice             *Voice           `json:"voice,omitempty"`
	Animation         *MediaFile       `json:"animation,omitempty"`
	VideoNote         *MediaFile       `json:"video_note,omitempty"`
	ReplyToMessage    *Message         `json:"reply_to_message,omitempty"`
	ForumTopicCreated *ForumTopicEvent `json:"forum_topic_created,omitempty"`
	ForumTopicEdited  *ForumTopicEvent `json:"forum_topic_edited,omitempty"`
	IsTopicMessage    bool             `json:"is_topic_message,omitempty"`
	ExtraMedia        []InboundMedia   `json:"-"`
	ExtraMessageIDs   []int64          `json:"-"`
}

// HasMedia reports whether the message carries any supported attachment type.
func (m *Message) HasMedia() bool {
	if m == nil {
		return false
	}
	return len(m.ExtraMedia) > 0 ||
		m.Document != nil ||
		len(m.Photo) > 0 ||
		m.Video != nil ||
		m.Audio != nil ||
		m.Voice != nil ||
		m.Animation != nil ||
		m.VideoNote != nil
}

// TopicTitle extracts the Telegram forum topic name from service events or reply headers.
func (m *Message) TopicTitle() string {
	if m == nil {
		return ""
	}
	if m.ForumTopicEdited != nil && m.ForumTopicEdited.Name != "" {
		return m.ForumTopicEdited.Name
	}
	if m.ForumTopicCreated != nil && m.ForumTopicCreated.Name != "" {
		return m.ForumTopicCreated.Name
	}
	if m.ReplyToMessage != nil {
		if m.ReplyToMessage.ForumTopicEdited != nil && m.ReplyToMessage.ForumTopicEdited.Name != "" {
			return m.ReplyToMessage.ForumTopicEdited.Name
		}
		if m.ReplyToMessage.ForumTopicCreated != nil && m.ReplyToMessage.ForumTopicCreated.Name != "" {
			return m.ReplyToMessage.ForumTopicCreated.Name
		}
	}
	return ""
}

// HasExplicitReply reports whether the message explicitly replies to another message,
// ignoring Telegram's synthetic forum-topic root reply (ReplyToMessage.MessageID == MessageThreadID).
func (m *Message) HasExplicitReply() bool {
	if m == nil || m.ReplyToMessage == nil {
		return false
	}
	if m.MessageThreadID > 0 && m.ReplyToMessage.MessageID == m.MessageThreadID {
		return false
	}
	return true
}

// CallbackQuery represents an incoming callback query from an inline keyboard button.
type CallbackQuery struct {
	ID      string   `json:"id"`
	From    User     `json:"from"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data,omitempty"`
}

// Update represents an incoming Telegram update.
type Update struct {
	UpdateID      int64          `json:"update_id"`
	Message       *Message       `json:"message,omitempty"`
	EditedMessage *Message       `json:"edited_message,omitempty"`
	CallbackQuery *CallbackQuery `json:"callback_query,omitempty"`
}

// InlineKeyboardButton represents one button of an inline keyboard.
type InlineKeyboardButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
	URL          string `json:"url,omitempty"`
}

// InlineKeyboardMarkup represents an inline keyboard attached to a message.
type InlineKeyboardMarkup struct {
	InlineKeyboard [][]InlineKeyboardButton `json:"inline_keyboard"`
}

// EmptyInlineMarkup returns an inline keyboard markup with an empty row slice
// so Telegram removes previously attached buttons from a message.
func EmptyInlineMarkup() *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{},
	}
}

// BotCommand represents a bot command registered via setMyCommands.
type BotCommand struct {
	Command     string `json:"command"`
	Description string `json:"description"`
}

// GetUpdatesRequest configures a getUpdates long-poll call.
type GetUpdatesRequest struct {
	Offset         int64    `json:"offset,omitempty"`
	Limit          int      `json:"limit,omitempty"`
	Timeout        int      `json:"timeout,omitempty"`
	AllowedUpdates []string `json:"allowed_updates,omitempty"`
}

// SendMessageRequest configures a sendMessage call.
type SendMessageRequest struct {
	ChatID              int64                 `json:"chat_id"`
	MessageThreadID     int64                 `json:"message_thread_id,omitempty"`
	Text                string                `json:"text"`
	ParseMode           string                `json:"parse_mode,omitempty"`
	DisableNotification bool                  `json:"disable_notification,omitempty"`
	ReplyToMessageID    int64                 `json:"reply_to_message_id,omitempty"`
	ReplyMarkup         *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

// EditMessageTextRequest configures an editMessageText call.
type EditMessageTextRequest struct {
	ChatID      int64                 `json:"chat_id"`
	MessageID   int64                 `json:"message_id"`
	Text        string                `json:"text"`
	ParseMode   string                `json:"parse_mode,omitempty"`
	ReplyMarkup *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

// SendMessageDraftRequest configures a Bot API 9.5 sendMessageDraft call.
type SendMessageDraftRequest struct {
	ChatID          int64  `json:"chat_id"`
	MessageThreadID int64  `json:"message_thread_id,omitempty"`
	DraftID         int64  `json:"draft_id,omitempty"`
	Text            string `json:"text"`
	ParseMode       string `json:"parse_mode,omitempty"`
}

// SendDocumentRequest configures a multipart sendDocument upload.
type SendDocumentRequest struct {
	ChatID           int64
	MessageThreadID  int64
	Filename         string
	Content          []byte
	Caption          string
	ParseMode        string
	ReplyToMessageID int64
}

// AnswerCallbackQueryRequest configures an answerCallbackQuery call.
type AnswerCallbackQueryRequest struct {
	CallbackQueryID string `json:"callback_query_id"`
	Text            string `json:"text,omitempty"`
	ShowAlert       bool   `json:"show_alert,omitempty"`
}

// File represents metadata returned by getFile.
type File struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
	FilePath     string `json:"file_path,omitempty"`
}

// --- Bot API methods ---

// GetMe returns basic information about the bot.
func (c *Client) GetMe(ctx context.Context) (*User, error) {
	var u User
	if err := c.doJSON(ctx, c.httpClient, "getMe", nil, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// GetUpdates retrieves incoming updates via long polling.
// Returns ErrConflict409 (wrapped *APIError) if another session is polling the same token.
func (c *Client) GetUpdates(ctx context.Context, req GetUpdatesRequest) ([]Update, error) {
	if req.Timeout <= 0 {
		req.Timeout = DefaultPollTimeoutSeconds
	}
	var updates []Update
	if err := c.doJSONWithOpts(ctx, c.pollClient, "getUpdates", req, &updates, false); err != nil {
		return nil, err
	}
	return updates, nil
}

// SendMessage sends a text message and returns the created Message.
// Retries once without message_thread_id if Telegram reports 400 message thread not found.
func (c *Client) SendMessage(ctx context.Context, req SendMessageRequest) (*Message, error) {
	var msg Message
	err := c.doJSON(ctx, c.httpClient, "sendMessage", req, &msg)
	if err != nil && req.MessageThreadID > 0 && isThreadNotFoundErr(err) {
		log.Printf("telegram sendMessage thread_id=%d not found for chat=%d; retrying without thread_id", req.MessageThreadID, req.ChatID)
		retryReq := req
		retryReq.MessageThreadID = 0
		err2 := c.doJSON(ctx, c.httpClient, "sendMessage", retryReq, &msg)
		if err2 != nil {
			return nil, err2
		}
		return &msg, nil
	}
	if err != nil {
		return nil, err
	}
	return &msg, nil
}

// EditMessageText edits an existing text message.
func (c *Client) EditMessageText(ctx context.Context, req EditMessageTextRequest) (*Message, error) {
	var msg Message
	if err := c.doJSON(ctx, c.httpClient, "editMessageText", req, &msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

// EditMessageRaw updates message text with explicit parse_mode and optional reply_markup.
func (c *Client) EditMessageRaw(ctx context.Context, chatID, messageID int64, text, parseMode string, replyMarkup any) (*Message, error) {
	body := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
		"text":       text,
	}
	if parseMode != "" {
		body["parse_mode"] = parseMode
	}
	if replyMarkup != nil {
		body["reply_markup"] = replyMarkup
	}
	var msg Message
	err := c.doJSON(ctx, c.httpClient, "editMessageText", body, &msg)
	if err != nil && IsMessageNotModified(err) {
		return &Message{MessageID: messageID, Chat: Chat{ID: chatID}, Text: text}, nil
	}
	if err != nil {
		return nil, err
	}
	return &msg, nil
}

// EditMessageCaption updates the caption and optional reply_markup on a media message.
func (c *Client) EditMessageCaption(ctx context.Context, chatID, messageID int64, caption, parseMode string, replyMarkup any) (*Message, error) {
	body := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
		"caption":    caption,
	}
	if parseMode != "" {
		body["parse_mode"] = parseMode
	}
	if replyMarkup != nil {
		body["reply_markup"] = replyMarkup
	}
	var msg Message
	err := c.doJSON(ctx, c.httpClient, "editMessageCaption", body, &msg)
	if err != nil && IsMessageNotModified(err) {
		return &Message{MessageID: messageID, Chat: Chat{ID: chatID}, Caption: caption}, nil
	}
	if err != nil {
		return nil, err
	}
	return &msg, nil
}

// EditMessageReplyMarkup updates only the inline keyboard markup of an existing message.
func (c *Client) EditMessageReplyMarkup(ctx context.Context, chatID, messageID int64, replyMarkup any) (*Message, error) {
	body := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
	}
	if replyMarkup != nil {
		body["reply_markup"] = replyMarkup
	}
	var msg Message
	err := c.doJSON(ctx, c.httpClient, "editMessageReplyMarkup", body, &msg)
	if err != nil && IsMessageNotModified(err) {
		return &Message{MessageID: messageID, Chat: Chat{ID: chatID}}, nil
	}
	if err != nil {
		return nil, err
	}
	return &msg, nil
}

// SendMessageDraft sends a Bot API 9.5 raw sendMessageDraft call.
func (c *Client) SendMessageDraft(ctx context.Context, req SendMessageDraftRequest) error {
	return c.doJSON(ctx, c.httpClient, "sendMessageDraft", req, nil)
}

// SendMessageDraftWithFallback attempts Bot API 9.5 sendMessageDraft and gracefully falls
// back to editMessageText (when editMessageID > 0) or sendMessage if drafts are unsupported.
func (c *Client) SendMessageDraftWithFallback(ctx context.Context, req SendMessageDraftRequest, editMessageID int64) (*Message, bool, error) {
	err := c.SendMessageDraft(ctx, req)
	if err == nil {
		return nil, true, nil
	}
	if !IsDraftUnsupported(err) {
		return nil, false, err
	}
	if editMessageID > 0 {
		msg, editErr := c.EditMessageText(ctx, EditMessageTextRequest{
			ChatID:    req.ChatID,
			MessageID: editMessageID,
			Text:      req.Text,
			ParseMode: req.ParseMode,
		})
		if editErr != nil && IsMessageNotModified(editErr) {
			return &Message{MessageID: editMessageID, Chat: Chat{ID: req.ChatID}, Text: req.Text}, false, nil
		}
		return msg, false, editErr
	}
	msg, sendErr := c.SendMessage(ctx, SendMessageRequest{
		ChatID:          req.ChatID,
		MessageThreadID: req.MessageThreadID,
		Text:            req.Text,
		ParseMode:       req.ParseMode,
	})
	return msg, false, sendErr
}

// SendDocument uploads a document using multipart/form-data (e.g., reply-<id>.md),
// with retry on 429, 5xx, transient errors, and missing thread ID.
func (c *Client) SendDocument(ctx context.Context, req SendDocumentRequest) (*Message, error) {
	if req.Filename == "" {
		return nil, errors.New("telegram: sendDocument requires a filename")
	}

	curReq := req
	threadRetried := false
	for attempt := 0; attempt < 3; attempt++ {
		msg, apiErr, err := c.sendDocumentBytesOnce(ctx, curReq)
		if err == nil {
			return msg, nil
		}
		if !threadRetried && curReq.MessageThreadID > 0 && isThreadNotFoundErr(err) {
			log.Printf("telegram sendDocument thread_id=%d not found for chat=%d; retrying without thread_id", curReq.MessageThreadID, curReq.ChatID)
			curReq.MessageThreadID = 0
			threadRetried = true
			attempt--
			continue
		}
		if apiErr != nil && apiErr.ErrorCode == 429 && apiErr.RetryAfter > 0 {
			wait := time.Duration(apiErr.RetryAfter) * time.Second
			if wait > 15*time.Second {
				return nil, &FloodError{
					PeerKey:    fmt.Sprintf("chat:%d", curReq.ChatID),
					RetryAfter: wait,
					Method:     "sendDocument",
					Cause:      apiErr,
				}
			}
			if attempt < 2 {
				if sErr := sleepRetryCtx(ctx, wait); sErr != nil {
					return nil, sErr
				}
				continue
			}
		}
		if (apiErr == nil || apiErr.ErrorCode >= 500 || apiErr.StatusCode >= 500) && attempt < 2 && ctx.Err() == nil {
			backoff := 500 * time.Millisecond
			if attempt == 1 {
				backoff = 1500 * time.Millisecond
			}
			if sleepRetryCtx(ctx, backoff) == nil {
				continue
			}
		}
		return nil, err
	}
	return nil, errors.New("telegram: sendDocument failed after retries")
}

func (c *Client) sendDocumentBytesOnce(ctx context.Context, req SendDocumentRequest) (*Message, *APIError, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	if err := mw.WriteField("chat_id", fmt.Sprintf("%d", req.ChatID)); err != nil {
		return nil, nil, err
	}
	if req.MessageThreadID > 0 {
		if err := mw.WriteField("message_thread_id", fmt.Sprintf("%d", req.MessageThreadID)); err != nil {
			return nil, nil, err
		}
	}
	if req.Caption != "" {
		if err := mw.WriteField("caption", req.Caption); err != nil {
			return nil, nil, err
		}
	}
	if req.ParseMode != "" {
		if err := mw.WriteField("parse_mode", req.ParseMode); err != nil {
			return nil, nil, err
		}
	}
	if req.ReplyToMessageID > 0 {
		if err := mw.WriteField("reply_to_message_id", fmt.Sprintf("%d", req.ReplyToMessageID)); err != nil {
			return nil, nil, err
		}
	}

	part, err := mw.CreateFormFile("document", req.Filename)
	if err != nil {
		return nil, nil, err
	}
	if _, err := part.Write(req.Content); err != nil {
		return nil, nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint("sendDocument"), &buf)
	if err != nil {
		return nil, nil, fmt.Errorf("telegram: build sendDocument request: %w", c.scrub(err))
	}
	httpReq.Header.Set("Content-Type", mw.FormDataContentType())
	httpReq.Header.Set("Accept", "application/json")

	hc := c.uploadClient
	if hc == nil {
		hc = c.httpClient
	}
	resp, err := hc.Do(httpReq)
	if err != nil {
		return nil, nil, fmt.Errorf("telegram: call sendDocument: %w", c.scrub(err))
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, nil, fmt.Errorf("telegram: read sendDocument response: %w", c.scrub(err))
	}

	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		if resp.StatusCode >= 400 {
			apiErr := &APIError{
				Method:      "sendDocument",
				StatusCode:  resp.StatusCode,
				ErrorCode:   resp.StatusCode,
				Description: c.scrubString(strings.TrimSpace(string(raw))),
			}
			return nil, apiErr, apiErr
		}
		return nil, nil, fmt.Errorf("telegram: decode sendDocument envelope: %w", c.scrub(err))
	}
	if !env.OK || resp.StatusCode >= 400 {
		apiErr := &APIError{
			Method:      "sendDocument",
			StatusCode:  resp.StatusCode,
			ErrorCode:   env.ErrorCode,
			Description: c.scrubString(env.Description),
		}
		if apiErr.ErrorCode == 0 {
			apiErr.ErrorCode = resp.StatusCode
		}
		if env.Parameters != nil && env.Parameters.RetryAfter > 0 {
			apiErr.RetryAfter = env.Parameters.RetryAfter
		}
		return nil, apiErr, apiErr
	}

	var msg Message
	if len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, &msg); err != nil {
			return nil, nil, fmt.Errorf("telegram: decode sendDocument result: %w", err)
		}
	}
	return &msg, nil, nil
}

// SendDocumentFile streams a local file to Telegram via multipart/form-data (up to 50 MiB)
// using a race-free io.Pipe + writerDone goroutine, with automatic retry on 429, 5xx,
// transient errors, and missing thread ID.
type localFileOpenError struct {
	err error
}

func (e *localFileOpenError) Error() string { return e.err.Error() }
func (e *localFileOpenError) Unwrap() error { return e.err }

func (c *Client) SendDocumentFile(ctx context.Context, chatID, threadID int64, filePath, caption string, notify bool) (*Message, error) {
	curThread := threadID
	threadRetried := false
	for attempt := 0; attempt < 3; attempt++ {
		msg, apiErr, err := c.sendDocumentFileOnce(ctx, chatID, curThread, filePath, caption, notify)
		if err == nil {
			return msg, nil
		}
		var openErr *localFileOpenError
		if errors.As(err, &openErr) {
			return nil, openErr.err
		}
		if !threadRetried && curThread > 0 && isThreadNotFoundErr(err) {
			log.Printf("telegram sendDocument thread_id=%d not found for chat=%d; retrying without thread_id", curThread, chatID)
			curThread = 0
			threadRetried = true
			attempt--
			continue
		}
		if apiErr != nil && apiErr.ErrorCode == 429 && apiErr.RetryAfter > 0 {
			wait := time.Duration(apiErr.RetryAfter) * time.Second
			if wait > 15*time.Second {
				return nil, &FloodError{
					PeerKey:    fmt.Sprintf("chat:%d", chatID),
					RetryAfter: wait,
					Method:     "sendDocument",
					Cause:      apiErr,
				}
			}
			if attempt < 2 {
				if sErr := sleepRetryCtx(ctx, wait); sErr != nil {
					return nil, sErr
				}
				continue
			}
		}
		if (apiErr == nil || apiErr.ErrorCode >= 500 || apiErr.StatusCode >= 500) && attempt < 2 && ctx.Err() == nil {
			backoff := 500 * time.Millisecond
			if attempt == 1 {
				backoff = 1500 * time.Millisecond
			}
			if sleepRetryCtx(ctx, backoff) == nil {
				continue
			}
		}
		return nil, err
	}
	return nil, errors.New("telegram: sendDocument failed after retries")
}

func (c *Client) sendDocumentFileOnce(ctx context.Context, chatID, threadID int64, filePath, caption string, notify bool) (*Message, *APIError, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, nil, &localFileOpenError{err: err}
	}

	pr, pw := io.Pipe()
	writerDone := make(chan struct{})
	mw := multipart.NewWriter(pw)

	go func() {
		defer close(writerDone)
		defer f.Close()
		defer pw.Close()
		defer mw.Close()
		_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
		if threadID > 0 {
			_ = mw.WriteField("message_thread_id", strconv.FormatInt(threadID, 10))
		}
		if caption != "" {
			_ = mw.WriteField("caption", caption)
		}
		_ = mw.WriteField("disable_notification", strconv.FormatBool(!notify))
		part, err := mw.CreateFormFile("document", filepath.Base(filePath))
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(part, f); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
	}()
	defer func() {
		_ = pr.Close()
		<-writerDone
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint("sendDocument"), pr)
	if err != nil {
		return nil, nil, c.scrub(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", "application/json")

	hc := c.uploadClient
	if hc == nil {
		hc = c.httpClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, c.scrub(err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, nil, c.scrub(err)
	}
	var env apiEnvelope
	if err := json.Unmarshal(respBytes, &env); err != nil {
		if resp.StatusCode >= 400 {
			apiErr := &APIError{
				Method:      "sendDocument",
				StatusCode:  resp.StatusCode,
				ErrorCode:   resp.StatusCode,
				Description: c.scrubString(strings.TrimSpace(string(respBytes))),
			}
			return nil, apiErr, apiErr
		}
		return nil, nil, fmt.Errorf("telegram: sendDocument invalid JSON (status %d)", resp.StatusCode)
	}
	if !env.OK || resp.StatusCode >= 400 {
		apiErr := &APIError{
			Method:      "sendDocument",
			StatusCode:  resp.StatusCode,
			ErrorCode:   env.ErrorCode,
			Description: c.scrubString(env.Description),
		}
		if apiErr.ErrorCode == 0 {
			apiErr.ErrorCode = resp.StatusCode
		}
		if env.Parameters != nil && env.Parameters.RetryAfter > 0 {
			apiErr.RetryAfter = env.Parameters.RetryAfter
		}
		return nil, apiErr, apiErr
	}
	var msg Message
	if len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, &msg); err != nil {
			return nil, nil, fmt.Errorf("telegram: decode sendDocument result: %w", err)
		}
	}
	return &msg, nil, nil
}

// DownloadMedia fetches file_path via getFile and streams the bytes safely into destDir
// with a 3-minute timeout, io.LimitReader cap, and 0o600 permissions (cleaned up on error).
func (c *Client) DownloadMedia(ctx context.Context, fileID, destDir, prefix, fileName string, maxBytes int64) (string, error) {
	fi, err := c.GetFile(ctx, fileID)
	if err != nil {
		return "", err
	}
	if fi.FilePath == "" {
		return "", errors.New("telegram: getFile returned empty file_path")
	}
	if maxBytes > 0 && fi.FileSize > maxBytes {
		return "", fmt.Errorf("inbound media exceeds limit (%d > %d)", fi.FileSize, maxBytes)
	}

	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", err
	}
	safePrefix := SanitizeFilename(prefix)
	safeName := SanitizeFilename(fileName)
	if filepath.Ext(safeName) == "" {
		if ext := filepath.Ext(fi.FilePath); reSafeFileExt.MatchString(ext) {
			safeName += ext
		}
	}
	destPath := filepath.Join(destDir, fmt.Sprintf("%s_%s", safePrefix, safeName))
	absDestDir, err := filepath.Abs(destDir)
	if err != nil {
		return "", err
	}
	absDestPath, err := filepath.Abs(destPath)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absDestDir, absDestPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", errors.New("telegram: download destination escapes target directory")
	}
	if info, err := os.Lstat(absDestPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("telegram: refusing to overwrite symlink")
	}
	destPath = absDestPath

	dlURL := c.FileDownloadURL(fi.FilePath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", c.scrub(err)
	}
	hc := c.uploadClient
	if hc == nil {
		hc = c.httpClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", c.scrub(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("telegram: file download status %d", resp.StatusCode)
	}

	out, err := openFileNoFollow(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	var reader io.Reader = resp.Body
	if maxBytes > 0 {
		reader = io.LimitReader(resp.Body, maxBytes+1)
	}
	n, err := io.Copy(out, reader)
	closeErr := out.Close()
	if err != nil {
		_ = os.Remove(destPath)
		return "", c.scrub(err)
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return "", closeErr
	}
	if maxBytes > 0 && n > maxBytes {
		_ = os.Remove(destPath)
		return "", fmt.Errorf("inbound media exceeded max bytes (%d)", maxBytes)
	}
	abs, err := filepath.Abs(destPath)
	if err != nil {
		return destPath, nil
	}
	return abs, nil
}

// SendChatAction broadcasts a chat action such as "typing".
// In Telegram forum supergroups, normalized lobby threadID (0) targets the General
// topic (message_thread_id=1) so the typing indicator renders inside the topic header
// rather than on the outer supergroup bar.
func (c *Client) SendChatAction(ctx context.Context, chatID, threadID int64, action string) error {
	effectiveThread := threadID
	if effectiveThread == 0 && c.IsForumChat(chatID) {
		effectiveThread = 1
	}
	payload := map[string]any{
		"chat_id": chatID,
		"action":  action,
	}
	if effectiveThread > 0 {
		payload["message_thread_id"] = effectiveThread
	}
	err := c.doJSONWithOpts(ctx, c.httpClient, "sendChatAction", payload, nil, false)
	if err != nil && effectiveThread > 0 && isThreadNotFoundErr(err) {
		delete(payload, "message_thread_id")
		return c.doJSONWithOpts(ctx, c.httpClient, "sendChatAction", payload, nil, false)
	}
	return err
}

// AnswerCallbackQuery responds to an inline keyboard callback query.
func (c *Client) AnswerCallbackQuery(ctx context.Context, req AnswerCallbackQueryRequest) error {
	return c.doJSON(ctx, c.httpClient, "answerCallbackQuery", req, nil)
}

// SetMyCommands registers the bot's slash command menu across default and chat-specific scopes.
// No-op if commands is empty.
func (c *Client) SetMyCommands(ctx context.Context, commands []BotCommand) error {
	if len(commands) == 0 {
		return nil
	}
	payload := map[string]any{
		"commands": commands,
	}
	if err := c.doJSONWithOpts(ctx, c.httpClient, "setMyCommands", payload, nil, false); err != nil {
		return err
	}
	for _, scopeType := range []string{"all_private_chats", "all_group_chats", "all_chat_administrators"} {
		scopedPayload := map[string]any{
			"commands": commands,
			"scope":    map[string]string{"type": scopeType},
		}
		if err := c.doJSONWithOpts(ctx, c.httpClient, "setMyCommands", scopedPayload, nil, false); err != nil {
			continue
		}
	}
	return nil
}

// GetFile fetches metadata for downloading a Telegram file.
func (c *Client) GetFile(ctx context.Context, fileID string) (*File, error) {
	payload := map[string]any{"file_id": fileID}
	var f File
	if err := c.doJSON(ctx, c.httpClient, "getFile", payload, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// FileDownloadURL returns the direct download URL for a file_path returned by GetFile.
func (c *Client) FileDownloadURL(filePath string) string {
	clean := strings.TrimLeft(filePath, "/")
	escaped := url.PathEscape(clean)
	escaped = strings.ReplaceAll(escaped, "%2F", "/")
	return fmt.Sprintf("%s/file/bot%s/%s", c.baseURL, c.token, escaped)
}

func splitOversizedHTMLChunks(chunks []string) []string {
	var out []string
	for _, c := range chunks {
		if UTF16Len(MarkdownToTelegramHTML(c)) <= MaxMessageUTF16Len {
			out = append(out, c)
			continue
		}
		for _, sub := range SplitMessage(c, 1800).Chunks {
			if UTF16Len(MarkdownToTelegramHTML(sub)) <= MaxMessageUTF16Len {
				out = append(out, sub)
				continue
			}
			for _, sub2 := range SplitMessage(sub, 900).Chunks {
				if UTF16Len(MarkdownToTelegramHTML(sub2)) <= MaxMessageUTF16Len {
					out = append(out, sub2)
					continue
				}
				out = append(out, SplitMessage(sub2, 450).Chunks...)
			}
		}
	}
	return out
}

func splitTextByRunes(text string, limit int) []string {
	if limit <= 0 {
		limit = 3500
	}
	runes := []rune(text)
	if len(runes) <= limit {
		return []string{text}
	}
	var chunks []string
	rem := text
	for len([]rune(rem)) > limit {
		r := []rune(rem)
		window := string(r[:limit])
		cut := limit
		if idx := strings.LastIndex(window, "\n\n"); idx >= 0 && len([]rune(window[:idx])) > limit/3 {
			cut = len([]rune(window[:idx]))
		} else if idx := strings.LastIndex(window, "\n"); idx >= 0 && len([]rune(window[:idx])) > limit/3 {
			cut = len([]rune(window[:idx]))
		} else if idx := strings.LastIndex(window, " "); idx >= 0 && len([]rune(window[:idx])) > limit/2 {
			cut = len([]rune(window[:idx]))
		}
		if cut <= 0 {
			cut = limit
		}
		piece := strings.TrimSpace(string(r[:cut]))
		if piece != "" {
			chunks = append(chunks, piece)
		}
		rem = strings.TrimLeft(string(r[cut:]), " \r\n")
	}
	if tail := strings.TrimSpace(rem); tail != "" {
		chunks = append(chunks, tail)
	}
	if len(chunks) == 0 {
		return []string{text}
	}
	return chunks
}
