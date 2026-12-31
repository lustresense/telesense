package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lustresense/telesense/internal/telegram"
)

var channelDirMu sync.Mutex

// ChannelDirectory mirrors Hermes's channel_directory.json format so TeleSense
// and migrated Hermes directories share the same group/topic registry.
type ChannelDirectory struct {
	UpdatedAt string                       `json:"updated_at"`
	Platforms map[string][]ChannelDirEntry `json:"platforms"`
}

// ChannelDirEntry represents one Telegram chat or forum topic entry.
type ChannelDirEntry struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	ThreadID *string `json:"thread_id"`
}

func channelDirectoryPath(homeDir string) string {
	return filepath.Join(homeDir, "channel_directory.json")
}

func loadChannelDirectoryLocked(homeDir string) ChannelDirectory {
	dir := ChannelDirectory{
		Platforms: map[string][]ChannelDirEntry{
			"telegram": {},
		},
	}
	if strings.TrimSpace(homeDir) == "" {
		return dir
	}
	raw, err := os.ReadFile(channelDirectoryPath(homeDir))
	if err != nil || len(raw) == 0 {
		return dir
	}
	var parsed ChannelDirectory
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return dir
	}
	if parsed.Platforms == nil {
		parsed.Platforms = map[string][]ChannelDirEntry{}
	}
	return parsed
}

func saveChannelDirectoryLocked(homeDir string, dir ChannelDirectory) error {
	if strings.TrimSpace(homeDir) == "" {
		return nil
	}
	dir.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	data, err := json.MarshalIndent(dir, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	target := channelDirectoryPath(homeDir)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func isGenericTopicLabel(topicPart string) bool {
	low := strings.ToLower(strings.TrimSpace(topicPart))
	return low == "" || strings.HasPrefix(low, "topic ")
}

func extractTopicLabel(fullName string) string {
	if idx := strings.Index(fullName, " / "); idx >= 0 {
		return strings.TrimSpace(fullName[idx+3:])
	}
	return strings.TrimSpace(fullName)
}

func effectiveTelegramThreadID(msg *telegram.Message, key telegram.TopicKey) int64 {
	if key.ThreadID > 0 {
		return key.ThreadID
	}
	if msg != nil && msg.MessageThreadID > 0 {
		return msg.MessageThreadID
	}
	if msg != nil && (msg.Chat.IsForum || msg.IsTopicMessage) {
		return 1
	}
	return 0
}

// RecordTelegramChannel upserts the current Telegram chat/topic into
// ~/.telesense/channel_directory.json, preserving known human topic names.
func RecordTelegramChannel(homeDir string, msg *telegram.Message, key telegram.TopicKey, explicitTopicTitle string) {
	if strings.TrimSpace(homeDir) == "" || key.ChatID == 0 {
		return
	}
	channelDirMu.Lock()
	defer channelDirMu.Unlock()

	dir := loadChannelDirectoryLocked(homeDir)
	entries := dir.Platforms["telegram"]

	effThread := effectiveTelegramThreadID(msg, key)
	entryID := strconv.FormatInt(key.ChatID, 10)
	var threadPtr *string
	if effThread > 0 {
		ts := strconv.FormatInt(effThread, 10)
		threadPtr = &ts
		entryID = entryID + ":" + ts
	}

	chatType := "group"
	if msg != nil && msg.Chat.Type == "private" {
		chatType = "dm"
	} else if key.ChatID > 0 {
		chatType = "dm"
	}

	chatName := ""
	if msg != nil {
		chatName = strings.TrimSpace(msg.Chat.Title)
		if chatName == "" && msg.From != nil {
			chatName = strings.TrimSpace(strings.TrimSpace(msg.From.FirstName) + " " + strings.TrimSpace(msg.From.LastName))
			if chatName == "" {
				chatName = strings.TrimSpace(msg.From.Username)
			}
		}
	}

	topicTitle := strings.TrimSpace(explicitTopicTitle)
	if topicTitle == "" && msg != nil {
		topicTitle = strings.TrimSpace(msg.TopicTitle())
	}
	if topicTitle == "" && effThread == 1 && chatType == "group" {
		topicTitle = "General"
	}

	// Preserve existing chatName if we only have a topic event without chat title.
	if chatName == "" {
		chatPrefix := strconv.FormatInt(key.ChatID, 10) + ":"
		for _, e := range entries {
			if e.ID == strconv.FormatInt(key.ChatID, 10) || strings.HasPrefix(e.ID, chatPrefix) {
				if idx := strings.Index(e.Name, " / "); idx > 0 {
					chatName = strings.TrimSpace(e.Name[:idx])
					break
				}
				if strings.TrimSpace(e.Name) != "" {
					chatName = strings.TrimSpace(e.Name)
					break
				}
			}
		}
	}
	if chatName == "" {
		chatName = strconv.FormatInt(key.ChatID, 10)
	}

	buildName := func(existingName string) string {
		if effThread == 0 {
			return chatName
		}
		if topicTitle != "" {
			return chatName + " / " + topicTitle
		}
		if existingName != "" {
			existingTopic := extractTopicLabel(existingName)
			if !isGenericTopicLabel(existingTopic) {
				return chatName + " / " + existingTopic
			}
		}
		return fmt.Sprintf("%s / topic %d", chatName, effThread)
	}

	updated := false
	changed := false
	for i := range entries {
		if entries[i].ID == entryID {
			newName := buildName(entries[i].Name)
			if entries[i].Name != newName || entries[i].Type != chatType {
				entries[i].Name = newName
				entries[i].Type = chatType
				entries[i].ThreadID = threadPtr
				changed = true
			}
			updated = true
			break
		}
	}
	if !updated {
		entries = append(entries, ChannelDirEntry{
			ID:       entryID,
			Name:     buildName(""),
			Type:     chatType,
			ThreadID: threadPtr,
		})
		changed = true
	}

	if changed {
		dir.Platforms["telegram"] = entries
		_ = saveChannelDirectoryLocked(homeDir, dir)
	}
}

// BuildTelegramRoomContext formats a compact, immersive Telegram chat/topic
// context block from the live message and ~/.telesense/channel_directory.json.
func BuildTelegramRoomContext(homeDir string, msg *telegram.Message, key telegram.TopicKey) string {
	if key.ChatID == 0 {
		return ""
	}
	channelDirMu.Lock()
	dir := loadChannelDirectoryLocked(homeDir)
	channelDirMu.Unlock()

	effThread := effectiveTelegramThreadID(msg, key)
	chatIDStr := strconv.FormatInt(key.ChatID, 10)
	chatPrefix := chatIDStr + ":"

	chatType := "group"
	if msg != nil {
		switch {
		case msg.Chat.Type == "private":
			chatType = "dm"
		case msg.Chat.IsForum || msg.IsTopicMessage:
			chatType = "forum_supergroup"
		case msg.Chat.Type != "":
			chatType = msg.Chat.Type
		}
	} else if key.ChatID > 0 {
		chatType = "dm"
	}

	chatTitle := ""
	if msg != nil {
		chatTitle = strings.TrimSpace(msg.Chat.Title)
	}
	currentTopic := ""
	if msg != nil {
		currentTopic = strings.TrimSpace(msg.TopicTitle())
	}

	type topicInfo struct {
		threadID int64
		label    string
	}
	var knownTopics []topicInfo
	seenThread := make(map[int64]bool)

	for _, e := range dir.Platforms["telegram"] {
		if !strings.HasPrefix(e.ID, chatPrefix) {
			continue
		}
		if chatTitle == "" {
			if idx := strings.Index(e.Name, " / "); idx > 0 {
				chatTitle = strings.TrimSpace(e.Name[:idx])
			}
		}
		tidStr := strings.TrimPrefix(e.ID, chatPrefix)
		tid, err := strconv.ParseInt(tidStr, 10, 64)
		if err != nil || seenThread[tid] {
			continue
		}
		seenThread[tid] = true
		lbl := extractTopicLabel(e.Name)
		if tid == 1 && isGenericTopicLabel(lbl) {
			lbl = "General"
		}
		knownTopics = append(knownTopics, topicInfo{threadID: tid, label: lbl})
		if tid == effThread && currentTopic == "" {
			currentTopic = lbl
		}
	}
	if effThread == 1 && (currentTopic == "" || isGenericTopicLabel(currentTopic)) && chatType != "dm" {
		currentTopic = "General"
	}
	if currentTopic == "" && effThread > 0 {
		currentTopic = fmt.Sprintf("topic %d", effThread)
	}

	sort.Slice(knownTopics, func(i, j int) bool {
		return knownTopics[i].threadID < knownTopics[j].threadID
	})

	var b strings.Builder
	b.WriteString("<telegram_room_context>\n")
	if chatTitle != "" {
		fmt.Fprintf(&b, "Chat: %s (chat_id=%d, type=%s)\n", chatTitle, key.ChatID, chatType)
	} else {
		fmt.Fprintf(&b, "Chat: chat_id=%d (type=%s)\n", key.ChatID, chatType)
	}
	if effThread > 0 {
		fmt.Fprintf(&b, "Current Topic: %s (thread_id=%d)\n", currentTopic, effThread)
	}
	if msg != nil && msg.From != nil {
		sender := strings.TrimSpace(strings.TrimSpace(msg.From.FirstName) + " " + strings.TrimSpace(msg.From.LastName))
		if msg.From.Username != "" {
			if sender != "" {
				sender += " (@" + msg.From.Username + ")"
			} else {
				sender = "@" + msg.From.Username
			}
		}
		if sender != "" {
			fmt.Fprintf(&b, "Sender: %s\n", sender)
		}
	}
	if chatType != "dm" && len(knownTopics) > 0 {
		parts := make([]string, 0, len(knownTopics))
		for _, t := range knownTopics {
			parts = append(parts, fmt.Sprintf("%s (#%d)", t.label, t.threadID))
		}
		fmt.Fprintf(&b, "Known Topics in this Group (%d recorded in channel_directory.json): %s\n", len(knownTopics), strings.Join(parts, ", "))
	}
	b.WriteString("</telegram_room_context>")
	return b.String()
}
