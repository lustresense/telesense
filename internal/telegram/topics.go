package telegram

import "fmt"

// LobbyThreadID is the canonical normalized thread ID for non-topic / General chats.
const LobbyThreadID int64 = 0

// TopicKey uniquely identifies a Telegram conversation lane (chat + forum topic).
// ThreadID values of 0 and 1 (General topic in Telegram forums) are normalized to 0 (lobby).
type TopicKey struct {
	ChatID   int64
	ThreadID int64
}

// NewTopicKey constructs a normalized TopicKey where thread_id 0 or 1 maps to the lobby (0).
func NewTopicKey(chatID, threadID int64) TopicKey {
	return TopicKey{
		ChatID:   chatID,
		ThreadID: NormalizeThreadID(threadID),
	}
}

// NormalizeThreadID maps 0 and 1 (Telegram's General topic ID) to LobbyThreadID (0).
func NormalizeThreadID(threadID int64) int64 {
	if threadID <= 1 {
		return LobbyThreadID
	}
	return threadID
}

// String returns a stable map/log identifier for the topic.
func (k TopicKey) String() string {
	return fmt.Sprintf("%d:%d", k.ChatID, k.ThreadID)
}

// IsLobby reports whether this topic refers to the main/General chat lane.
func (k TopicKey) IsLobby() bool {
	return k.ThreadID == LobbyThreadID
}

// TopicKeyFromMessage extracts a normalized TopicKey from a Telegram Message.
func TopicKeyFromMessage(msg *Message) TopicKey {
	if msg == nil {
		return TopicKey{}
	}
	return NewTopicKey(msg.Chat.ID, msg.MessageThreadID)
}
