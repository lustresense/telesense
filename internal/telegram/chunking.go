package telegram

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// MaxMessageUTF16Len is Telegram's maximum text message length in UTF-16 code units.
	MaxMessageUTF16Len = 4096
	// MaxCaptionUTF16Len is Telegram's maximum caption length in UTF-16 code units.
	MaxCaptionUTF16Len = 1024
	// MaxSplitMessages is the maximum number of messages before falling back to a .md attachment.
	MaxSplitMessages = 8
)

// SplitResult contains the outcome of splitting a potentially long reply for Telegram.
type SplitResult struct {
	Chunks            []string
	UseFileAttachment bool
	TotalUTF16Len     int
}

// UTF16Len returns the length of s in UTF-16 code units (matching Telegram Bot API limits).
func UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// TruncateUTF16 truncates s so its UTF-16 code unit length does not exceed maxUnits.
// It never splits a UTF-8 rune or UTF-16 surrogate pair.
func TruncateUTF16(s string, maxUnits int) string {
	if maxUnits <= 0 {
		return ""
	}
	units := 0
	for idx, r := range s {
		rl := utf16.RuneLen(r)
		if units+rl > maxUnits {
			return s[:idx]
		}
		units += rl
	}
	return s
}

// SplitMessage splits text into Telegram-safe chunks up to maxUTF16Len (default 4096).
// Splitting is code-fence-aware: if a chunk breaks inside a ``` block, it closes the fence
// and reopens it with the original info string in the next chunk.
// If the split produces more than MaxSplitMessages (8) chunks, UseFileAttachment is set true.
func SplitMessage(text string, maxUTF16Len int) SplitResult {
	if maxUTF16Len <= 0 {
		maxUTF16Len = MaxMessageUTF16Len
	}
	total := UTF16Len(text)
	if total <= maxUTF16Len {
		return SplitResult{
			Chunks:            []string{text},
			UseFileAttachment: false,
			TotalUTF16Len:     total,
		}
	}

	var chunks []string
	remaining := text
	activeFence := "" // e.g., "go", "python", or "" when not inside a fence; non-empty marker if open
	inFence := false
	fenceLen := 0

	for len(remaining) > 0 {
		prefix := ""
		activeLen := fenceLen
		if activeLen < 3 {
			activeLen = 3
		}
		if inFence {
			prefix = strings.Repeat("`", activeLen) + activeFence + "\n"
		}
		// Reserve space for potential closing fence "\n" + activeLen backticks.
		reserveClose := activeLen + 1
		budget := maxUTF16Len - UTF16Len(prefix) - reserveClose
		if budget < 64 {
			budget = maxUTF16Len
			prefix = ""
		}

		// If the remaining text fits with prefix directly, emit it.
		if UTF16Len(prefix)+UTF16Len(remaining) <= maxUTF16Len {
			chunks = append(chunks, prefix+remaining)
			break
		}

		cut := findBestSplitPoint(remaining, budget)
		if cut <= 0 {
			cut = cutAtUTF16Limit(remaining, budget)
		}
		if cut <= 0 {
			// Ensure forward progress even for a pathological single rune.
			_, size := utf8.DecodeRuneInString(remaining)
			if size <= 0 {
				break
			}
			cut = size
		}

		part := remaining[:cut]
		remaining = remaining[cut:]

		// Track fence state across this part.
		inFence, activeFence, fenceLen = scanFenceState(part, inFence, activeFence, fenceLen)

		chunk := prefix + part
		if inFence {
			closeLen := fenceLen
			if closeLen < 3 {
				closeLen = 3
			}
			if !strings.HasSuffix(chunk, "\n") {
				chunk += "\n"
			}
			chunk += strings.Repeat("`", closeLen)
		}

		chunks = append(chunks, chunk)

		// Trim a single leading newline after a clean paragraph/line break when not in fence.
		if !inFence {
			remaining = strings.TrimPrefix(remaining, "\n")
		}

		if len(chunks) > MaxSplitMessages {
			return SplitResult{
				Chunks:            chunks,
				UseFileAttachment: true,
				TotalUTF16Len:     total,
			}
		}
	}

	return SplitResult{
		Chunks:            chunks,
		UseFileAttachment: len(chunks) > MaxSplitMessages,
		TotalUTF16Len:     total,
	}
}

func cutAtUTF16Limit(s string, maxUnits int) int {
	units := 0
	lastIdx := 0
	for idx, r := range s {
		rl := utf16.RuneLen(r)
		if units+rl > maxUnits {
			return lastIdx
		}
		units += rl
		lastIdx = idx + utf8.RuneLen(r)
	}
	return len(s)
}

func findBestSplitPoint(s string, maxUnits int) int {
	limit := cutAtUTF16Limit(s, maxUnits)
	if limit <= 0 {
		return 0
	}
	if limit >= len(s) {
		return len(s)
	}
	window := s[:limit]

	// Prefer paragraph boundary in the second half of the window.
	minGood := limit / 2
	if idx := strings.LastIndex(window, "\n\n"); idx >= minGood {
		return idx + 1
	}
	// Next prefer newline boundary.
	if idx := strings.LastIndex(window, "\n"); idx >= minGood {
		return idx + 1
	}
	// Next prefer space boundary.
	if idx := strings.LastIndex(window, " "); idx >= minGood {
		return idx + 1
	}
	return limit
}

func scanFenceState(s string, inFence bool, info string, fenceLen int) (bool, string, int) {
	lines := strings.Split(s, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "```") {
			continue
		}
		ticks := 0
		for ticks < len(trimmed) && trimmed[ticks] == '`' {
			ticks++
		}
		rest := strings.TrimSpace(trimmed[ticks:])
		if !inFence {
			inFence = true
			info = rest
			fenceLen = ticks
		} else if ticks >= fenceLen && rest == "" {
			inFence = false
			info = ""
			fenceLen = 0
		}
	}
	return inFence, info, fenceLen
}
