package telegram

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultMaxMediaBytes is Telegram's 50 MiB Bot API upload/download limit.
const DefaultMaxMediaBytes int64 = 50 << 20

var (
	reUnsafeFilename = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
	mediaLineRe      = regexp.MustCompile(`^\s*MEDIA:(.+?)\s*$`)
)

var allowedAttachExts = map[string]struct{}{
	".md": {}, ".txt": {}, ".zip": {}, ".json": {}, ".yaml": {}, ".yml": {},
	".pdf": {}, ".png": {}, ".jpg": {}, ".jpeg": {}, ".webp": {}, ".log": {},
	".csv": {}, ".mp4": {}, ".gif": {}, ".tar": {}, ".gz": {},
	".docx": {}, ".xlsx": {}, ".pptx": {},
	".webm": {}, ".mp3": {}, ".ogg": {}, ".wav": {},
	".html": {}, ".svg": {},
}

// InboundMedia describes an attachment received on a Telegram message.
type InboundMedia struct {
	Kind     string // "document", "photo", "voice", "audio", "video", "animation", "video_note"
	FileID   string
	FileName string
	MimeType string
	FileSize int64
	Caption  string
}

// ExtractAllInboundMedia returns all attachments on a message (including coalesced media-group items).
func ExtractAllInboundMedia(msg *Message) []InboundMedia {
	if msg == nil {
		return nil
	}
	if len(msg.ExtraMedia) > 0 {
		out := make([]InboundMedia, 0, len(msg.ExtraMedia))
		for _, item := range msg.ExtraMedia {
			if item.FileID != "" {
				out = append(out, item)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if one := ExtractInboundMedia(msg); one != nil {
		return []InboundMedia{*one}
	}
	return nil
}

// ExtractInboundMedia extracts metadata for the primary media attachment on msg, if any.
func ExtractInboundMedia(msg *Message) *InboundMedia {
	if msg == nil {
		return nil
	}
	if msg.Document != nil && msg.Document.FileID != "" {
		return &InboundMedia{
			Kind:     "document",
			FileID:   msg.Document.FileID,
			FileName: firstOr(msg.Document.FileName, "document.bin"),
			MimeType: msg.Document.MimeType,
			FileSize: msg.Document.FileSize,
			Caption:  msg.Caption,
		}
	}
	if len(msg.Photo) > 0 {
		// Telegram sorts photo sizes smallest -> largest.
		largest := msg.Photo[len(msg.Photo)-1]
		if largest.FileID != "" {
			return &InboundMedia{
				Kind:     "photo",
				FileID:   largest.FileID,
				FileName: "photo.jpg",
				MimeType: "image/jpeg",
				FileSize: largest.FileSize,
				Caption:  msg.Caption,
			}
		}
	}
	if msg.Voice != nil && msg.Voice.FileID != "" {
		return &InboundMedia{
			Kind:     "voice",
			FileID:   msg.Voice.FileID,
			FileName: "voice.ogg",
			MimeType: firstOr(msg.Voice.MimeType, "audio/ogg"),
			FileSize: msg.Voice.FileSize,
			Caption:  msg.Caption,
		}
	}
	if msg.Audio != nil && msg.Audio.FileID != "" {
		return &InboundMedia{
			Kind:     "audio",
			FileID:   msg.Audio.FileID,
			FileName: firstOr(msg.Audio.FileName, "audio.mp3"),
			MimeType: firstOr(msg.Audio.MimeType, "audio/mpeg"),
			FileSize: msg.Audio.FileSize,
			Caption:  msg.Caption,
		}
	}
	if msg.Video != nil && msg.Video.FileID != "" {
		return &InboundMedia{
			Kind:     "video",
			FileID:   msg.Video.FileID,
			FileName: firstOr(msg.Video.FileName, "video.mp4"),
			MimeType: firstOr(msg.Video.MimeType, "video/mp4"),
			FileSize: msg.Video.FileSize,
			Caption:  msg.Caption,
		}
	}
	if msg.Animation != nil && msg.Animation.FileID != "" {
		return &InboundMedia{
			Kind:     "animation",
			FileID:   msg.Animation.FileID,
			FileName: firstOr(msg.Animation.FileName, "animation.mp4"),
			MimeType: firstOr(msg.Animation.MimeType, "video/mp4"),
			FileSize: msg.Animation.FileSize,
			Caption:  msg.Caption,
		}
	}
	if msg.VideoNote != nil && msg.VideoNote.FileID != "" {
		return &InboundMedia{
			Kind:     "video_note",
			FileID:   msg.VideoNote.FileID,
			FileName: "videonote.mp4",
			MimeType: "video/mp4",
			FileSize: msg.VideoNote.FileSize,
			Caption:  msg.Caption,
		}
	}
	return nil
}

// BuildReplyMarkdownFilename returns a safe filename of the form "reply-<id>.md".
func BuildReplyMarkdownFilename(id string) string {
	clean := reUnsafeFilename.ReplaceAllString(strings.TrimSpace(id), "-")
	clean = strings.Trim(clean, "-.")
	if clean == "" {
		clean = "output"
	}
	if len(clean) > 48 {
		clean = clean[:48]
	}
	return fmt.Sprintf("reply-%s.md", clean)
}

// SanitizeFilename strips directory traversal and unsafe characters from a filename.
func SanitizeFilename(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "." || base == "/" || base == "" {
		return "file.bin"
	}
	clean := reUnsafeFilename.ReplaceAllString(base, "_")
	clean = strings.Trim(clean, ".")
	if clean == "" || clean == "." {
		return "file.bin"
	}
	if len(clean) > 120 {
		ext := filepath.Ext(clean)
		if len(ext) > 16 {
			ext = ""
		}
		clean = clean[:120-len(ext)] + ext
	}
	return clean
}

// ExtractOutboundAttachments parses standalone `MEDIA:/path/to/file` or `MEDIA:~/...` lines,
// enforcing symlink resolution inside safeRoot, extension allowlist, and maxBytes.
func ExtractOutboundAttachments(text, safeRoot string, maxBytes int64) (string, []string) {
	homeDir := strings.TrimSpace(os.Getenv("HOME"))
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			homeDir = strings.TrimSpace(h)
		}
	}
	if homeDir == "" {
		homeDir = filepath.Dir(filepath.Dir(filepath.Clean(safeRoot)))
	}
	return ExtractOutboundAttachmentsWithHome(text, safeRoot, homeDir, maxBytes)
}

// ExtractOutboundAttachmentsWithHome resolves `MEDIA:~/` relative to homeDir before
// validating strict containment inside safeRoot.
func ExtractOutboundAttachmentsWithHome(text, safeRoot, homeDir string, maxBytes int64) (string, []string) {
	if text == "" {
		return "", nil
	}
	resolvedRoot, err := filepath.EvalSymlinks(safeRoot)
	if err != nil {
		resolvedRoot = filepath.Clean(safeRoot)
	}
	resolvedRoot = filepath.Clean(resolvedRoot)

	var attachments []string
	seen := make(map[string]struct{})
	var kept []string
	inFence := false
	fenceTicks := 0

	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if ticks := countLeadingBackticks(trimmed); ticks >= 3 {
			if !inFence {
				inFence = true
				fenceTicks = ticks
			} else if ticks >= fenceTicks && strings.TrimSpace(trimmed[ticks:]) == "" {
				inFence = false
				fenceTicks = 0
			}
			kept = append(kept, line)
			continue
		}
		if inFence {
			kept = append(kept, line)
			continue
		}
		m := mediaLineRe.FindStringSubmatch(line)
		if len(m) == 2 {
			candidate := expandMediaPath(strings.TrimSpace(m[1]), homeDir)
			if candidate != "" && filepath.IsAbs(candidate) {
				if safe, reason := validateSafeAttachment(candidate, resolvedRoot, maxBytes); reason == "" {
					if _, dup := seen[safe]; !dup {
						seen[safe] = struct{}{}
						attachments = append(attachments, safe)
					}
					continue
				} else {
					log.Printf("outbound MEDIA ignored (%s): %s", filepath.Base(candidate), reason)
				}
			}
		}
		kept = append(kept, line)
	}
	return strings.TrimSpace(strings.Join(kept, "\n")), attachments
}

func countLeadingBackticks(s string) int {
	n := 0
	for n < len(s) && s[n] == '`' {
		n++
	}
	return n
}

func isASCIILetter(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func expandMediaPath(rawPath, homeDir string) string {
	if len(rawPath) >= 7 && strings.EqualFold(rawPath[:7], "file://") {
		p := rawPath[len("file://"):]
		if unesc, err := url.PathUnescape(p); err == nil {
			p = unesc
		}
		if len(p) >= 3 && p[0] == '/' && isASCIILetter(p[1]) && p[2] == ':' {
			return filepath.FromSlash(p[1:])
		}
		if len(p) >= 2 && isASCIILetter(p[0]) && p[1] == ':' {
			return filepath.FromSlash(p)
		}
		if strings.HasPrefix(p, "/") {
			return p
		}
	}
	if len(rawPath) >= 3 && isASCIILetter(rawPath[0]) && rawPath[1] == ':' && (rawPath[2] == '\\' || rawPath[2] == '/') {
		return filepath.FromSlash(rawPath)
	}
	if strings.HasPrefix(rawPath, "/") || filepath.IsAbs(rawPath) {
		return rawPath
	}
	if (strings.HasPrefix(rawPath, "~/") || strings.HasPrefix(rawPath, `~\`)) && homeDir != "" {
		rel := strings.ReplaceAll(rawPath[2:], `\`, "/")
		return filepath.Join(homeDir, filepath.FromSlash(rel))
	}
	return ""
}

func validateSafeAttachment(rawPath, resolvedRoot string, maxBytes int64) (string, string) {
	resolved, err := filepath.EvalSymlinks(rawPath)
	if err != nil {
		return "", "not_found"
	}
	resolved = filepath.Clean(resolved)

	rel, err := filepath.Rel(resolvedRoot, resolved)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", "outside_cache_root"
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", "not_regular_file"
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return "", "exceeds_max_bytes"
	}
	ext := strings.ToLower(filepath.Ext(resolved))
	if _, ok := allowedAttachExts[ext]; !ok {
		return "", "ext_not_allowed"
	}
	return resolved, ""
}

// FormatInboundAttachmentLine builds the prompt marker for a cached inbound file.
func FormatInboundAttachmentLine(absPath, mimeType string) string {
	if mimeType != "" {
		return fmt.Sprintf("[Attachment cached at: %s (%s)]", absPath, mimeType)
	}
	return fmt.Sprintf("[Attachment cached at: %s]", absPath)
}

func firstOr(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}
