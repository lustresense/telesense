package telegram

import (
	"regexp"
	"strings"
)

var (
	reThinkBlock  = regexp.MustCompile(`(?is)<think>.*?</think>`)
	reThinkOpen   = regexp.MustCompile(`(?is)<think>.*$`)
	reMultiNewlin = regexp.MustCompile(`\n{3,}`)
)

// RedactThinkResult holds both the cleaned visible text and extracted reasoning summary.
type RedactThinkResult struct {
	VisibleText  string
	HadThinking  bool
	InOpenThink  bool
	ThinkPreview string
}

// ScrubThink removes complete <think>...</think> blocks and any trailing unclosed <think>
// block (e.g. during streaming). Returns clean visible text ready for Telegram.
func ScrubThink(text string) string {
	return RedactThink(text, 0).VisibleText
}

// RedactThink strips <think>...</think> reasoning blocks and optionally returns a rolling
// preview (up to previewMaxRunes) of the latest reasoning content.
func RedactThink(text string, previewMaxRunes int) RedactThinkResult {
	var res RedactThinkResult
	if !strings.Contains(strings.ToLower(text), "<think>") {
		res.VisibleText = text
		return res
	}

	var latestThink string
	matches := reThinkBlock.FindAllString(text, -1)
	if len(matches) > 0 {
		res.HadThinking = true
		last := matches[len(matches)-1]
		latestThink = stripThinkTags(last)
	}

	cleaned := reThinkBlock.ReplaceAllString(text, "")

	if loc := reThinkOpen.FindStringIndex(cleaned); loc != nil {
		res.HadThinking = true
		res.InOpenThink = true
		openBlock := cleaned[loc[0]:]
		latestThink = stripThinkTags(openBlock)
		cleaned = cleaned[:loc[0]]
	}

	cleaned = reMultiNewlin.ReplaceAllString(cleaned, "\n\n")
	res.VisibleText = strings.TrimSpace(cleaned)

	if previewMaxRunes > 0 && latestThink != "" {
		res.ThinkPreview = rollingPreview(latestThink, previewMaxRunes)
	}
	return res
}

func stripThinkTags(block string) string {
	s := strings.TrimSpace(block)
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "<think>") {
		s = s[len("<think>"):]
	}
	lower = strings.ToLower(s)
	if strings.HasSuffix(lower, "</think>") {
		s = s[:len(s)-len("</think>")]
	}
	return strings.TrimSpace(s)
}

func rollingPreview(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return string(runes[len(runes)-maxRunes:])
	}
	return "…" + string(runes[len(runes)-(maxRunes-1):])
}
