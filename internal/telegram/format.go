package telegram

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ParseMode constants supported by Telegram Bot API.
const (
	ParseModeHTML       = "HTML"
	ParseModeMarkdownV2 = "MarkdownV2"
	ParseModePlain      = ""
)

var (
	reFourFence  = regexp.MustCompile("(?s)````([A-Za-z0-9_+.-]*)\\n?(.*?)````")
	reFencedCode = regexp.MustCompile("(?s)```([A-Za-z0-9_+.-]*)\\n?(.*?)```")
	reInlineCode = regexp.MustCompile("`([^`\n]+)`")
	reLink       = regexp.MustCompile(`\[([^\]]+)\]\(((?:[^()\s]+|\([^()\s]*\))+)\)`)
	reBold       = regexp.MustCompile(`\*\*([^*\n]+)\*\*`)
	reStrike     = regexp.MustCompile(`~~([^~\n]+)~~`)
	reHeading    = regexp.MustCompile(`(?m)^#{1,6}\s+(.+)$`)
	reHTMLTags   = regexp.MustCompile(`</?[a-zA-Z][^>]*>`)
)

// EscapeMarkdownV2 escapes all Telegram MarkdownV2 special characters.
func EscapeMarkdownV2(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case '_', '*', '[', ']', '(', ')', '~', '`', '>', '#', '+', '-', '=', '|', '{', '}', '.', '!', '\\':
			b.WriteByte('\\')
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// EscapeMarkdownV2Code escapes characters inside MarkdownV2 code blocks (`\` and “ ` “).
func EscapeMarkdownV2Code(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "`", "\\`")
	return s
}

// EscapeHTML escapes text for Telegram HTML parse_mode.
func EscapeHTML(s string) string {
	return html.EscapeString(s)
}

// MarkdownToTelegramHTML converts common Markdown responses into Telegram-safe HTML.
// - Normalizes LaTeX first via NormalizeLaTeX.
// - 4-backtick & 3-backtick fenced blocks are stashed first.
// - Links are processed before inline code to avoid nested <code><code>.
// - Bold/strike/italic are processed before headings to avoid nested <b><b>.
// - Blockquotes (`> text`) convert to <blockquote>...</blockquote>.
func MarkdownToTelegramHTML(md string) string {
	if md == "" {
		return ""
	}
	md = strings.ReplaceAll(md, "\x00", "")
	md = NormalizeLaTeX(md)

	var placeholders []string
	stash := func(htmlFragment string) string {
		idx := len(placeholders)
		placeholders = append(placeholders, htmlFragment)
		return fmt.Sprintf("\x00PH%d\x00", idx)
	}

	stashFence := func(re *regexp.Regexp, s string) string {
		return re.ReplaceAllStringFunc(s, func(match string) string {
			sub := re.FindStringSubmatch(match)
			lang := strings.TrimSpace(sub[1])
			body := html.EscapeString(strings.TrimSuffix(sub[2], "\n"))
			if lang != "" {
				return stash(fmt.Sprintf(`<pre><code class="language-%s">%s</code></pre>`, html.EscapeString(lang), body))
			}
			return stash(fmt.Sprintf(`<pre>%s</pre>`, body))
		})
	}

	// 1. Stash 4-backtick then 3-backtick fenced code blocks so inner markdown is untouched.
	out := stashFence(reFourFence, md)
	out = stashFence(reFencedCode, out)

	// 2. Stash links BEFORE inline code to avoid nested <code><code>...</code></code>.
	out = reLink.ReplaceAllStringFunc(out, func(match string) string {
		sub := reLink.FindStringSubmatch(match)
		rawLabel := strings.TrimSpace(sub[1])
		url := strings.TrimSpace(sub[2])
		cleanLabel := html.EscapeString(strings.Trim(rawLabel, "`"))
		if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") {
			return stash(fmt.Sprintf(`<a href="%s">%s</a>`, html.EscapeString(url), cleanLabel))
		}
		return stash("<code>" + cleanLabel + "</code>")
	})

	// 3. Stash remaining inline code spans.
	out = reInlineCode.ReplaceAllStringFunc(out, func(match string) string {
		sub := reInlineCode.FindStringSubmatch(match)
		return stash("<code>" + html.EscapeString(sub[1]) + "</code>")
	})

	// 4. Escape all remaining raw HTML characters.
	out = html.EscapeString(out)

	// 5. Inline formatting (**bold**, ~~strike~~, *italic*) BEFORE headings.
	out = reBold.ReplaceAllString(out, "<b>$1</b>")
	out = reStrike.ReplaceAllString(out, "<s>$1</s>")
	out = convertItalics(out)

	// 6. Headings -> bold lines without nested <b><b>.
	out = reHeading.ReplaceAllStringFunc(out, func(match string) string {
		sub := reHeading.FindStringSubmatch(match)
		inner := strings.ReplaceAll(strings.ReplaceAll(sub[1], "<b>", ""), "</b>", "")
		return "<b>" + inner + "</b>"
	})

	// 7. Blockquotes (`> text`).
	out = convertBlockquotes(out)

	// 8. Balance/deduplicate inline HTML tags to avoid nested <b><b> or overlapping <b><s></b></s>.
	out = balanceTelegramHTMLTags(out)

	// 9. Restore placeholders in reverse order.
	for i := len(placeholders) - 1; i >= 0; i-- {
		out = strings.ReplaceAll(out, fmt.Sprintf("\x00PH%d\x00", i), placeholders[i])
	}
	return out
}

var reInlineFormatTag = regexp.MustCompile(`<(/?)(b|i|s|blockquote)>`)

func balanceTelegramHTMLTags(s string) string {
	if !strings.ContainsRune(s, '<') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	var stack []string
	contains := func(tag string) int {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i] == tag {
				return i
			}
		}
		return -1
	}

	pos := 0
	for _, loc := range reInlineFormatTag.FindAllStringSubmatchIndex(s, -1) {
		b.WriteString(s[pos:loc[0]])
		isClose := s[loc[2]:loc[3]] == "/"
		tag := s[loc[4]:loc[5]]
		if !isClose {
			if contains(tag) >= 0 {
				// Drop duplicate nested open tag (e.g., <b><b>).
				pos = loc[1]
				continue
			}
			stack = append(stack, tag)
			b.WriteString("<" + tag + ">")
		} else {
			idx := contains(tag)
			if idx < 0 {
				// Drop unmatched close tag.
				pos = loc[1]
				continue
			}
			// Close any inner overlapping tags first, close tag, then reopen inner tags.
			var reopen []string
			for i := len(stack) - 1; i > idx; i-- {
				inner := stack[i]
				b.WriteString("</" + inner + ">")
				reopen = append(reopen, inner)
			}
			b.WriteString("</" + tag + ">")
			stack = stack[:idx]
			for i := len(reopen) - 1; i >= 0; i-- {
				inner := reopen[i]
				b.WriteString("<" + inner + ">")
				stack = append(stack, inner)
			}
		}
		pos = loc[1]
	}
	b.WriteString(s[pos:])
	for i := len(stack) - 1; i >= 0; i-- {
		b.WriteString("</" + stack[i] + ">")
	}
	return b.String()
}

func convertBlockquotes(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	var quoteBuf []string
	flushQuote := func() {
		if len(quoteBuf) == 0 {
			return
		}
		out = append(out, "<blockquote>"+strings.Join(quoteBuf, "\n")+"</blockquote>")
		quoteBuf = nil
	}
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "&gt; "):
			quoteBuf = append(quoteBuf, strings.TrimPrefix(line, "&gt; "))
		case line == "&gt;":
			quoteBuf = append(quoteBuf, "")
		default:
			flushQuote()
			out = append(out, line)
		}
	}
	flushQuote()
	return strings.Join(out, "\n")
}

func isItalicOpenPrev(r rune, atStart bool) bool {
	if atStart {
		return true
	}
	return unicode.IsSpace(r) || strings.ContainsRune(`(["'>`, r)
}

func isItalicCloseNext(r rune, atEnd bool) bool {
	if atEnd {
		return true
	}
	return unicode.IsSpace(r) || strings.ContainsRune(`)]"',.!?:;<`, r)
}

func convertItalics(s string) string {
	lines := strings.Split(s, "\n")
	for li, line := range lines {
		if !strings.ContainsRune(line, '*') {
			continue
		}
		lines[li] = convertItalicsLine(line)
	}
	return strings.Join(lines, "\n")
}

func isGlobExtAfter(line string, starIdx int) bool {
	if starIdx+2 >= len(line) || line[starIdx+1] != '.' {
		return false
	}
	r, _ := utf8.DecodeRuneInString(line[starIdx+2:])
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func convertItalicsLine(line string) string {
	type replacement struct {
		start int
		end   int
	}
	var reps []replacement
	openPos := -1

	for i := 0; i < len(line); i++ {
		if line[i] != '*' {
			continue
		}
		prevRune, atStart := rune(0), i == 0
		if !atStart {
			prevRune, _ = utf8.DecodeLastRuneInString(line[:i])
		}
		nextRune, atEnd := rune(0), i+1 >= len(line)
		if !atEnd {
			nextRune, _ = utf8.DecodeRuneInString(line[i+1:])
		}
		if prevRune == '*' || nextRune == '*' || prevRune == '/' || isGlobExtAfter(line, i) {
			continue
		}

		// Close match if we have a pending opener and boundaries are clean.
		if openPos >= 0 && i > openPos+1 && !atStart && !unicode.IsSpace(prevRune) && isItalicCloseNext(nextRune, atEnd) {
			reps = append(reps, replacement{start: openPos, end: i})
			openPos = -1
			continue
		}

		// Otherwise treat as a candidate opener only on clean word/punctuation boundaries.
		if !atEnd && !unicode.IsSpace(nextRune) && isItalicOpenPrev(prevRune, atStart) {
			openPos = i
		}
	}

	if len(reps) == 0 {
		return line
	}
	var b strings.Builder
	b.Grow(len(line) + len(reps)*5)
	pos := 0
	for _, rep := range reps {
		b.WriteString(line[pos:rep.start])
		b.WriteString("<i>")
		b.WriteString(line[rep.start+1 : rep.end])
		b.WriteString("</i>")
		pos = rep.end + 1
	}
	b.WriteString(line[pos:])
	return b.String()
}

// StripHTMLToPlain converts Telegram HTML back to safe plain text for fallback sends.
func StripHTMLToPlain(s string) string {
	stripped := reHTMLTags.ReplaceAllString(s, "")
	return html.UnescapeString(stripped)
}
