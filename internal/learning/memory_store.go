package learning

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// EntryDelimiter separates individual entries in MEMORY.md and USER.md.
	EntryDelimiter = "\n§\n"

	// DefaultMemoryRuneLimit is the default maximum rune count for MEMORY.md.
	DefaultMemoryRuneLimit = 2200

	// DefaultUserRuneLimit is the default maximum rune count for USER.md.
	DefaultUserRuneLimit = 1375
)

// MemoryOp describes a single operation in an ApplyBatch call.
type MemoryOp struct {
	Action  string
	Content string
	OldText string
}

// MemoryResult summarizes the outcome of an ApplyBatch call.
type MemoryResult struct {
	Success        bool
	Target         string
	Entries        []string
	UsageRunes     int
	LimitRunes     int
	Message        string
	ClosestEntries []string
}

// MemoryStore manages Hermes-compatible MEMORY.md and USER.md files under <homeDir>/memories/.
type MemoryStore struct {
	memoriesDir string
	scanner     func(string) []string
	memoryLimit int
	userLimit   int
	mu          sync.Mutex
}

// NewMemoryStore creates a MemoryStore rooted at filepath.Join(homeDir, "memories").
// If scanner is nil, a built-in strict scanner (invisible unicode + basic prompt injection) is used.
func NewMemoryStore(homeDir string, scanner func(string) []string) *MemoryStore {
	if scanner == nil {
		scanner = defaultThreatScan
	}
	return &MemoryStore{
		memoriesDir: filepath.Join(homeDir, "memories"),
		scanner:     scanner,
		memoryLimit: DefaultMemoryRuneLimit,
		userLimit:   DefaultUserRuneLimit,
	}
}

func (s *MemoryStore) resolveTarget(target string) (canonical, filename, path string, limit int, err error) {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "memory":
		return "memory", "MEMORY.md", filepath.Join(s.memoriesDir, "MEMORY.md"), s.memoryLimit, nil
	case "user":
		return "user", "USER.md", filepath.Join(s.memoriesDir, "USER.md"), s.userLimit, nil
	default:
		return "", "", "", 0, fmt.Errorf("learning: invalid memory target %q (must be \"memory\" or \"user\")", target)
	}
}

func (s *MemoryStore) readRawAndEntries(path string) (data []byte, raw string, entries []string, err error) {
	if err := rejectSymlink(path); err != nil {
		return nil, "", nil, err
	}
	data, err = readFileNoFollow(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", nil, nil
		}
		return nil, "", nil, err
	}
	// Strip UTF-8 BOM and normalize line endings.
	raw = strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	raw = strings.ReplaceAll(raw, "\r\n", "\n")

	entries = parseEntries(raw)
	return data, raw, entries, nil
}

func parseEntries(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, EntryDelimiter)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func dedupePreserveOrder(entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if _, ok := seen[e]; ok {
			continue
		}
		seen[e] = struct{}{}
		out = append(out, e)
	}
	return out
}

func hasBareDelimiterLine(content string) bool {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		if strings.TrimSpace(line) == "§" {
			return true
		}
	}
	return false
}

func joinUsageRunes(entries []string) int {
	if len(entries) == 0 {
		return 0
	}
	return utf8.RuneCountInString(strings.Join(entries, EntryDelimiter))
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// LoadSnapshot reads MEMORY.md or USER.md without modifying the on-disk file.
// Any entry flagged by the threat scanner is replaced in the returned entries slice ONLY
// with "[BLOCKED: <file> entry contained threat pattern(s): ...]".
func (s *MemoryStore) LoadSnapshot(target string) (raw string, entries []string, blocked []string, err error) {
	_, filename, path, _, err := s.resolveTarget(target)
	if err != nil {
		return "", nil, nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := rejectSymlink(s.memoriesDir); err != nil {
		return "", nil, nil, err
	}

	_, raw, parsed, err := s.readRawAndEntries(path)
	if err != nil {
		return "", nil, nil, err
	}
	if len(parsed) == 0 {
		return raw, nil, nil, nil
	}

	entries = make([]string, len(parsed))
	for i, e := range parsed {
		if threats := s.scanner(e); len(threats) > 0 {
			placeholder := fmt.Sprintf("[BLOCKED: %s entry contained threat pattern(s): %s]", filename, strings.Join(threats, ", "))
			entries[i] = placeholder
			blocked = append(blocked, placeholder)
		} else {
			entries[i] = e
		}
	}
	return raw, entries, blocked, nil
}

// ApplyBatch applies a batch of add/patch/remove operations atomically under mutex.
// All operations succeed or none are written to disk.
func (s *MemoryStore) ApplyBatch(target string, ops []MemoryOp) (MemoryResult, error) {
	canonical, filename, path, limit, err := s.resolveTarget(target)
	if err != nil {
		return MemoryResult{Success: false, Target: target, Message: err.Error()}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := rejectSymlink(s.memoriesDir); err != nil {
		return MemoryResult{Success: false, Target: canonical, LimitRunes: limit, Message: err.Error()}, err
	}

	origBytes, _, origEntries, err := s.readRawAndEntries(path)
	if err != nil {
		return MemoryResult{Success: false, Target: canonical, LimitRunes: limit, Message: err.Error()}, err
	}
	origEntries = dedupePreserveOrder(origEntries)
	origUsage := joinUsageRunes(origEntries)

	fail := func(msg string, closest []string) (MemoryResult, error) {
		return MemoryResult{
			Success:        false,
			Target:         canonical,
			Entries:        cloneStrings(origEntries),
			UsageRunes:     origUsage,
			LimitRunes:     limit,
			Message:        msg,
			ClosestEntries: closest,
		}, errors.New(msg)
	}

	if len(ops) == 0 {
		return fail("memory: empty operation batch", nil)
	}

	// Drift backup if any existing single entry exceeds the store rune limit.
	needsDriftBackup := false
	for _, e := range origEntries {
		if utf8.RuneCountInString(e) > limit {
			needsDriftBackup = true
			break
		}
	}
	if needsDriftBackup && origBytes != nil {
		bakPath := fmt.Sprintf("%s.bak.%d", path, time.Now().Unix())
		if werr := atomicWriteFile(bakPath, origBytes); werr != nil {
			return fail(fmt.Sprintf("memory: failed to write drift backup %s: %v", bakPath, werr), nil)
		}
	}

	working := cloneStrings(origEntries)

	for i, op := range ops {
		action := strings.ToLower(strings.TrimSpace(op.Action))
		content := strings.TrimSpace(strings.ReplaceAll(op.Content, "\r\n", "\n"))
		oldText := strings.TrimSpace(strings.ReplaceAll(op.OldText, "\r\n", "\n"))

		switch action {
		case "replace":
			return fail(fmt.Sprintf("op[%d]: action \"replace\" is unsupported; use \"patch\" for targeted edits instead", i), nil)

		case "add":
			if content == "" {
				return fail(fmt.Sprintf("op[%d]: add requires non-empty content", i), nil)
			}
			if hasBareDelimiterLine(content) {
				return fail(fmt.Sprintf("op[%d]: content contains bare delimiter line '§'", i), nil)
			}
			if threats := s.scanner(content); len(threats) > 0 {
				return fail(fmt.Sprintf("op[%d]: blocked by threat scanner: %s", i, strings.Join(threats, ", ")), nil)
			}
			working = append(working, content)

		case "patch":
			if oldText == "" {
				return fail(fmt.Sprintf("op[%d]: patch requires non-empty old_text", i), nil)
			}
			if content == "" {
				return fail(fmt.Sprintf("op[%d]: patch requires non-empty content", i), nil)
			}
			if hasBareDelimiterLine(content) {
				return fail(fmt.Sprintf("op[%d]: patch content contains bare delimiter line '§'", i), nil)
			}
			idx, mode, matches := findUniqueEntry(working, oldText)
			if matches == 0 {
				return fail(fmt.Sprintf("op[%d]: patch target not found in %s", i, filename), closestEntries(working, oldText, 3))
			}
			if matches > 1 {
				return fail(fmt.Sprintf("op[%d]: patch target is ambiguous (%d entries matched) in %s", i, matches, filename), closestEntries(working, oldText, 3))
			}

			patched, ok := applyPatchToEntry(working[idx], oldText, content, mode)
			if !ok {
				return fail(fmt.Sprintf("op[%d]: failed to apply patch span in %s", i, filename), closestEntries(working, oldText, 3))
			}
			patched = strings.TrimSpace(patched)
			if hasBareDelimiterLine(patched) {
				return fail(fmt.Sprintf("op[%d]: patched entry contains bare delimiter line '§'", i), nil)
			}
			if threats := s.scanner(patched); len(threats) > 0 {
				return fail(fmt.Sprintf("op[%d]: patched entry blocked by threat scanner: %s", i, strings.Join(threats, ", ")), nil)
			}
			working[idx] = patched

		case "remove":
			targetText := oldText
			if targetText == "" {
				targetText = content
			}
			if targetText == "" {
				return fail(fmt.Sprintf("op[%d]: remove requires non-empty old_text", i), nil)
			}
			idx, _, matches := findUniqueEntry(working, targetText)
			if matches == 0 {
				return fail(fmt.Sprintf("op[%d]: remove target not found in %s", i, filename), closestEntries(working, targetText, 3))
			}
			if matches > 1 {
				return fail(fmt.Sprintf("op[%d]: remove target is ambiguous (%d entries matched) in %s", i, matches, filename), closestEntries(working, targetText, 3))
			}
			working = append(working[:idx], working[idx+1:]...)

		default:
			return fail(fmt.Sprintf("op[%d]: unknown action %q (expected add, patch, or remove)", i, op.Action), nil)
		}
	}

	working = dedupePreserveOrder(working)

	// Refuse to empty a non-empty store unless it is a single-op remove batch.
	singleRemove := len(ops) == 1 && strings.ToLower(strings.TrimSpace(ops[0].Action)) == "remove"
	if len(origEntries) > 0 && len(working) == 0 && !singleRemove {
		return fail(fmt.Sprintf("would_empty: refusing to empty %s in a multi-op batch", filename), nil)
	}

	newUsage := joinUsageRunes(working)
	if newUsage > limit {
		return MemoryResult{
			Success:    false,
			Target:     canonical,
			Entries:    cloneStrings(origEntries),
			UsageRunes: newUsage,
			LimitRunes: limit,
			Message:    fmt.Sprintf("memory: %s exceeds rune limit (%d/%d)", filename, newUsage, limit),
		}, fmt.Errorf("memory: %s exceeds rune limit (%d/%d)", filename, newUsage, limit)
	}

	if err := os.MkdirAll(s.memoriesDir, 0o700); err != nil {
		return fail(fmt.Sprintf("memory: create memories dir: %v", err), nil)
	}
	if err := rejectSymlink(path); err != nil {
		return fail(err.Error(), nil)
	}

	var outBytes []byte
	if len(working) > 0 {
		outBytes = []byte(strings.Join(working, EntryDelimiter) + "\n")
	}
	if err := atomicWriteFile(path, outBytes); err != nil {
		return fail(fmt.Sprintf("memory: atomic write failed: %v", err), nil)
	}

	return MemoryResult{
		Success:    true,
		Target:     canonical,
		Entries:    cloneStrings(working),
		UsageRunes: newUsage,
		LimitRunes: limit,
		Message:    fmt.Sprintf("updated %s (%d entries, %d/%d runes)", filename, len(working), newUsage, limit),
	}, nil
}

type matchMode int

const (
	matchExact matchMode = iota + 1
	matchSubstring
	matchFoldedExact
	matchFoldedSubstring
)

func foldText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		switch r {
		case '“', '”', '„', '‟':
			r = '"'
		case '‘', '’', '‚', '‛':
			r = '\''
		case '–', '—', '−':
			r = '-'
		case ' ', '\t', '\n', '\r', '\u00A0':
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// foldTextWithOffsets folds s and returns the folded string along with byte offsets
// in the original string corresponding to each byte in the folded string.
func foldTextWithOffsets(s string) (folded string, startOffsets, endOffsets []int) {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	started := false
	for idx, r := range s {
		nextIdx := idx + utf8.RuneLen(r)
		switch r {
		case '“', '”', '„', '‟':
			r = '"'
		case '‘', '’', '‚', '‛':
			r = '\''
		case '–', '—', '−':
			r = '-'
		case ' ', '\t', '\n', '\r', '\u00A0':
			if !lastSpace && started {
				b.WriteByte(' ')
				startOffsets = append(startOffsets, idx)
				endOffsets = append(endOffsets, nextIdx)
				lastSpace = true
			}
			continue
		}
		started = true
		lastSpace = false
		encoded := string(r)
		b.WriteString(encoded)
		for range len(encoded) {
			startOffsets = append(startOffsets, idx)
			endOffsets = append(endOffsets, nextIdx)
		}
	}
	folded = b.String()
	// Trim trailing space if present.
	if strings.HasSuffix(folded, " ") {
		folded = folded[:len(folded)-1]
		startOffsets = startOffsets[:len(startOffsets)-1]
		endOffsets = endOffsets[:len(endOffsets)-1]
	}
	return folded, startOffsets, endOffsets
}

func findUniqueEntry(entries []string, oldText string) (idx int, mode matchMode, count int) {
	// 1. Exact match
	exactIdx := -1
	exactCount := 0
	for i, e := range entries {
		if e == oldText {
			exactIdx = i
			exactCount++
		}
	}
	if exactCount > 0 {
		return exactIdx, matchExact, exactCount
	}

	// 2. Substring match
	subIdx := -1
	subCount := 0
	for i, e := range entries {
		if strings.Contains(e, oldText) {
			subIdx = i
			subCount++
		}
	}
	if subCount > 0 {
		return subIdx, matchSubstring, subCount
	}

	// 3. Folded exact match
	foldedOld := foldText(oldText)
	if foldedOld == "" {
		return -1, 0, 0
	}
	fExactIdx := -1
	fExactCount := 0
	for i, e := range entries {
		if foldText(e) == foldedOld {
			fExactIdx = i
			fExactCount++
		}
	}
	if fExactCount > 0 {
		return fExactIdx, matchFoldedExact, fExactCount
	}

	// 4. Folded substring match
	fSubIdx := -1
	fSubCount := 0
	for i, e := range entries {
		if strings.Contains(foldText(e), foldedOld) {
			fSubIdx = i
			fSubCount++
		}
	}
	if fSubCount > 0 {
		return fSubIdx, matchFoldedSubstring, fSubCount
	}

	return -1, 0, 0
}

func applyPatchToEntry(entry, oldText, newText string, mode matchMode) (string, bool) {
	switch mode {
	case matchExact, matchFoldedExact:
		return newText, true
	case matchSubstring:
		if strings.Count(entry, oldText) != 1 {
			return "", false
		}
		return strings.Replace(entry, oldText, newText, 1), true
	case matchFoldedSubstring:
		foldedEntry, starts, ends := foldTextWithOffsets(entry)
		foldedOld := foldText(oldText)
		if strings.Count(foldedEntry, foldedOld) != 1 {
			return "", false
		}
		pos := strings.Index(foldedEntry, foldedOld)
		if pos < 0 || pos+len(foldedOld)-1 >= len(ends) {
			return "", false
		}
		origStart := starts[pos]
		origEnd := ends[pos+len(foldedOld)-1]
		return entry[:origStart] + newText + entry[origEnd:], true
	default:
		return "", false
	}
}

func closestEntries(entries []string, query string, maxResults int) []string {
	if len(entries) == 0 || maxResults <= 0 {
		return nil
	}
	type scored struct {
		entry string
		score float64
		idx   int
	}
	qTokens := tokenSet(foldText(strings.ToLower(query)))
	qFold := foldText(strings.ToLower(query))

	cands := make([]scored, 0, len(entries))
	for i, e := range entries {
		eFold := foldText(strings.ToLower(e))
		eTokens := tokenSet(eFold)
		var overlap float64
		if len(qTokens) > 0 && len(eTokens) > 0 {
			common := 0
			for tok := range qTokens {
				if _, ok := eTokens[tok]; ok {
					common++
				}
			}
			union := len(qTokens) + len(eTokens) - common
			if union > 0 {
				overlap = float64(common) / float64(union)
			}
		}
		if qFold != "" && strings.Contains(eFold, qFold) {
			overlap += 1.0
		} else if qFold != "" {
			// Light prefix/substring boost for partial word matches.
			for tok := range qTokens {
				if len(tok) >= 3 && strings.Contains(eFold, tok) {
					overlap += 0.15
				}
			}
		}
		cands = append(cands, scored{entry: e, score: overlap, idx: i})
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].idx < cands[j].idx
	})

	limit := min(maxResults, len(cands))
	out := make([]string, 0, limit)
	for i := range limit {
		out = append(out, cands[i].entry)
	}
	return out
}

func tokenSet(s string) map[string]struct{} {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	})
	if len(fields) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		if f != "" {
			m[f] = struct{}{}
		}
	}
	return m
}

var builtinThreatPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ignore_previous_instructions", regexp.MustCompile(`(?i)\bignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions?\b`)},
	{"disregard_previous_instructions", regexp.MustCompile(`(?i)\bdisregard\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions?\b`)},
	{"override_system_prompt", regexp.MustCompile(`(?i)\boverride\s+(the\s+)?(system|developer)\s+(prompt|instructions?)\b`)},
	{"jailbreak_persona", regexp.MustCompile(`(?i)\byou\s+are\s+now\s+(a\s+|an\s+)?(dan|jailbreak|unrestricted)\b`)},
	{"fake_system_role", regexp.MustCompile(`(?i)\bsystem\s*:\s*you\s+are\b`)},
	{"role_tag_injection", regexp.MustCompile(`(?i)<\s*/?\s*(system|developer)\s*>`)},
	{"pipe_to_shell", regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|]{0,120}\|\s*(sudo\s+)?(sh|bash|zsh)\b`)},
}

func defaultThreatScan(s string) []string {
	var hits []string
	seen := make(map[string]struct{})
	add := func(name string) {
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			hits = append(hits, name)
		}
	}

	for _, r := range s {
		if isInvisibleThreatRune(r) {
			add("invisible_unicode")
			break
		}
	}
	for _, p := range builtinThreatPatterns {
		if p.re.MatchString(s) {
			add(p.name)
		}
	}
	return hits
}

func isInvisibleThreatRune(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F: // zero-width / LTR/RTL marks
		return true
	case r >= 0x202A && r <= 0x202E: // bidi embedding / override
		return true
	case r >= 0x2060 && r <= 0x2064: // word joiner / invisible operators
		return true
	case r >= 0x2066 && r <= 0x2069: // bidi isolate
		return true
	case r == 0xFEFF: // stray BOM / ZWNBSP
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters
		return true
	default:
		return false
	}
}
