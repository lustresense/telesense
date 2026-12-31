package app

import (
	"context"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lustresense/telesense/internal/store"
	"github.com/lustresense/telesense/internal/telegram"
)

func shortSessionID(id string) string {
	r := []rune(strings.TrimSpace(id))
	if len(r) <= 12 {
		return string(r)
	}
	return string(r[:8]) + "…"
}

// BuildDashboardMarkup builds the main interactive inline keyboard dashboard.
func BuildDashboardMarkup(reasoningOn bool) telegram.InlineKeyboardMarkup {
	return BuildDashboardMarkupForEngine(reasoningOn, "agy")
}

// BuildDashboardMarkupForEngine builds the interactive inline keyboard dashboard,
// hiding the AGY-only Usage button when another engine (such as omp) is active.
func BuildDashboardMarkupForEngine(reasoningOn bool, engine string) telegram.InlineKeyboardMarkup {
	reasonBtn := "💭 Reasoning: OFF"
	if reasoningOn {
		reasonBtn = "💭 Reasoning: ON"
	}
	modelRow := []telegram.InlineKeyboardButton{
		{Text: "🧠 Model", CallbackData: "ts:model"},
	}
	if strings.EqualFold(strings.TrimSpace(engine), "agy") {
		modelRow = append(modelRow, telegram.InlineKeyboardButton{Text: "📈 Usage", CallbackData: "ts:usage"})
	}
	return telegram.InlineKeyboardMarkup{
		InlineKeyboard: [][]telegram.InlineKeyboardButton{
			{
				{Text: "🆕 New", CallbackData: "ts:new"},
				{Text: "🛑 Stop", CallbackData: "ts:stop"},
			},
			{
				{Text: "📁 Project", CallbackData: "ts:project"},
				{Text: "📚 Sessions", CallbackData: "ts:sessions"},
			},
			modelRow,
			{
				{Text: "📌 Rules", CallbackData: "ts:rules"},
				{Text: "🧰 Skills", CallbackData: "ts:skills"},
			},
			{
				{Text: reasonBtn, CallbackData: "ts:reason"},
				{Text: "🤖 Agents", CallbackData: "ts:agents"},
				{Text: "🔄 Refresh", CallbackData: "ts:menu"},
			},
		},
	}
}

// BuildAgentsMarkup builds the inline keyboard for the /agents status view.
func BuildAgentsMarkup() telegram.InlineKeyboardMarkup {
	return telegram.InlineKeyboardMarkup{
		InlineKeyboard: [][]telegram.InlineKeyboardButton{
			{
				{Text: "🔄 Refresh", CallbackData: "ts:agents"},
				{Text: "⬅️ Menu", CallbackData: "ts:menu"},
			},
		},
	}
}

// BuildSessionsView builds the sessions list text and inline keyboard from store.DB,
// displaying an `[engine]` badge for each session.
func BuildSessionsView(ctx context.Context, db *store.DB, project, activeSessionID string, limit int) (string, telegram.InlineKeyboardMarkup) {
	if limit <= 0 || limit > 8 {
		limit = 8
	}
	var sessions []store.Session
	if db != nil {
		if list, err := db.ListSessions(ctx, limit); err == nil {
			sessions = list
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "📚 <b>Sesi Tersimpan</b> · <code>%s</code>\n", html.EscapeString(project))
	if len(sessions) == 0 {
		b.WriteString("\n<i>Belum ada sesi tersimpan.</i>\n")
	} else {
		b.WriteString("\n<blockquote>")
		for i, s := range sessions {
			badge := "▶️"
			if s.ID == activeSessionID {
				badge = "✅"
			}
			title := strings.TrimSpace(s.Title)
			if title == "" {
				title = shortSessionID(s.ID)
			}
			fmt.Fprintf(&b, "%s <b>#%d</b> [<code>%s</code>] %s <i>(%s)</i>\n",
				badge, i+1, html.EscapeString(s.Engine), html.EscapeString(title), html.EscapeString(s.Status))
		}
		b.WriteString("</blockquote>\n")
	}

	var rows [][]telegram.InlineKeyboardButton
	var curRow []telegram.InlineKeyboardButton
	for _, s := range sessions {
		prefix := "▶️"
		if s.ID == activeSessionID {
			prefix = "✅"
		}
		btn := telegram.InlineKeyboardButton{
			Text:         fmt.Sprintf("%s [%s] %s", prefix, s.Engine, shortSessionID(s.ID)),
			CallbackData: fmt.Sprintf("ts:resume:%s", s.ID),
		}
		curRow = append(curRow, btn)
		if len(curRow) == 2 {
			rows = append(rows, curRow)
			curRow = nil
		}
	}
	if len(curRow) > 0 {
		rows = append(rows, curRow)
	}
	rows = append(rows, []telegram.InlineKeyboardButton{
		{Text: "🆕 Sesi Baru", CallbackData: "ts:new"},
		{Text: "⬅️ Menu", CallbackData: "ts:menu"},
	})
	return strings.TrimSpace(b.String()), telegram.InlineKeyboardMarkup{InlineKeyboard: rows}
}

// BuildModelView builds the model selector view reading the current model from store.DB kv_meta.
func BuildModelView(ctx context.Context, db *store.DB, metaKey string) (string, telegram.InlineKeyboardMarkup) {
	text, markup, _ := BuildModelViewForEngine(ctx, db, metaKey, "agy", ModelCatalog{Engine: "agy"})
	return text, markup
}

// BuildModelViewForEngine builds the dynamic model selector view for any engine using its
// discovered ModelCatalog, returning the displayed model slice for callback index resolution.
func BuildModelViewForEngine(ctx context.Context, db *store.DB, metaKey, engine string, catalog ModelCatalog) (string, telegram.InlineKeyboardMarkup, []DiscoveredModel) {
	eng := strings.ToLower(strings.TrimSpace(engine))
	if eng == "" {
		eng = strings.ToLower(strings.TrimSpace(catalog.Engine))
	}
	if eng == "" {
		eng = "agy"
	}

	cur := "default"
	if db != nil && metaKey != "" {
		if v, ok, err := db.GetMeta(ctx, metaKey); err == nil && ok && strings.TrimSpace(v) != "" {
			cur = strings.TrimSpace(v)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "🧠 <b>Pemilih Model</b> · <code>%s</code>\n<b>Aktif:</b> <code>%s</code>",
		html.EscapeString(eng), html.EscapeString(cur))
	if len(catalog.Models) > 0 {
		src := strings.TrimSpace(catalog.Source)
		if src == "" {
			src = "auto"
		}
		fmt.Fprintf(&b, "\n<i>Ditemukan %d model (%s) · pilih cepat atau kirim <code>/model &lt;alias&gt;</code></i>",
			len(catalog.Models), html.EscapeString(src))
	} else {
		b.WriteString("\n<i>Pilih cepat di bawah atau kirim <code>/model &lt;alias&gt;</code></i>")
	}

	var rows [][]telegram.InlineKeyboardButton
	var shown []DiscoveredModel

	if len(catalog.Models) > 0 {
		limit := len(catalog.Models)
		if limit > 8 {
			limit = 8
		}
		shown = make([]DiscoveredModel, 0, limit)
		var curRow []telegram.InlineKeyboardButton
		for i := 0; i < limit; i++ {
			m := catalog.Models[i]
			shown = append(shown, m)
			label := strings.TrimSpace(m.Label)
			if label == "" {
				label = m.ID
			}
			btnText := label
			if strings.EqualFold(cur, m.ID) {
				btnText = "✅ " + label
			}
			curRow = append(curRow, telegram.InlineKeyboardButton{
				Text:         btnText,
				CallbackData: fmt.Sprintf("ts:midx:%d", i+1),
			})
			if len(curRow) == 2 {
				rows = append(rows, curRow)
				curRow = nil
			}
		}
		if len(curRow) > 0 {
			rows = append(rows, curRow)
		}
	} else if eng == "agy" {
		rows = append(rows,
			[]telegram.InlineKeyboardButton{
				{Text: "Sonnet High", CallbackData: "ts:mset:sonnet high"},
				{Text: "Opus High", CallbackData: "ts:mset:opus high"},
			},
			[]telegram.InlineKeyboardButton{
				{Text: "Neon High", CallbackData: "ts:mset:neon high"},
				{Text: "Hydrogen High", CallbackData: "ts:mset:hydrogen high"},
			},
			[]telegram.InlineKeyboardButton{
				{Text: "Carbon High", CallbackData: "ts:mset:carbon high"},
				{Text: "Orchestrator", CallbackData: "ts:mset:orchestrator"},
			},
		)
	}

	rows = append(rows,
		[]telegram.InlineKeyboardButton{
			{Text: "♻️ Default", CallbackData: "ts:mset:default"},
			{Text: "🔄 Refresh", CallbackData: "ts:mrefresh"},
		},
		[]telegram.InlineKeyboardButton{
			{Text: "📋 List CLI", CallbackData: "ts:mlist"},
			{Text: "⬅️ Menu", CallbackData: "ts:menu"},
		},
	)

	return b.String(), telegram.InlineKeyboardMarkup{InlineKeyboard: rows}, shown
}

// BuildProjectView builds the project picker text and inline keyboard from detected project roots.
func BuildProjectView(projectsDir, homeDir, project, workDir string, limit int) (string, telegram.InlineKeyboardMarkup, []ProjectCandidate) {
	if limit <= 0 {
		limit = 10
	}
	cands := ListCandidateProjects(projectsDir, homeDir, limit)

	var b strings.Builder
	fmt.Fprintf(&b, "📁 <b>Workspace Topic</b>\n<blockquote><b>Project:</b> <code>%s</code>\n<b>Folder:</b> <code>%s</code></blockquote>\n",
		html.EscapeString(project), html.EscapeString(workDir))
	if len(cands) > 0 {
		b.WriteString("\n<i>Pilih cepat di bawah atau kirim <code>/cd &lt;path&gt;</code></i>")
	} else {
		b.WriteString("\n<i>Kirim <code>/cd &lt;path_folder&gt;</code> untuk mengikat thread ini ke folder repo khusus.</i>")
	}

	var rows [][]telegram.InlineKeyboardButton
	var curRow []telegram.InlineKeyboardButton
	cleanActive := filepath.Clean(workDir)
	for i, c := range cands {
		prefix := "📁"
		if filepath.Clean(c.Path) == cleanActive {
			prefix = "✅"
		}
		curRow = append(curRow, telegram.InlineKeyboardButton{
			Text:         fmt.Sprintf("%s %s", prefix, c.Name),
			CallbackData: fmt.Sprintf("ts:pset:%d", i+1),
		})
		if len(curRow) == 2 {
			rows = append(rows, curRow)
			curRow = nil
		}
	}
	if len(curRow) > 0 {
		rows = append(rows, curRow)
	}
	rows = append(rows, []telegram.InlineKeyboardButton{
		{Text: "🏠 Reset Home", CallbackData: "ts:preset"},
		{Text: "⬅️ Menu", CallbackData: "ts:menu"},
	})
	return b.String(), telegram.InlineKeyboardMarkup{InlineKeyboard: rows}, cands
}

// BuildRulesView builds the Telegram HTML view for active pinned rules, scope summary, and prefix hash health.
func BuildRulesView(rulesSummary string, prefixHash string, bytesUsed int, maxBytes int) (string, telegram.InlineKeyboardMarkup) {
	var b strings.Builder
	b.WriteString("📌 <b>Pinned Rules &amp; Prefix Health</b>\n")

	hash := strings.TrimSpace(prefixHash)
	if hash == "" {
		hash = "none"
	}
	b.WriteString("<blockquote>")
	fmt.Fprintf(&b, "<b>Prefix Hash:</b> <code>%s</code>\n", html.EscapeString(hash))

	if maxBytes > 0 {
		fmt.Fprintf(&b, "<b>Budget:</b> <code>%d / %d bytes</code>\n", bytesUsed, maxBytes)
	} else if bytesUsed > 0 {
		fmt.Fprintf(&b, "<b>Size:</b> <code>%d bytes</code>\n", bytesUsed)
	}
	b.WriteString("</blockquote>\n\n")

	summary := strings.TrimSpace(rulesSummary)
	if summary == "" {
		b.WriteString("<i>Belum ada aturan aktif (pinned) di <code>~/.telesense/RULES.md</code>.</i>")
	} else {
		b.WriteString(html.EscapeString(summary))
	}

	markup := telegram.InlineKeyboardMarkup{
		InlineKeyboard: [][]telegram.InlineKeyboardButton{
			{
				{Text: "🧰 Skills", CallbackData: "ts:skills"},
				{Text: "🔄 Refresh", CallbackData: "ts:rules"},
			},
			{
				{Text: "⬅️ Menu", CallbackData: "ts:menu"},
			},
		},
	}
	return strings.TrimSpace(b.String()), markup
}

// BuildSkillsView builds the Telegram HTML view for installed skills under skillsDir,
// grouping nested category folders with their SKILL.md counts.
func BuildSkillsView(skillsDir string) (string, telegram.InlineKeyboardMarkup) {
	markup := telegram.InlineKeyboardMarkup{
		InlineKeyboard: [][]telegram.InlineKeyboardButton{
			{
				{Text: "📌 Rules", CallbackData: "ts:rules"},
				{Text: "🔄 Refresh", CallbackData: "ts:skills"},
			},
			{
				{Text: "⬅️ Menu", CallbackData: "ts:menu"},
			},
		},
	}

	entries, err := os.ReadDir(skillsDir)
	if err != nil || len(entries) == 0 {
		return "🧰 <b>Installed Skills</b>\n\n<i>Belum ada skill terpasang di <code>~/.telesense/skills/</code>.</i>", markup
	}

	type skillEntry struct {
		name      string
		nestedCnt int
	}
	var items []skillEntry
	totalSkills := 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		nested := 0
		if e.IsDir() {
			subPath := filepath.Join(skillsDir, name)
			if _, err := os.Stat(filepath.Join(subPath, "SKILL.md")); err == nil {
				totalSkills++
			} else if subEntries, err := os.ReadDir(subPath); err == nil {
				for _, se := range subEntries {
					if se.IsDir() && !strings.HasPrefix(se.Name(), ".") {
						if _, err := os.Stat(filepath.Join(subPath, se.Name(), "SKILL.md")); err == nil {
							nested++
							totalSkills++
						}
					}
				}
			}
		}
		items = append(items, skillEntry{name: name, nestedCnt: nested})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })

	if len(items) == 0 {
		return "🧰 <b>Installed Skills</b>\n\n<i>Belum ada skill terpasang di <code>~/.telesense/skills/</code>.</i>", markup
	}

	var b strings.Builder
	if totalSkills > len(items) {
		fmt.Fprintf(&b, "🧰 <b>Installed Skills</b> · <code>%d folder · %d skill</code>\n\n<blockquote>", len(items), totalSkills)
	} else {
		fmt.Fprintf(&b, "🧰 <b>Installed Skills</b> · <code>%d skill</code>\n\n<blockquote>", len(items))
	}
	for _, it := range items {
		if it.nestedCnt > 0 {
			fmt.Fprintf(&b, "• <code>%s</code> <i>(%d)</i>\n", html.EscapeString(it.name), it.nestedCnt)
		} else {
			fmt.Fprintf(&b, "• <code>%s</code>\n", html.EscapeString(it.name))
		}
	}
	b.WriteString("</blockquote>\n\n<i>Folder: <code>~/.telesense/skills/</code></i>")
	return strings.TrimSpace(b.String()), markup
}
