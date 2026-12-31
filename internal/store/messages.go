package store

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"
)

// Message represents a persisted message inside a session.
type Message struct {
	ID        int64
	SessionID string
	Seq       int
	Role      string
	Content   string
	CreatedAt string
}

// MessageSearchOpts configures filtered FTS5 message search.
type MessageSearchOpts struct {
	Query            string
	ExcludeSessionID string
	Limit            int
	MaxContentRunes  int
}

// MessageSearchHit represents a deduplicated FTS5 search hit for a session.
type MessageSearchHit struct {
	SessionID string
	Role      string
	Snippet   string
	CreatedAt string
	Seq       int
}

// AppendMessage inserts a message with an explicit (session_id, seq) pair.
func (d *DB) AppendMessage(ctx context.Context, m *Message) error {
	if m.CreatedAt == "" {
		m.CreatedAt = nowUTC()
	}
	res, err := d.sql.ExecContext(ctx,
		`INSERT INTO messages(session_id, seq, role, content, created_at) VALUES(?, ?, ?, ?, ?)`,
		m.SessionID, m.Seq, m.Role, m.Content, m.CreatedAt,
	)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err == nil {
		m.ID = id
	}
	return nil
}

// ListMessages returns messages for a session ordered by seq ascending.
func (d *DB) ListMessages(ctx context.Context, sessionID string) ([]Message, error) {
	rows, err := d.sql.QueryContext(ctx,
		`SELECT id, session_id, seq, role, content, created_at
		 FROM messages WHERE session_id = ? ORDER BY seq ASC`, sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.SessionID, &m.Seq, &m.Role, &m.Content, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListRecentMessages returns the most recent messages for a session ordered by seq ascending.
// If limit <= 0, it defaults to 50.
func (d *DB) ListRecentMessages(ctx context.Context, sessionID string, limit int) ([]Message, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.sql.QueryContext(ctx,
		`SELECT id, session_id, seq, role, content, created_at
		 FROM messages WHERE session_id = ? ORDER BY seq DESC LIMIT ?`, sessionID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.SessionID, &m.Seq, &m.Role, &m.Content, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// MaxMessageSeq returns the highest seq value for a session, or 0 if the session has no messages.
func (d *DB) MaxMessageSeq(ctx context.Context, sessionID string) (int, error) {
	var maxSeq int
	if err := d.sql.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(seq), 0) FROM messages WHERE session_id = ?`, sessionID,
	).Scan(&maxSeq); err != nil {
		return 0, err
	}
	return maxSeq, nil
}

// sanitizeFTS5Query double-quotes each whitespace-delimited token so FTS5 syntax
// characters (", -, :, *, (, )) cannot cause query syntax errors.
func sanitizeFTS5Query(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	quoted := make([]string, len(fields))
	for i, f := range fields {
		quoted[i] = `"` + strings.ReplaceAll(f, `"`, `""`) + `"`
	}
	return strings.Join(quoted, " ")
}

// SearchMessages searches message content using the messages_fts FTS5 virtual table.
func (d *DB) SearchMessages(ctx context.Context, query string, limit int) ([]Message, error) {
	if limit <= 0 {
		limit = 20
	}
	sanitized := sanitizeFTS5Query(query)
	if sanitized == "" {
		return nil, nil
	}
	rows, err := d.sql.QueryContext(ctx,
		`SELECT m.id, m.session_id, m.seq, m.role, m.content, m.created_at
		 FROM messages_fts f
		 JOIN messages m ON m.id = f.rowid
		 WHERE messages_fts MATCH ?
		 ORDER BY rank
		 LIMIT ?`, sanitized, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.SessionID, &m.Seq, &m.Role, &m.Content, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SearchMessagesFiltered searches messages_fts using FTS5 snippets, optionally excludes
// a session, deduplicates to the single top hit per session, and caps Snippet to MaxContentRunes.
func (d *DB) SearchMessagesFiltered(ctx context.Context, opts MessageSearchOpts) ([]MessageSearchHit, error) {
	if opts.Limit <= 0 {
		opts.Limit = 20
	}
	if opts.MaxContentRunes <= 0 {
		opts.MaxContentRunes = 400
	}
	sanitized := sanitizeFTS5Query(opts.Query)
	if sanitized == "" {
		return nil, nil
	}
	scanLimit := max(opts.Limit*6, 100)

	var (
		query string
		args  []any
	)
	if opts.ExcludeSessionID != "" {
		query = `SELECT m.session_id, m.role, snippet(messages_fts, 0, '>>>', '<<<', '...', 32), m.created_at, m.seq
		 FROM messages_fts f
		 JOIN messages m ON m.id = f.rowid
		 WHERE messages_fts MATCH ? AND m.session_id != ?
		 ORDER BY rank
		 LIMIT ?`
		args = []any{sanitized, opts.ExcludeSessionID, scanLimit}
	} else {
		query = `SELECT m.session_id, m.role, snippet(messages_fts, 0, '>>>', '<<<', '...', 32), m.created_at, m.seq
		 FROM messages_fts f
		 JOIN messages m ON m.id = f.rowid
		 WHERE messages_fts MATCH ?
		 ORDER BY rank
		 LIMIT ?`
		args = []any{sanitized, scanLimit}
	}

	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	seen := make(map[string]struct{}, opts.Limit)
	var out []MessageSearchHit
	for rows.Next() {
		var h MessageSearchHit
		if err := rows.Scan(&h.SessionID, &h.Role, &h.Snippet, &h.CreatedAt, &h.Seq); err != nil {
			return nil, err
		}
		if _, ok := seen[h.SessionID]; ok {
			continue
		}
		seen[h.SessionID] = struct{}{}
		h.Snippet = truncateRunes(h.Snippet, opts.MaxContentRunes)
		out = append(out, h)
		if len(out) >= opts.Limit {
			break
		}
	}
	return out, rows.Err()
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		r := []rune(s)
		return string(r[:maxRunes])
	}
	r := []rune(s)
	return string(r[:maxRunes-3]) + "..."
}

// PruneOldData enforces message retention (keeping the newest maxMessages rows)
// and deletes resolved pending_approvals older than resolvedApprovalAge.
// Returns the total number of rows deleted.
func (d *DB) PruneOldData(ctx context.Context, maxMessages int, resolvedApprovalAge time.Duration) (int64, error) {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var totalDeleted int64
	if maxMessages > 0 {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM messages
			 WHERE id NOT IN (SELECT id FROM messages ORDER BY id DESC LIMIT ?)`,
			maxMessages,
		)
		if err != nil {
			return 0, err
		}
		if n, err := res.RowsAffected(); err == nil {
			totalDeleted += n
		}
	}

	if resolvedApprovalAge > 0 {
		cutoff := time.Now().UTC().Add(-resolvedApprovalAge).Format(timestampLayout)
		res, err := tx.ExecContext(ctx,
			`DELETE FROM pending_approvals
			 WHERE status != 'pending' AND resolved_at != '' AND resolved_at < ?`,
			cutoff,
		)
		if err != nil {
			return 0, err
		}
		if n, err := res.RowsAffected(); err == nil {
			totalDeleted += n
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return totalDeleted, nil
}
