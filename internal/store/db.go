package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// timestampLayout is fixed-width UTC RFC3339 with nanoseconds so SQLite lexicographical
// ordering (ORDER BY updated_at DESC) matches chronological order even on exact seconds.
const timestampLayout = "2006-01-02T15:04:05.000000000Z"

func nowUTC() string {
	return time.Now().UTC().Format(timestampLayout)
}

func sqliteFileURIPath(path string) string {
	p := strings.ReplaceAll(filepath.ToSlash(path), `\`, "/")
	// Windows drive-letter paths (e.g. "D:/TeleSense/.telesense/hub.db") must start
	// with "/" so url.URL produces "file:///D:/..." instead of "file:D:/..." which
	// SQLite rejects with "invalid uri authority: D:".
	if len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
		return "/" + p
	}
	return p
}

func buildSQLiteDSN(path string) string {
	u := url.URL{
		Scheme:   "file",
		Path:     sqliteFileURIPath(path),
		RawQuery: "_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)",
	}
	return u.String()
}

//go:embed schema.sql
var schemaSQL string

// DB wraps the SQLite hub database.
type DB struct {
	sql *sql.DB
}

// Open opens or creates the SQLite hub database at path with WAL, FULL sync,
// busy_timeout(5000), foreign_keys(ON), owner-only 0600 permissions, and MaxOpenConns(1).
func Open(path string) (*DB, error) {
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to open symlink store file %s", p)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	dsn := buildSQLiteDSN(path)
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	sqldb.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := sqldb.Exec(p); err != nil {
			_ = sqldb.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	if _, err := sqldb.Exec(schemaSQL); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	// Enforce owner-only 0600 permissions on hub.db and its WAL/SHM sidecars.
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			_ = os.Chmod(p, 0o600)
		}
	}

	return &DB{sql: sqldb}, nil
}

func buildSQLiteReadOnlyDSN(path string) string {
	u := url.URL{
		Scheme:   "file",
		Path:     sqliteFileURIPath(path),
		RawQuery: "mode=ro&_pragma=busy_timeout(2000)",
	}
	return u.String()
}

// OpenReadOnly opens an existing SQLite database in read-only mode without
// altering journal_mode, synchronous settings, or running schema DDL.
func OpenReadOnly(path string) (*DB, error) {
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to open symlink store file %s", p)
		}
	}
	dsn := buildSQLiteReadOnlyDSN(path)
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite read-only %s: %w", path, err)
	}
	sqldb.SetMaxOpenConns(1)
	if err := sqldb.Ping(); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("ping sqlite read-only %s: %w", path, err)
	}
	return &DB{sql: sqldb}, nil
}

// Close closes the underlying database connection.
func (d *DB) Close() error {
	if d == nil || d.sql == nil {
		return nil
	}
	return d.sql.Close()
}

// SQL exposes the underlying *sql.DB for advanced queries or tests.
func (d *DB) SQL() *sql.DB {
	return d.sql
}

// CheckpointAndSync runs PRAGMA wal_checkpoint(TRUNCATE), verifies busy == 0,
// and runs PRAGMA quick_check.
func (d *DB) CheckpointAndSync(ctx context.Context) error {
	var busy, logPages, checkpointed int
	if err := d.sql.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE);").Scan(&busy, &logPages, &checkpointed); err != nil {
		return fmt.Errorf("wal_checkpoint(TRUNCATE): %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("wal_checkpoint busy=%d (log=%d checkpointed=%d)", busy, logPages, checkpointed)
	}

	var check string
	if err := d.sql.QueryRowContext(ctx, "PRAGMA quick_check;").Scan(&check); err != nil {
		return fmt.Errorf("quick_check: %w", err)
	}
	if check != "ok" {
		return fmt.Errorf("quick_check failed: %s", check)
	}
	return nil
}

// SetMeta stores a key-value pair in kv_meta (e.g. owner_user_id, active_engine, pairing_code).
func (d *DB) SetMeta(ctx context.Context, key, value string) error {
	now := nowUTC()
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO kv_meta(key, value, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, now,
	)
	return err
}

// GetMeta retrieves a value from kv_meta. Returns ("", false, nil) if not found.
func (d *DB) GetMeta(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := d.sql.QueryRowContext(ctx, `SELECT value FROM kv_meta WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

// ListSessions returns up to limit sessions ordered by most recently updated first.
// If limit <= 0, defaults to 20.
func (d *DB) ListSessions(ctx context.Context, limit int) ([]Session, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.sql.QueryContext(ctx,
		`SELECT id, engine, project, native_path, junction_path, status, title, created_at, updated_at
		 FROM sessions ORDER BY updated_at DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Session
	for rows.Next() {
		var s Session
		if err := rows.Scan(&s.ID, &s.Engine, &s.Project, &s.NativePath, &s.JunctionPath, &s.Status, &s.Title, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
