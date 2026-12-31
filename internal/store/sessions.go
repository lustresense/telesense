package store

import (
	"context"

	"github.com/google/uuid"
)

const (
	SessionStatusLive       = "live"
	SessionStatusIdleReaped = "idle_reaped"
	SessionStatusAbsorbing  = "absorbing"
	SessionStatusAbsorbed   = "absorbed"
)

// Session represents a TeleSense conversation session.
type Session struct {
	ID           string
	Engine       string
	Project      string
	NativePath   string
	JunctionPath string
	Status       string
	Title        string
	CreatedAt    string
	UpdatedAt    string
}

// CreateSession inserts a new session row. If ID or Status is empty, defaults are applied.
func (d *DB) CreateSession(ctx context.Context, s *Session) error {
	if s.ID == "" {
		s.ID = uuid.NewString()
	}
	if s.Status == "" {
		s.Status = SessionStatusLive
	}
	now := nowUTC()
	if s.CreatedAt == "" {
		s.CreatedAt = now
	}
	s.UpdatedAt = now
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO sessions(id, engine, project, native_path, junction_path, status, title, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.Engine, s.Project, s.NativePath, s.JunctionPath, s.Status, s.Title, s.CreatedAt, s.UpdatedAt,
	)
	return err
}

// GetSession retrieves a session by ID.
func (d *DB) GetSession(ctx context.Context, id string) (*Session, error) {
	s := &Session{}
	err := d.sql.QueryRowContext(ctx,
		`SELECT id, engine, project, native_path, junction_path, status, title, created_at, updated_at
		 FROM sessions WHERE id = ?`, id,
	).Scan(&s.ID, &s.Engine, &s.Project, &s.NativePath, &s.JunctionPath, &s.Status, &s.Title, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// UpdateSessionStatus updates a session's lifecycle status.
func (d *DB) UpdateSessionStatus(ctx context.Context, id, status string) error {
	now := nowUTC()
	_, err := d.sql.ExecContext(ctx,
		`UPDATE sessions SET status = ?, updated_at = ? WHERE id = ?`,
		status, now, id,
	)
	return err
}
