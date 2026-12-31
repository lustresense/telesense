package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// PendingApproval represents an operator approval request stored in hub.db.
type PendingApproval struct {
	ID         string
	SessionID  string
	Kind       string
	Summary    string
	Payload    string
	Status     string
	CreatedAt  string
	ResolvedAt string
}

// CreatePendingApproval inserts a new approval request.
func (d *DB) CreatePendingApproval(ctx context.Context, a *PendingApproval) error {
	if a.ID == "" {
		a.ID = uuid.NewString()
	}
	if a.Status == "" {
		a.Status = "pending"
	}
	if a.CreatedAt == "" {
		a.CreatedAt = nowUTC()
	}
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO pending_approvals(id, session_id, kind, summary, payload, status, created_at, resolved_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.SessionID, a.Kind, a.Summary, a.Payload, a.Status, a.CreatedAt, a.ResolvedAt,
	)
	return err
}

// ResolveApproval sets the status and resolved_at timestamp for a pending approval request.
func (d *DB) ResolveApproval(ctx context.Context, id, status string) error {
	now := nowUTC()
	res, err := d.sql.ExecContext(ctx,
		`UPDATE pending_approvals SET status = ?, resolved_at = ? WHERE id = ? AND status = 'pending'`,
		status, now, id,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("approval %q not found or already resolved", id)
	}
	return nil
}
