package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

const (
	DelegationPlanned   = "PLANNED"
	DelegationDelegated = "DELEGATED"
	DelegationReturned  = "RETURNED"
	DelegationVerified  = "VERIFIED"
	DelegationAccepted  = "ACCEPTED"
	DelegationBlocked   = "BLOCKED"
)

// Delegation tracks a delegated worker task across 6 states.
type Delegation struct {
	ID           string
	SessionID    string
	ParentTask   string
	WorkerEngine string
	State        string
	Payload      string
	Result       string
	CreatedAt    string
	UpdatedAt    string
}

// CreateDelegation inserts a new delegation row.
func (d *DB) CreateDelegation(ctx context.Context, del *Delegation) error {
	if del.ID == "" {
		del.ID = uuid.NewString()
	}
	if del.State == "" {
		del.State = DelegationPlanned
	}
	now := nowUTC()
	if del.CreatedAt == "" {
		del.CreatedAt = now
	}
	del.UpdatedAt = now
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO delegations(id, session_id, parent_task, worker_engine, state, payload, result, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		del.ID, del.SessionID, del.ParentTask, del.WorkerEngine, del.State, del.Payload, del.Result, del.CreatedAt, del.UpdatedAt,
	)
	return err
}

// UpdateDelegationState updates a delegation's state and result.
func (d *DB) UpdateDelegationState(ctx context.Context, id, state, result string) error {
	now := nowUTC()
	_, err := d.sql.ExecContext(ctx,
		`UPDATE delegations SET state = ?, result = ?, updated_at = ? WHERE id = ?`,
		state, result, now, id,
	)
	return err
}

// UpdateDelegationStateIf atomically transitions a delegation's state and result only when its current state matches expectedState.
func (d *DB) UpdateDelegationStateIf(ctx context.Context, id, expectedState, nextState, result string) error {
	now := nowUTC()
	res, err := d.sql.ExecContext(ctx,
		`UPDATE delegations SET state = ?, result = ?, updated_at = ? WHERE id = ? AND state = ?`,
		nextState, result, now, id, expectedState,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("delegation %q not found or state is not %q", id, expectedState)
	}
	return nil
}
