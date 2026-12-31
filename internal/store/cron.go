package store

import (
	"context"

	"github.com/google/uuid"
)

// CronJob represents a scheduled job persisted in hub.db.
type CronJob struct {
	ID        string
	Name      string
	Schedule  string
	Command   string
	Enabled   bool
	LastRunAt string
	NextRunAt string
	CreatedAt string
}

// CreateCronJob inserts a new cron job record.
func (d *DB) CreateCronJob(ctx context.Context, j *CronJob) error {
	if j.ID == "" {
		j.ID = uuid.NewString()
	}
	if j.CreatedAt == "" {
		j.CreatedAt = nowUTC()
	}
	enabled := 0
	if j.Enabled {
		enabled = 1
	}
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO cron_jobs(id, name, schedule, command, enabled, last_run_at, next_run_at, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		j.ID, j.Name, j.Schedule, j.Command, enabled, j.LastRunAt, j.NextRunAt, j.CreatedAt,
	)
	return err
}

// ListCronJobs returns all cron jobs ordered by name.
func (d *DB) ListCronJobs(ctx context.Context) ([]CronJob, error) {
	rows, err := d.sql.QueryContext(ctx,
		`SELECT id, name, schedule, command, enabled, last_run_at, next_run_at, created_at
		 FROM cron_jobs ORDER BY name ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []CronJob
	for rows.Next() {
		var j CronJob
		var enabled int
		if err := rows.Scan(&j.ID, &j.Name, &j.Schedule, &j.Command, &enabled, &j.LastRunAt, &j.NextRunAt, &j.CreatedAt); err != nil {
			return nil, err
		}
		j.Enabled = enabled != 0
		out = append(out, j)
	}
	return out, rows.Err()
}
