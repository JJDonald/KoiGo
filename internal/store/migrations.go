package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// CurrentSchemaVersion is the latest SQLite schema version supported by this binary.
const CurrentSchemaVersion = 2

type migration struct {
	version int
	stmts   []string
}

var schemaMigrations = []migration{
	{
		version: 1,
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS schema_migrations (
				version INTEGER PRIMARY KEY,
				applied_at INTEGER NOT NULL
			);`,
			`CREATE TABLE tasks (
				id TEXT PRIMARY KEY,
				owner_id TEXT NOT NULL,
				idem_hash TEXT NOT NULL,
				request_hash TEXT NOT NULL,
				mode TEXT NOT NULL CHECK(mode IN ('ping','speed')),
				public_options_json TEXT NOT NULL,
				status TEXT NOT NULL CHECK(status IN ('queued','running','succeeded','partial','failed','cancelled','interrupted')),
				cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1)),
				seq INTEGER NOT NULL DEFAULT 0 CHECK(seq >= 0),
				summary_json TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				started_at INTEGER,
				finished_at INTEGER,
				reason_code TEXT NOT NULL DEFAULT '',
				UNIQUE(owner_id, idem_hash)
			);`,
			`CREATE TABLE units (
				id TEXT PRIMARY KEY,
				task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
				ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
				backend_id TEXT NOT NULL,
				status TEXT NOT NULL CHECK(status IN ('queued','running','succeeded','partial','failed','cancelled','interrupted')),
				protocol_status TEXT,
				started_at INTEGER,
				finished_at INTEGER,
				final_frame_received INTEGER NOT NULL DEFAULT 0 CHECK(final_frame_received IN (0,1)),
				final_frame_incomplete INTEGER NOT NULL DEFAULT 0 CHECK(final_frame_incomplete IN (0,1)),
				remote_cancel_confirmed INTEGER NOT NULL DEFAULT 0 CHECK(remote_cancel_confirmed IN (0,1)),
				stats_json TEXT NOT NULL,
				reason_code TEXT NOT NULL DEFAULT '',
				UNIQUE(task_id, backend_id),
				UNIQUE(task_id, ordinal)
			);`,
			`CREATE TABLE slots (
				unit_id TEXT NOT NULL REFERENCES units(id) ON DELETE CASCADE,
				input_index INTEGER NOT NULL CHECK(input_index >= 0),
				display_alias TEXT NOT NULL,
				status TEXT NOT NULL CHECK(status IN ('pending','completed','node_failed','conflict','missing')),
				usable INTEGER NOT NULL DEFAULT 0 CHECK(usable IN (0,1)),
				metrics_json TEXT NOT NULL,
				reason_code TEXT NOT NULL DEFAULT '',
				updated_at INTEGER NOT NULL,
				PRIMARY KEY(unit_id, input_index)
			);`,
			`CREATE TABLE events (
				task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
				seq INTEGER NOT NULL CHECK(seq >= 1),
				kind TEXT NOT NULL,
				public_delta_json TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				PRIMARY KEY(task_id, seq)
			);`,
			`CREATE TABLE quota_daily (
				owner_id TEXT NOT NULL,
				utc_day TEXT NOT NULL,
				nodes_reserved INTEGER NOT NULL CHECK(nodes_reserved >= 0),
				nodes_used INTEGER NOT NULL CHECK(nodes_used >= 0),
				work_reserved INTEGER NOT NULL CHECK(work_reserved >= 0),
				work_used INTEGER NOT NULL CHECK(work_used >= 0),
				PRIMARY KEY(owner_id, utc_day)
			);`,
			`CREATE TABLE quota_units (
				unit_id TEXT PRIMARY KEY REFERENCES units(id) ON DELETE CASCADE,
				owner_id TEXT NOT NULL,
				utc_day TEXT NOT NULL,
				node_cost INTEGER NOT NULL CHECK(node_cost >= 0),
				work_cost INTEGER NOT NULL CHECK(work_cost >= 0),
				state TEXT NOT NULL CHECK(state IN ('reserved','used','released')),
				FOREIGN KEY(owner_id, utc_day) REFERENCES quota_daily(owner_id, utc_day)
			);`,
		},
	},
	{
		version: 2,
		stmts: []string{
			`CREATE INDEX IF NOT EXISTS idx_tasks_owner_created ON tasks(owner_id, created_at DESC, id DESC);`,
			`CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks(status, created_at);`,
			`CREATE INDEX IF NOT EXISTS idx_units_backend_status_task ON units(backend_id, status, task_id);`,
		},
	},
}

func runMigrations(ctx context.Context, db *sql.DB) error {
	return runMigrationSet(ctx, db, schemaMigrations)
}

func runMigrationSet(ctx context.Context, db *sql.DB, list []migration) error {
	// Ensure migration metadata table exists before checking version.
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);`); err != nil {
		return fmt.Errorf("init schema_migrations: %w", err)
	}

	var currentVersion int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&currentVersion); err != nil {
		return fmt.Errorf("read current schema version: %w", err)
	}

	maxSupported := 0
	for _, m := range list {
		if m.version > maxSupported {
			maxSupported = m.version
		}
	}
	if currentVersion > maxSupported {
		return fmt.Errorf("%w: db=%d supported=%d", ErrSchemaVersionTooNew, currentVersion, maxSupported)
	}

	for _, m := range list {
		if m.version <= currentVersion {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration v%d: %w", m.version, err)
		}
		for _, stmt := range m.stmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("apply migration v%d: %w", m.version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, time.Now().UTC().UnixMilli()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration v%d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration v%d: %w", m.version, err)
		}
		currentVersion = m.version
	}
	return nil
}
