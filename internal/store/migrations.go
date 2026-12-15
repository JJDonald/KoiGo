package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// CurrentSchemaVersion is the latest SQLite schema version supported by this binary.
const CurrentSchemaVersion = 9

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
	{
		version: 3,
		stmts: []string{
			`CREATE TABLE db_metadata (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL,
				updated_at INTEGER NOT NULL
			);`,
			`CREATE TABLE migration_runs (
				id TEXT PRIMARY KEY,
				plan_id TEXT NOT NULL UNIQUE,
				policy_version TEXT NOT NULL,
				schema_version INTEGER NOT NULL CHECK(schema_version >= 3),
				format_version INTEGER NOT NULL CHECK(format_version >= 1),
				data_key_id TEXT NOT NULL,
				index_key_id TEXT NOT NULL,
				key_check_digest TEXT NOT NULL,
				source_sha256 TEXT NOT NULL,
				counts_json TEXT NOT NULL,
				receipt_json TEXT NOT NULL,
				created_at INTEGER NOT NULL
			);`,
			`CREATE TABLE identities (
				id TEXT PRIMARY KEY,
				kind TEXT NOT NULL CHECK(kind IN ('tg_uid','tg_group','tg_username_pending')),
				lookup_hmac TEXT NOT NULL,
				owner_namespace_id TEXT NOT NULL UNIQUE,
				revision INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 0),
				profile_enc TEXT NOT NULL,
				source TEXT NOT NULL,
				migration_run_id TEXT REFERENCES migration_runs(id) ON DELETE RESTRICT,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL,
				UNIQUE(kind, lookup_hmac)
			);`,
			`CREATE TABLE grants (
				identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
				permission TEXT NOT NULL CHECK(permission IN ('admin','use','full_ip','invite_group')),
				enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
				source TEXT NOT NULL,
				expires_at INTEGER,
				revision INTEGER NOT NULL CHECK(revision >= 1),
				migration_run_id TEXT REFERENCES migration_runs(id) ON DELETE RESTRICT,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL,
				PRIMARY KEY(identity_id, permission)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_grants_permission_enabled ON grants(permission, enabled);`,
			`CREATE TABLE private_rules (
				id TEXT PRIMARY KEY,
				owner_identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
				name_hmac TEXT NOT NULL,
				name_fold_hmac TEXT NOT NULL,
				status TEXT NOT NULL CHECK(status IN ('active','quarantined','disabled')),
				quarantine_reason TEXT NOT NULL DEFAULT '',
				payload_enc TEXT NOT NULL,
				migration_run_id TEXT NOT NULL REFERENCES migration_runs(id) ON DELETE RESTRICT,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL,
				UNIQUE(owner_identity_id, name_hmac)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_private_rules_name_hmac ON private_rules(name_hmac);`,
			`CREATE INDEX IF NOT EXISTS idx_private_rules_name_fold_hmac ON private_rules(name_fold_hmac);`,
			`CREATE INDEX IF NOT EXISTS idx_private_rules_owner_status ON private_rules(owner_identity_id, status);`,
			`CREATE TABLE static_name_reservations (
				id TEXT PRIMARY KEY,
				kind TEXT NOT NULL CHECK(kind IN ('rule_template')),
				name_hmac TEXT NOT NULL,
				name_fold_hmac TEXT NOT NULL,
				source_ref TEXT NOT NULL,
				migration_run_id TEXT NOT NULL REFERENCES migration_runs(id) ON DELETE RESTRICT,
				created_at INTEGER NOT NULL,
				UNIQUE(kind, name_hmac)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_static_name_reservations_fold ON static_name_reservations(kind, name_fold_hmac);`,
			`CREATE TABLE grant_operations (
				id TEXT PRIMARY KEY,
				caller_id TEXT NOT NULL,
				idem_hash TEXT NOT NULL,
				request_hash TEXT NOT NULL,
				operation_type TEXT NOT NULL,
				identity_id TEXT REFERENCES identities(id) ON DELETE RESTRICT,
				permission TEXT NOT NULL DEFAULT '',
				enabled INTEGER CHECK(enabled IS NULL OR enabled IN (0,1)),
				expires_at INTEGER,
				changed INTEGER NOT NULL CHECK(changed IN (0,1)),
				result_revision INTEGER NOT NULL CHECK(result_revision >= 0),
				reason_code TEXT NOT NULL DEFAULT '',
				receipt_json TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				UNIQUE(caller_id, idem_hash)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_grant_operations_identity_created ON grant_operations(identity_id, created_at DESC);`,
		},
	},
	{
		version: 4,
		stmts: []string{
			`CREATE TABLE telegram_bot_cursors (
				bot_key_hash TEXT PRIMARY KEY,
				next_offset INTEGER NOT NULL CHECK(next_offset >= 0),
				last_update_id INTEGER NOT NULL DEFAULT 0 CHECK(last_update_id >= 0),
				updated_at INTEGER NOT NULL
			);`,
			`CREATE TABLE telegram_update_receipts (
				bot_key_hash TEXT NOT NULL,
				update_id INTEGER NOT NULL CHECK(update_id >= 0),
				update_kind TEXT NOT NULL,
				outcome TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				PRIMARY KEY(bot_key_hash, update_id)
			);`,
			`CREATE TABLE telegram_callback_receipts (
				bot_key_hash TEXT NOT NULL,
				callback_id_hash TEXT NOT NULL,
				session_id TEXT NOT NULL DEFAULT '',
				revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
				outcome TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				PRIMARY KEY(bot_key_hash, callback_id_hash)
			);`,
			`CREATE TABLE telegram_session_receipts (
				bot_key_hash TEXT NOT NULL,
				session_id TEXT NOT NULL,
				owner_id TEXT NOT NULL,
				scope_hash TEXT NOT NULL,
				revision INTEGER NOT NULL CHECK(revision >= 1),
				state TEXT NOT NULL,
				logical_key_hash TEXT NOT NULL DEFAULT '',
				delivery_status TEXT NOT NULL DEFAULT 'pending',
				expires_at INTEGER NOT NULL,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL,
				PRIMARY KEY(bot_key_hash, session_id)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_session_receipts_owner_updated ON telegram_session_receipts(owner_id, updated_at DESC);`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_update_receipts_bot_created ON telegram_update_receipts(bot_key_hash, created_at);`,
		},
	},
	{
		version: 5,
		stmts: []string{
			`CREATE TABLE telegram_origin_receipts (
				bot_key_hash TEXT NOT NULL,
				origin_key_hash TEXT NOT NULL,
				owner_id TEXT NOT NULL,
				scope_hash TEXT NOT NULL,
				session_id TEXT NOT NULL,
				state TEXT NOT NULL,
				logical_key_hash TEXT NOT NULL DEFAULT '',
				delivery_status TEXT NOT NULL DEFAULT 'pending',
				expires_at INTEGER NOT NULL,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL,
				PRIMARY KEY(bot_key_hash, origin_key_hash)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_origin_receipts_bot_session ON telegram_origin_receipts(bot_key_hash, session_id);`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_origin_receipts_bot_updated ON telegram_origin_receipts(bot_key_hash, updated_at);`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_callback_receipts_bot_created ON telegram_callback_receipts(bot_key_hash, created_at);`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_session_receipts_bot_scope ON telegram_session_receipts(bot_key_hash, scope_hash);`,
		},
	},
	{
		version: 6,
		stmts: []string{
			`ALTER TABLE telegram_origin_receipts ADD COLUMN retry_not_before INTEGER NOT NULL DEFAULT 0 CHECK(retry_not_before >= 0);`,
		},
	},
	{
		version: 7,
		stmts: []string{
			`CREATE TABLE telegram_send_backoffs (
				bot_key_hash TEXT NOT NULL,
				origin_key_hash TEXT NOT NULL,
				retry_not_before INTEGER NOT NULL CHECK(retry_not_before >= 0),
				updated_at INTEGER NOT NULL,
				PRIMARY KEY(bot_key_hash, origin_key_hash)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_send_backoffs_bot_until
				ON telegram_send_backoffs(bot_key_hash, retry_not_before);`,
		},
	},
	{
		version: 8,
		stmts: []string{
			`ALTER TABLE telegram_session_receipts ADD COLUMN task_id TEXT NOT NULL DEFAULT '';`,
			`ALTER TABLE telegram_origin_receipts ADD COLUMN task_id TEXT NOT NULL DEFAULT '';`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_session_receipts_task
				ON telegram_session_receipts(bot_key_hash, task_id);`,
			`CREATE TABLE telegram_result_deliveries (
				bot_key_hash TEXT NOT NULL,
				task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
				dest_hash TEXT NOT NULL,
				backend_id TEXT NOT NULL,
				page_index INTEGER NOT NULL CHECK(page_index >= 0),
				render_version TEXT NOT NULL,
				owner_id TEXT NOT NULL,
				delivery_status TEXT NOT NULL,
				last_seq INTEGER NOT NULL DEFAULT 0 CHECK(last_seq >= 0),
				retry_not_before INTEGER NOT NULL DEFAULT 0 CHECK(retry_not_before >= 0),
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL,
				PRIMARY KEY(bot_key_hash, task_id, dest_hash, backend_id, page_index, render_version)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_telegram_result_deliveries_owner_task
				ON telegram_result_deliveries(bot_key_hash, owner_id, task_id);`,
		},
	},
	{
		version: 9,
		stmts: []string{
			`CREATE TABLE task_scripts (
				task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
				script_id TEXT NOT NULL,
				script_type TEXT NOT NULL CHECK(script_type IN ('media','ip')),
				display_name TEXT NOT NULL,
				source_kind TEXT NOT NULL CHECK(source_kind IN ('inline','file')),
				content_sha256 TEXT NOT NULL,
				content_bytes INTEGER NOT NULL CHECK(content_bytes > 0),
				timeout_ms INTEGER NOT NULL CHECK(timeout_ms >= 0),
				rank INTEGER NOT NULL DEFAULT 0,
				ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
				PRIMARY KEY(task_id, script_id)
			);`,
			`CREATE TABLE unit_scripts (
				unit_id TEXT NOT NULL REFERENCES units(id) ON DELETE CASCADE,
				task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
				script_id TEXT NOT NULL,
				ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
				PRIMARY KEY(unit_id, script_id),
				FOREIGN KEY(task_id, script_id) REFERENCES task_scripts(task_id, script_id) ON DELETE CASCADE
			);`,
			`CREATE INDEX IF NOT EXISTS idx_task_scripts_task_ordinal
				ON task_scripts(task_id, ordinal ASC);`,
			`CREATE INDEX IF NOT EXISTS idx_unit_scripts_unit_ordinal
				ON unit_scripts(unit_id, ordinal ASC);`,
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
