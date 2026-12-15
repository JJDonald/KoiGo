package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func seedLegacyV02Rows(t *testing.T, ctx context.Context, rawDB *sql.DB, now time.Time) (utcDay, idemHash, reqHash string) {
	t.Helper()
	nowMs := now.UTC().UnixMilli()
	utcDay = now.UTC().Format("2006-01-02")
	secret := []byte("synthetic-legacy-v02-hmac-secret")
	idemHash = HMACHash(secret, "alice", "legacy-idem-1")
	reqHash = HMACHash(secret, "legacy-req-1")

	stmts := []struct {
		query string
		args  []any
	}{
		{
			`INSERT INTO quota_daily(owner_id, utc_day, nodes_reserved, nodes_used, work_reserved, work_used) VALUES('alice', ?, 0, 2, 0, 0)`,
			[]any{utcDay},
		},
		{
			`INSERT INTO tasks(id, owner_id, idem_hash, request_hash, mode, public_options_json, status, cancel_requested, seq, summary_json, created_at, started_at, finished_at, reason_code)
			 VALUES('t_leg_1', 'alice', ?, ?, 'ping', '{"backend_ids":["east"],"node_count":2,"source_kind":"inline"}', 'succeeded', 0, 2, '{"total":2,"completed":2,"usable":2,"missing":0,"failed":0}', ?, ?, ?, '')`,
			[]any{idemHash, reqHash, nowMs, nowMs, nowMs},
		},
		{
			`INSERT INTO units(id, task_id, ordinal, backend_id, status, protocol_status, started_at, finished_at, final_frame_received, final_frame_incomplete, remote_cancel_confirmed, stats_json, reason_code)
			 VALUES('u_leg_1', 't_leg_1', 0, 'east', 'succeeded', 'succeeded', ?, ?, 1, 0, 0, '{"total_nodes":2,"completed_slots":2,"usable_slots":2}', '')`,
			[]any{nowMs, nowMs},
		},
		{
			`INSERT INTO slots(unit_id, input_index, display_alias, status, usable, metrics_json, reason_code, updated_at)
			 VALUES('u_leg_1', 0, 'HK-01', 'completed', 1, '[]', '', ?), ('u_leg_1', 1, 'SG-02', 'completed', 1, '[]', '', ?)`,
			[]any{nowMs, nowMs},
		},
		{
			`INSERT INTO events(task_id, seq, kind, public_delta_json, created_at)
			 VALUES('t_leg_1', 1, 'task.created', '{}', ?), ('t_leg_1', 2, 'task.finished', '{}', ?)`,
			[]any{nowMs, nowMs},
		},
		{
			`INSERT INTO quota_units(unit_id, owner_id, utc_day, node_cost, work_cost, state)
			 VALUES('u_leg_1', 'alice', ?, 2, 0, 'used')`,
			[]any{utcDay},
		},
	}
	for _, s := range stmts {
		if _, err := rawDB.ExecContext(ctx, s.query, s.args...); err != nil {
			t.Fatalf("seed legacy v0.2 row failed: %v", err)
		}
	}
	return utcDay, idemHash, reqHash
}

func seedLegacyM06V3Rows(t *testing.T, ctx context.Context, rawDB *sql.DB, kr *CryptoKeyRing, now time.Time) (tgUID int64, identityID, ownerNS, ruleName string) {
	t.Helper()
	nowMs := now.UTC().UnixMilli()
	tgUID = 9007199254740993 // > 2^53 synthetic UID
	identityID = "id_legacy_v3_owner"
	ownerNS = "tg:" + identityID
	ruleName = "probe"
	uidDecimal := strconv.FormatInt(tgUID, 10)
	lookupHMAC := kr.IndexHMAC("identity:tg_uid", uidDecimal)

	profileJSON, err := json.Marshal(IdentityProfile{
		Kind:        IdentityKindTelegramUID,
		TelegramUID: uidDecimal,
	})
	if err != nil {
		t.Fatal(err)
	}
	profileEnc, err := kr.Encrypt(profileJSON, CipherAAD{
		ObjectKind: "identity",
		RecordID:   identityID,
		OwnerID:    identityID,
		Field:      "profile_enc",
	})
	if err != nil {
		t.Fatal(err)
	}

	ruleID := "pr_legacy_v3_1"
	rulePayload := PrivateRulePayload{
		PayloadVersion: TrialPayloadFormatVersion,
		Name:           ruleName,
		URL:            "https://sub.example.invalid/v3-upgrade?tok=V3_SECRET_TOKEN",
		Runtime:        &PrivateRuleRuntime{},
	}
	rulePayloadJSON, err := json.Marshal(rulePayload)
	if err != nil {
		t.Fatal(err)
	}
	rulePayloadEnc, err := kr.Encrypt(rulePayloadJSON, CipherAAD{
		ObjectKind: "private_rule",
		RecordID:   ruleID,
		OwnerID:    identityID,
		Field:      "payload_enc",
	})
	if err != nil {
		t.Fatal(err)
	}

	metaEntries := []struct{ k, v string }{
		{"purpose", DBPurposeTrialMigration},
		{"tool_version", MigrateToolVersion},
		{"data_key_id", kr.DataKeyID()},
		{"data_key_check", kr.DataKeyCheck()},
		{"index_key_id", kr.IndexKeyID()},
		{"index_key_check", kr.IndexKeyCheck()},
		{"created_at", strconv.FormatInt(nowMs, 10)},
	}
	for _, m := range metaEntries {
		if _, err := rawDB.ExecContext(ctx,
			`INSERT INTO db_metadata(key, value, updated_at) VALUES(?, ?, ?)`,
			m.k, m.v, nowMs,
		); err != nil {
			t.Fatalf("seed db_metadata %s: %v", m.k, err)
		}
	}

	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO migration_runs(id, plan_id, policy_version, schema_version, format_version, data_key_id, index_key_id, key_check_digest, source_sha256, counts_json, receipt_json, created_at)
		 VALUES('mr_v3_1', 'mp1_v3_plan', 'm06-v2', 3, ?, ?, ?, ?, 'deadbeef', '{}', '{}', ?)`,
		TrialPayloadFormatVersion, kr.DataKeyID(), kr.IndexKeyID(), kr.CombinedKeyCheck(), nowMs,
	); err != nil {
		t.Fatalf("seed migration_runs: %v", err)
	}

	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO identities(id, kind, lookup_hmac, owner_namespace_id, revision, profile_enc, source, migration_run_id, created_at, updated_at)
		 VALUES(?, ?, ?, ?, 2, ?, 'migration', 'mr_v3_1', ?, ?)`,
		identityID, IdentityKindTelegramUID, lookupHMAC, ownerNS, profileEnc, nowMs, nowMs,
	); err != nil {
		t.Fatalf("seed identities: %v", err)
	}

	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO grants(identity_id, permission, enabled, source, expires_at, revision, migration_run_id, created_at, updated_at)
		 VALUES(?, ?, 1, 'migration', NULL, 2, 'mr_v3_1', ?, ?)`,
		identityID, PermissionUse, nowMs, nowMs,
	); err != nil {
		t.Fatalf("seed grants: %v", err)
	}

	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO private_rules(id, owner_identity_id, name_hmac, name_fold_hmac, status, quarantine_reason, payload_enc, migration_run_id, created_at, updated_at)
		 VALUES(?, ?, ?, ?, 'active', '', ?, 'mr_v3_1', ?, ?)`,
		ruleID, identityID,
		kr.IndexHMAC("private_rule:name_exact", ruleName),
		kr.IndexHMAC("private_rule:name_fold", ruleName),
		rulePayloadEnc, nowMs, nowMs,
	); err != nil {
		t.Fatalf("seed private_rules: %v", err)
	}

	return tgUID, identityID, ownerNS, ruleName
}

func seedLegacyV4TelegramRows(t *testing.T, ctx context.Context, rawDB *sql.DB, now time.Time) (botHash, cbHash, sessID string) {
	t.Helper()
	nowMs := now.UTC().UnixMilli()
	botHash = "bot_legacy_v4_hash"
	cbHash = "cb_legacy_v4_hash"
	sessID = "sess_legacy_v4_1"

	stmts := []struct {
		query string
		args  []any
	}{
		{
			`INSERT INTO telegram_bot_cursors(bot_key_hash, next_offset, last_update_id, updated_at)
			 VALUES(?, 501, 500, ?)`,
			[]any{botHash, nowMs},
		},
		{
			`INSERT INTO telegram_update_receipts(bot_key_hash, update_id, update_kind, outcome, created_at)
			 VALUES(?, 500, 'message', 'completed', ?)`,
			[]any{botHash, nowMs},
		},
		{
			`INSERT INTO telegram_callback_receipts(bot_key_hash, callback_id_hash, session_id, revision, outcome, created_at)
			 VALUES(?, ?, ?, 2, 'answered_ok', ?)`,
			[]any{botHash, cbHash, sessID, nowMs},
		},
		{
			`INSERT INTO telegram_session_receipts(bot_key_hash, session_id, owner_id, scope_hash, revision, state, logical_key_hash, delivery_status, expires_at, created_at, updated_at)
			 VALUES(?, ?, 'tg:id_legacy_v3_owner', 'scope_v4_1', 2, 'confirmed_preview', 'lkey_v4_1', 'sent', ?, ?, ?)`,
			[]any{botHash, sessID, now.Add(10 * time.Minute).UTC().UnixMilli(), nowMs, nowMs},
		},
	}
	for _, s := range stmts {
		if _, err := rawDB.ExecContext(ctx, s.query, s.args...); err != nil {
			t.Fatalf("seed legacy v4 telegram row failed: %v", err)
		}
	}
	return botHash, cbHash, sessID
}

func seedLegacyV5OriginRows(t *testing.T, ctx context.Context, rawDB *sql.DB, botHash, sessID string, now time.Time) (origConf, origActive string) {
	t.Helper()
	nowMs := now.UTC().UnixMilli()
	expMs := now.Add(10 * time.Minute).UTC().UnixMilli()
	origConf = "orig_legacy_v5_conf_1"
	origActive = "orig_legacy_v5_active_1"

	stmts := []struct {
		query string
		args  []any
	}{
		{
			`INSERT INTO telegram_origin_receipts(
			     bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
			     logical_key_hash, delivery_status, expires_at, created_at, updated_at
			 ) VALUES(?, ?, 'tg:id_legacy_v3_owner', 'scope_v4_1', ?, 'confirmed_preview', 'lkey_v4_1', 'sent', ?, ?, ?)`,
			[]any{botHash, origConf, sessID, expMs, nowMs, nowMs},
		},
		{
			`INSERT INTO telegram_session_receipts(
			     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
			     logical_key_hash, delivery_status, expires_at, created_at, updated_at
			 ) VALUES(?, 'sess_legacy_v5_active', 'tg:id_legacy_v3_owner', 'scope_v5_active', 1, 'selecting', '', 'failed', ?, ?, ?)`,
			[]any{botHash, expMs, nowMs, nowMs},
		},
		{
			`INSERT INTO telegram_origin_receipts(
			     bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
			     logical_key_hash, delivery_status, expires_at, created_at, updated_at
			 ) VALUES(?, ?, 'tg:id_legacy_v3_owner', 'scope_v5_active', 'sess_legacy_v5_active', 'selecting', '', 'failed', ?, ?, ?)`,
			[]any{botHash, origActive, expMs, nowMs, nowMs},
		},
	}
	for _, s := range stmts {
		if _, err := rawDB.ExecContext(ctx, s.query, s.args...); err != nil {
			t.Fatalf("seed legacy v5 origin row failed: %v", err)
		}
	}
	return origConf, origActive
}

func seedLegacyV6OriginRetryRow(t *testing.T, ctx context.Context, rawDB *sql.DB, botHash string, now time.Time) (origRetry string, retryUntil time.Time) {
	t.Helper()
	nowMs := now.UTC().UnixMilli()
	expMs := now.Add(10 * time.Minute).UTC().UnixMilli()
	retryUntil = now.Add(4500 * time.Millisecond).UTC()
	origRetry = "orig_legacy_v6_retry_1"

	stmts := []struct {
		query string
		args  []any
	}{
		{
			`INSERT INTO telegram_session_receipts(
			     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
			     logical_key_hash, delivery_status, expires_at, created_at, updated_at
			 ) VALUES(?, 'sess_legacy_v6_retry', 'tg:id_legacy_v3_owner', 'scope_v6_retry', 1, 'selecting', '', 'failed', ?, ?, ?)`,
			[]any{botHash, expMs, nowMs, nowMs},
		},
		{
			`INSERT INTO telegram_origin_receipts(
			     bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
			     logical_key_hash, delivery_status, retry_not_before, expires_at, created_at, updated_at
			 ) VALUES(?, ?, 'tg:id_legacy_v3_owner', 'scope_v6_retry', 'sess_legacy_v6_retry', 'selecting', '', 'failed', ?, ?, ?, ?)`,
			[]any{botHash, origRetry, retryUntil.UnixMilli(), expMs, nowMs, nowMs},
		},
	}
	for _, s := range stmts {
		if _, err := rawDB.ExecContext(ctx, s.query, s.args...); err != nil {
			t.Fatalf("seed legacy v6 origin retry row failed: %v", err)
		}
	}
	return origRetry, retryUntil
}

func assertSchemaV7ObjectsExist(t *testing.T, ctx context.Context, st *Store) {
	t.Helper()
	wantTables := []string{
		"telegram_bot_cursors",
		"telegram_update_receipts",
		"telegram_callback_receipts",
		"telegram_session_receipts",
		"telegram_origin_receipts",
		"telegram_send_backoffs",
		"telegram_result_deliveries",
		"task_scripts",
		"unit_scripts",
	}
	for _, tbl := range wantTables {
		var cnt int
		if err := st.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, tbl,
		).Scan(&cnt); err != nil || cnt != 1 {
			t.Fatalf("expected table %s to exist (cnt=%d err=%v)", tbl, cnt, err)
		}
	}
	wantIndexes := []string{
		"idx_telegram_session_receipts_owner_updated",
		"idx_telegram_update_receipts_bot_created",
		"idx_telegram_origin_receipts_bot_session",
		"idx_telegram_origin_receipts_bot_updated",
		"idx_telegram_callback_receipts_bot_created",
		"idx_telegram_session_receipts_bot_scope",
		"idx_telegram_send_backoffs_bot_until",
		"idx_telegram_session_receipts_task",
		"idx_telegram_result_deliveries_owner_task",
		"idx_task_scripts_task_ordinal",
		"idx_unit_scripts_unit_ordinal",
	}
	for _, idx := range wantIndexes {
		var cnt int
		if err := st.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx,
		).Scan(&cnt); err != nil || cnt != 1 {
			t.Fatalf("expected index %s to exist (cnt=%d err=%v)", idx, cnt, err)
		}
	}

	// Verify v6 column retry_not_before exists on telegram_origin_receipts with NOT NULL DEFAULT 0.
	colRows, err := st.db.QueryContext(ctx, `PRAGMA table_info(telegram_origin_receipts)`)
	if err != nil {
		t.Fatal(err)
	}
	defer colRows.Close()
	foundRetryNotBefore := false
	for colRows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := colRows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if name == "retry_not_before" {
			foundRetryNotBefore = true
			if notNull != 1 || !dflt.Valid || dflt.String != "0" {
				t.Fatalf("retry_not_before column metadata mismatch: type=%s notNull=%d dflt=%+v", colType, notNull, dflt)
			}
		}
	}
	if !foundRetryNotBefore {
		t.Fatalf("expected retry_not_before column on telegram_origin_receipts")
	}

	// Verify v7 telegram_send_backoffs columns (strictly keyed hashes + Unix-ms timestamps ONLY).
	backoffCols, err := st.db.QueryContext(ctx, `PRAGMA table_info(telegram_send_backoffs)`)
	if err != nil {
		t.Fatal(err)
	}
	defer backoffCols.Close()
	gotBackoffCols := make(map[string]int)
	for backoffCols.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := backoffCols.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if notNull != 1 {
			t.Fatalf("telegram_send_backoffs column %s expected NOT NULL", name)
		}
		gotBackoffCols[name] = pk
	}
	if len(gotBackoffCols) != 4 ||
		gotBackoffCols["bot_key_hash"] != 1 ||
		gotBackoffCols["origin_key_hash"] != 2 ||
		gotBackoffCols["retry_not_before"] != 0 ||
		gotBackoffCols["updated_at"] != 0 {
		t.Fatalf("telegram_send_backoffs schema mismatch: %+v", gotBackoffCols)
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO telegram_send_backoffs(bot_key_hash, origin_key_hash, retry_not_before, updated_at) VALUES('chk_bot', 'chk_orig', -1, 1)`,
	); err == nil {
		t.Fatalf("expected SQLite CHECK(retry_not_before >= 0) on telegram_send_backoffs to reject negative timestamp")
	}

	rows, err := st.db.QueryContext(ctx, `SELECT version FROM schema_migrations ORDER BY version ASC`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var versions []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		versions = append(versions, v)
	}
	if len(versions) != 9 || versions[0] != 1 || versions[1] != 2 || versions[2] != 3 || versions[3] != 4 || versions[4] != 5 || versions[5] != 6 || versions[6] != 7 || versions[7] != 8 || versions[8] != 9 {
		t.Fatalf("schema_migrations versions = %v, want [1 2 3 4 5 6 7 8 9]", versions)
	}
}

func TestSchemaV1ToV8UpgradeToV9PreservesAllDataAndPrecheck(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)

	if CurrentSchemaVersion != 9 {
		t.Fatalf("CurrentSchemaVersion = %d, want 9", CurrentSchemaVersion)
	}

	for _, startVer := range []int{1, 2, 3, 4, 5, 6, 7, 8} {
		startVer := startVer
		t.Run("upgrade_v"+strconv.Itoa(startVer)+"_to_v9", func(t *testing.T) {
			privDir := filepath.Join(t.TempDir(), "upgrade_v"+strconv.Itoa(startVer))
			if err := os.Mkdir(privDir, 0o700); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(privDir, 0o700)
			dbPath := filepath.Join(privDir, "koigo.db")

			rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := rawDB.ExecContext(ctx, `PRAGMA foreign_keys = ON;`); err != nil {
				t.Fatal(err)
			}
			if err := runMigrationSet(ctx, rawDB, schemaMigrations[:startVer]); err != nil {
				t.Fatalf("apply synthetic v%d: %v", startVer, err)
			}

			utcDay, idemHash, reqHash := seedLegacyV02Rows(t, ctx, rawDB, now)

			var kr, wrongKR *CryptoKeyRing
			var tgUID int64
			var identityID, ownerNS, ruleName string
			if startVer >= 3 {
				_, dk := mustRandomKeyB64(t, 32)
				_, ik := mustRandomKeyB64(t, 32)
				_, otherDK := mustRandomKeyB64(t, 32)
				kr, err = NewCryptoKeyRing(dk, ik)
				if err != nil {
					t.Fatal(err)
				}
				wrongKR, err = NewCryptoKeyRing(otherDK, ik)
				if err != nil {
					t.Fatal(err)
				}
				tgUID, identityID, ownerNS, ruleName = seedLegacyM06V3Rows(t, ctx, rawDB, kr, now)
			}
			var v4BotHash, v4CBHash, v4SessID string
			if startVer >= 4 {
				v4BotHash, v4CBHash, v4SessID = seedLegacyV4TelegramRows(t, ctx, rawDB, now)
			}
			var v5OrigConf, v5OrigActive string
			if startVer >= 5 {
				v5OrigConf, v5OrigActive = seedLegacyV5OriginRows(t, ctx, rawDB, v4BotHash, v4SessID, now)
			}
			var v6OrigRetry string
			var v6RetryUntil time.Time
			if startVer >= 6 {
				v6OrigRetry, v6RetryUntil = seedLegacyV6OriginRetryRow(t, ctx, rawDB, v4BotHash, now)
			}

			// Capture original applied_at timestamps before upgrade.
			origAppliedAt := make(map[int]int64)
			vRows, err := rawDB.QueryContext(ctx, `SELECT version, applied_at FROM schema_migrations`)
			if err != nil {
				t.Fatal(err)
			}
			for vRows.Next() {
				var v int
				var ts int64
				if err := vRows.Scan(&v, &ts); err != nil {
					t.Fatal(err)
				}
				origAppliedAt[v] = ts
			}
			_ = vRows.Close()
			if err := rawDB.Close(); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(dbPath, 0o600)

			// Precheck behavior BEFORE Open upgrades the DB.
			if startVer < 3 {
				_, dk := mustRandomKeyB64(t, 32)
				_, ik := mustRandomKeyB64(t, 32)
				tmpKR, _ := NewCryptoKeyRing(dk, ik)
				if err := PrecheckInitializedTelegramDB(ctx, dbPath, tmpKR); !errors.Is(err, ErrDBNotInitialized) {
					t.Fatalf("expected ErrDBNotInitialized on v%d DB, got %v", startVer, err)
				}
			} else {
				// Read-only precheck on v3/v4/v5/v6 M06 DB must succeed without creating sidecars or upgrading schema.
				if err := PrecheckInitializedTelegramDB(ctx, dbPath, nil); !errors.Is(err, ErrWrongKey) {
					t.Fatalf("expected ErrWrongKey for nil keys, got %v", err)
				}
				if err := PrecheckInitializedTelegramDB(ctx, dbPath, wrongKR); !errors.Is(err, ErrTargetKeyMismatch) {
					t.Fatalf("expected ErrTargetKeyMismatch for wrong keys, got %v", err)
				}
				if err := PrecheckInitializedTelegramDB(ctx, dbPath, kr); err != nil {
					t.Fatalf("PrecheckInitializedTelegramDB on v%d DB failed: %v", startVer, err)
				}
				// Verify strictly read-only: no -wal/-shm/.lock sidecars and schema stays at startVer.
				for _, suffix := range []string{"-wal", "-shm", ".lock"} {
					if _, err := os.Lstat(dbPath + suffix); !os.IsNotExist(err) {
						t.Fatalf("read-only PrecheckInitializedTelegramDB created sidecar %s", suffix)
					}
				}
				roDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro&immutable=1")
				if err != nil {
					t.Fatal(err)
				}
				var preVer int
				if err := roDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&preVer); err != nil {
					t.Fatal(err)
				}
				_ = roDB.Close()
				if preVer != startVer {
					t.Fatalf("PrecheckInitializedTelegramDB mutated schema version to %d, want %d", preVer, startVer)
				}
			}

			// Now Open upgrades atomically to v9.
			st, err := Open(ctx, dbPath)
			if err != nil {
				t.Fatalf("Open upgrading v%d -> v9 failed: %v", startVer, err)
			}
			defer st.Close()

			ver, err := st.SchemaVersion(ctx)
			if err != nil || ver != 9 {
				t.Fatalf("SchemaVersion = %d (err=%v), want 9", ver, err)
			}
			assertSchemaV7ObjectsExist(t, ctx, st)

			// Verify prior schema_migrations records were untouched.
			for v, origTS := range origAppliedAt {
				var gotTS int64
				if err := st.db.QueryRowContext(ctx, `SELECT applied_at FROM schema_migrations WHERE version = ?`, v).Scan(&gotTS); err != nil || gotTS != origTS {
					t.Fatalf("schema_migrations v%d applied_at changed: got=%d want=%d err=%v", v, gotTS, origTS, err)
				}
			}

			// Verify preserved v0.2 tasks/events/quotas/idempotency.
			snap, err := st.GetTaskSnapshot(ctx, "alice", "t_leg_1")
			if err != nil || snap.Status != TaskSucceeded || len(snap.Units) != 1 || len(snap.Units[0].Slots) != 2 {
				t.Fatalf("v0.2 task snapshot damaged after upgrade: snap=%+v err=%v", snap, err)
			}
			evs, _, _, _, err := st.ListEventsAfter(ctx, "alice", "t_leg_1", 0, 10)
			if err != nil || len(evs) != 2 {
				t.Fatalf("v0.2 events damaged after upgrade: len=%d err=%v", len(evs), err)
			}
			q, err := st.GetQuotaDaily(ctx, "alice", utcDay)
			if err != nil || q.NodesUsed != 2 || q.NodesReserved != 0 {
				t.Fatalf("v0.2 quota_daily damaged after upgrade: %+v err=%v", q, err)
			}
			brief, found, err := st.LookupIdempotency(ctx, "alice", idemHash, reqHash, nil)
			if err != nil || !found || brief.ID != "t_leg_1" {
				t.Fatalf("v0.2 idempotency damaged after upgrade: brief=%+v found=%v err=%v", brief, found, err)
			}

			// Verify preserved v4 Telegram rows when upgrading v4/v5/v6 -> v7.
			if startVer >= 4 {
				cur, curFound, err := st.GetTelegramBotCursor(ctx, v4BotHash)
				if err != nil || !curFound || cur.NextOffset != 501 || cur.LastUpdateID != 500 {
					t.Fatalf("v4 cursor damaged after v%d->v7 upgrade: cur=%+v found=%v err=%v", startVer, cur, curFound, err)
				}
				updRec, updFound, err := st.GetTelegramUpdateReceipt(ctx, v4BotHash, 500)
				if err != nil || !updFound || updRec.Outcome != TelegramUpdateOutcomeCompleted || updRec.UpdateKind != "message" {
					t.Fatalf("v4 update receipt damaged after v%d->v7 upgrade: rec=%+v found=%v err=%v", startVer, updRec, updFound, err)
				}
				insCB, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
					BotKeyHash:     v4BotHash,
					CallbackIDHash: v4CBHash,
					SessionID:      v4SessID,
					Revision:       2,
					Outcome:        "dup",
				})
				if err != nil || insCB {
					t.Fatalf("v4 callback receipt damaged after v%d->v7 upgrade: ins=%v err=%v", startVer, insCB, err)
				}
				sessRec, sessFound, err := st.GetTelegramSessionReceipt(ctx, v4BotHash, v4SessID)
				if err != nil || !sessFound || sessRec.State != TelegramSessionStateConfirmedPreview || sessRec.LogicalKeyHash != "lkey_v4_1" {
					t.Fatalf("v4 session receipt damaged after v%d->v7 upgrade: rec=%+v found=%v err=%v", startVer, sessRec, sessFound, err)
				}
			}

			// Verify preserved v5/v6 telegram_origin_receipts rows on upgrade -> v7.
			if startVer >= 5 {
				origConf, found, err := st.GetTelegramOriginReceipt(ctx, v4BotHash, v5OrigConf)
				if err != nil || !found || origConf.State != TelegramSessionStateConfirmedPreview || origConf.LogicalKeyHash != "lkey_v4_1" || !origConf.RetryNotBefore.IsZero() {
					t.Fatalf("v%d confirmed origin receipt damaged after v%d->v7 upgrade: rec=%+v found=%v err=%v", startVer, startVer, origConf, found, err)
				}
				origAct, found, err := st.GetTelegramOriginReceipt(ctx, v4BotHash, v5OrigActive)
				if err != nil || !found || origAct.State != TelegramSessionStateSelecting || origAct.DeliveryStatus != TelegramDeliveryFailed || !origAct.RetryNotBefore.IsZero() {
					t.Fatalf("v%d active failed origin receipt damaged after v%d->v7 upgrade: rec=%+v found=%v err=%v", startVer, startVer, origAct, found, err)
				}
				// Verify v6 CHECK(retry_not_before >= 0) enforces non-negative timestamps directly in SQLite.
				if _, err := st.db.ExecContext(ctx,
					`UPDATE telegram_origin_receipts SET retry_not_before = -1 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
					v4BotHash, v5OrigActive,
				); err == nil {
					t.Fatalf("expected SQLite CHECK(retry_not_before >= 0) to reject negative timestamp after v%d->v7 upgrade", startVer)
				}
			}
			if startVer >= 6 {
				origRetry, found, err := st.GetTelegramOriginReceipt(ctx, v4BotHash, v6OrigRetry)
				if err != nil || !found || origRetry.State != TelegramSessionStateSelecting || origRetry.DeliveryStatus != TelegramDeliveryFailed || !origRetry.RetryNotBefore.Equal(v6RetryUntil) {
					t.Fatalf("v%d retry_not_before origin receipt damaged after v%d->v8 upgrade: rec=%+v found=%v err=%v", startVer, startVer, origRetry, found, err)
				}
			}

			// Verify new v8 telegram_result_deliveries table is immediately operational after upgrade.
			claimedDel, _, err := st.TryClaimTelegramResultDelivery(ctx, TelegramResultDelivery{
				BotKeyHash:     "bot_post_v8_check",
				TaskID:         "t_leg_1",
				DestHash:       "dest_post_v8_check",
				BackendID:      "beA",
				PageIndex:      1,
				RenderVersion:  "m13-text-v1",
				OwnerID:        "alice",
				DeliveryStatus: TelegramDeliveryPending,
				LastSeq:        2,
				UpdatedAt:      now,
			}, false)
			if err != nil || !claimedDel {
				t.Fatalf("TryClaimTelegramResultDelivery after v%d->v8 upgrade failed: claimed=%v err=%v", startVer, claimedDel, err)
			}

			// Verify new v7 telegram_send_backoffs table is immediately operational after upgrade.
			backoffUntil := now.Add(3 * time.Second).UTC()
			if err := st.UpsertTelegramSendBackoff(ctx, "bot_post_v7_check", "orig_post_v7_check", backoffUntil, now); err != nil {
				t.Fatalf("UpsertTelegramSendBackoff after v%d->v7 upgrade failed: %v", startVer, err)
			}
			gotUntil, gotFound, err := st.GetTelegramSendBackoff(ctx, "bot_post_v7_check", "orig_post_v7_check")
			if err != nil || !gotFound || !gotUntil.Equal(backoffUntil) {
				t.Fatalf("GetTelegramSendBackoff after v%d->v7 upgrade mismatch: until=%v found=%v err=%v", startVer, gotUntil, gotFound, err)
			}

			// Verify preserved M06 identities/grants/private_rules and post-upgrade precheck.
			if startVer >= 3 {
				if err := st.VerifyCryptoKeyRing(ctx, kr); err != nil {
					t.Fatalf("VerifyCryptoKeyRing after v%d->v7 failed: %v", startVer, err)
				}
				gs, err := st.LookupTelegramGrantState(ctx, kr, tgUID, now)
				if err != nil || !gs.Exists || gs.IdentityID != identityID || gs.OwnerNamespaceID != ownerNS || gs.Revision != 2 || !gs.EffectiveUse {
					t.Fatalf("M06 identity/grant damaged after v%d->v7: %+v err=%v", startVer, gs, err)
				}
				rules, err := st.ListActivePrivateRulesByOwner(ctx, kr, identityID)
				if err != nil || len(rules) != 1 || rules[0].Payload.Name != ruleName {
					t.Fatalf("M06 private_rules damaged after v%d->v7: rules=%+v err=%v", startVer, rules, err)
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
				if err := PrecheckInitializedTelegramDB(ctx, dbPath, kr); err != nil {
					t.Fatalf("PrecheckInitializedTelegramDB on upgraded v7 DB failed: %v", err)
				}
			}
		})
	}

	t.Run("precheck_rejects_missing_uninitialized_and_too_new_db", func(t *testing.T) {
		_, dk := mustRandomKeyB64(t, 32)
		_, ik := mustRandomKeyB64(t, 32)
		kr, _ := NewCryptoKeyRing(dk, ik)

		missingPath := filepath.Join(t.TempDir(), "does_not_exist.db")
		if err := PrecheckInitializedTelegramDB(ctx, missingPath, kr); !errors.Is(err, ErrDBNotInitialized) {
			t.Fatalf("expected ErrDBNotInitialized for missing file, got %v", err)
		}

		// Fresh v4 DB without M06 db_metadata key checks must be rejected.
		plainPath := filepath.Join(t.TempDir(), "plain", "koigo.db")
		s, err := Open(ctx, plainPath)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		if err := PrecheckInitializedTelegramDB(ctx, plainPath, kr); !errors.Is(err, ErrDBNotInitialized) {
			t.Fatalf("expected ErrDBNotInitialized for DB without key metadata, got %v", err)
		}

		// DB with schema version 99 must return ErrSchemaVersionTooNew.
		rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(plainPath))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(99, 1)`); err != nil {
			t.Fatal(err)
		}
		_ = rawDB.Close()
		if err := PrecheckInitializedTelegramDB(ctx, plainPath, kr); !errors.Is(err, ErrSchemaVersionTooNew) {
			t.Fatalf("expected ErrSchemaVersionTooNew for v99 DB, got %v", err)
		}
	})
}

func TestTelegramCursorAdvanceNegativeRejectAndPostIdleReset(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_cursor", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	botA := "bot_hash_alpha_001"
	botB := "bot_hash_beta_002"
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)

	if _, found, err := st.GetTelegramBotCursor(ctx, botA); err != nil || found {
		t.Fatalf("expected absent cursor, got found=%v err=%v", found, err)
	}

	// Reject negative NextOffset and negative LastUpdateID.
	if err := st.SaveTelegramBotCursor(ctx, TelegramBotCursor{
		BotKeyHash:   botA,
		NextOffset:   -1,
		LastUpdateID: 0,
		UpdatedAt:    t0,
	}); !errors.Is(err, ErrInvalidTelegramCursor) {
		t.Fatalf("expected ErrInvalidTelegramCursor for negative next_offset, got %v", err)
	}
	if err := st.SaveTelegramBotCursor(ctx, TelegramBotCursor{
		BotKeyHash:   botA,
		NextOffset:   10,
		LastUpdateID: -5,
		UpdatedAt:    t0,
	}); !errors.Is(err, ErrInvalidTelegramCursor) {
		t.Fatalf("expected ErrInvalidTelegramCursor for negative last_update_id, got %v", err)
	}

	// Verify SQLite CHECK constraint also blocks negative offsets directly.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO telegram_bot_cursors(bot_key_hash, next_offset, last_update_id, updated_at) VALUES(?, -1, 0, ?)`,
		botA, t0.UnixMilli(),
	); err == nil {
		t.Fatalf("expected SQLite CHECK constraint to reject negative next_offset")
	}

	// Save initial cursor and advance.
	if err := st.SaveTelegramBotCursor(ctx, TelegramBotCursor{
		BotKeyHash:   botA,
		NextOffset:   900001,
		LastUpdateID: 900000,
		UpdatedAt:    t0,
	}); err != nil {
		t.Fatalf("SaveTelegramBotCursor initial: %v", err)
	}
	if err := st.SaveTelegramBotCursor(ctx, TelegramBotCursor{
		BotKeyHash:   botB,
		NextOffset:   50,
		LastUpdateID: 49,
		UpdatedAt:    t0,
	}); err != nil {
		t.Fatalf("SaveTelegramBotCursor botB: %v", err)
	}

	// Negative attempt must not disturb persisted cursor.
	if err := st.SaveTelegramBotCursor(ctx, TelegramBotCursor{
		BotKeyHash:   botA,
		NextOffset:   -1,
		LastUpdateID: 900001,
		UpdatedAt:    t0.Add(time.Second),
	}); !errors.Is(err, ErrInvalidTelegramCursor) {
		t.Fatalf("expected ErrInvalidTelegramCursor, got %v", err)
	}
	gotA, found, err := st.GetTelegramBotCursor(ctx, botA)
	if err != nil || !found || gotA.NextOffset != 900001 || gotA.LastUpdateID != 900000 || !gotA.UpdatedAt.Equal(t0) {
		t.Fatalf("unexpected botA cursor: %+v found=%v err=%v", gotA, found, err)
	}

	// Explicit post-idle reset (e.g., Telegram re-randomized update_id after long inactivity).
	tReset := t0.Add(24 * time.Hour)
	if err := st.SaveTelegramBotCursor(ctx, TelegramBotCursor{
		BotKeyHash:   botA,
		NextOffset:   42,
		LastUpdateID: 41,
		UpdatedAt:    tReset,
	}); err != nil {
		t.Fatalf("SaveTelegramBotCursor explicit reset: %v", err)
	}

	// Persist across Close + Open restart and verify botB isolation.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	gotA2, found, err := st2.GetTelegramBotCursor(ctx, botA)
	if err != nil || !found || gotA2.NextOffset != 42 || gotA2.LastUpdateID != 41 || !gotA2.UpdatedAt.Equal(tReset) {
		t.Fatalf("botA cursor after restart mismatch: %+v found=%v err=%v", gotA2, found, err)
	}
	gotB2, found, err := st2.GetTelegramBotCursor(ctx, botB)
	if err != nil || !found || gotB2.NextOffset != 50 || gotB2.LastUpdateID != 49 {
		t.Fatalf("botB cursor after restart mismatch: %+v found=%v err=%v", gotB2, found, err)
	}
}

func TestTelegramAtomicUpdateReceiptDedupAndCursorAdvance(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tg_updates", "koigo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	botA := "bot_hash_a"
	botB := "bot_hash_b"
	t0 := time.Date(2026, 12, 12, 16, 0, 0, 0, time.UTC)

	// Standalone Has + Record dedup.
	has, err := st.HasTelegramUpdateReceipt(ctx, botA, 10)
	if err != nil || has {
		t.Fatalf("expected absent update receipt, got has=%v err=%v", has, err)
	}
	ins, err := st.RecordTelegramUpdateReceipt(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   10,
		UpdateKind: "message",
		Outcome:    "handled",
		CreatedAt:  t0,
	})
	if err != nil || !ins {
		t.Fatalf("first RecordTelegramUpdateReceipt: ins=%v err=%v", ins, err)
	}
	ins2, err := st.RecordTelegramUpdateReceipt(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   10,
		UpdateKind: "message",
		Outcome:    "duplicate",
		CreatedAt:  t0.Add(time.Second),
	})
	if err != nil || ins2 {
		t.Fatalf("duplicate RecordTelegramUpdateReceipt should return inserted=false, got ins=%v err=%v", ins2, err)
	}
	// Same update_id on another bot must be independent.
	insB, err := st.RecordTelegramUpdateReceipt(ctx, TelegramUpdateReceipt{
		BotKeyHash: botB,
		UpdateID:   10,
		UpdateKind: "message",
		Outcome:    "handled",
		CreatedAt:  t0,
	})
	if err != nil || !insB {
		t.Fatalf("botB same update_id should insert cleanly: ins=%v err=%v", insB, err)
	}
	has, err = st.HasTelegramUpdateReceipt(ctx, botA, 10)
	if err != nil || !has {
		t.Fatalf("expected HasTelegramUpdateReceipt=true, got has=%v err=%v", has, err)
	}

	// Reject negative update_id or negative nextOffset atomically (zero side effects).
	if _, err := st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   -1,
		UpdateKind: "message",
		Outcome:    "handled",
	}, 100, false); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for negative update_id, got %v", err)
	}
	if _, err := st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   100,
		UpdateKind: "message",
		Outcome:    "handled",
	}, -1, false); !errors.Is(err, ErrInvalidTelegramCursor) {
		t.Fatalf("expected ErrInvalidTelegramCursor for negative nextOffset, got %v", err)
	}
	if has100, err := st.HasTelegramUpdateReceipt(ctx, botA, 100); err != nil || has100 {
		t.Fatalf("rejected negative nextOffset leaked update receipt: has=%v err=%v", has100, err)
	}

	// Normal monotonic advance with skipped IDs.
	ins, err = st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   100,
		UpdateKind: "message",
		Outcome:    "handled",
		CreatedAt:  t0,
	}, 101, false)
	if err != nil || !ins {
		t.Fatalf("update 100: ins=%v err=%v", ins, err)
	}
	ins, err = st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   110,
		UpdateKind: "callback_query",
		Outcome:    "callback_ok",
		CreatedAt:  t0.Add(time.Second),
	}, 111, false)
	if err != nil || !ins {
		t.Fatalf("update 110: ins=%v err=%v", ins, err)
	}
	cur, found, err := st.GetTelegramBotCursor(ctx, botA)
	if err != nil || !found || cur.NextOffset != 111 || cur.LastUpdateID != 110 {
		t.Fatalf("cursor after 110: %+v found=%v err=%v", cur, found, err)
	}

	// Out-of-order lower update_id with allowReset=false records receipt but NEVER regresses cursor!
	ins, err = st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   105,
		UpdateKind: "message",
		Outcome:    "handled",
		CreatedAt:  t0.Add(2 * time.Second),
	}, 106, false)
	if err != nil || !ins {
		t.Fatalf("update 105: ins=%v err=%v", ins, err)
	}
	cur, _, _ = st.GetTelegramBotCursor(ctx, botA)
	if cur.NextOffset != 111 || cur.LastUpdateID != 110 {
		t.Fatalf("allowReset=false regressed cursor: %+v", cur)
	}

	// Post-idle re-randomization with allowReset=true resets cursor cleanly!
	ins, err = st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   25,
		UpdateKind: "message",
		Outcome:    "handled",
		CreatedAt:  t0.Add(48 * time.Hour),
	}, 26, true)
	if err != nil || !ins {
		t.Fatalf("post-idle reset update 25: ins=%v err=%v", ins, err)
	}
	cur, _, _ = st.GetTelegramBotCursor(ctx, botA)
	if cur.NextOffset != 26 || cur.LastUpdateID != 25 {
		t.Fatalf("allowReset=true did not reset cursor: %+v", cur)
	}

	// Subsequent forward advance moves monotonically to 27.
	ins, err = st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   26,
		UpdateKind: "message",
		Outcome:    "handled",
		CreatedAt:  t0.Add(48*time.Hour + time.Second),
	}, 27, false)
	if err != nil || !ins {
		t.Fatalf("update 26: ins=%v err=%v", ins, err)
	}

	// Duplicate delivery of update 25 (even with allowReset=true) MUST return inserted=false
	// and MUST NOT regress cursor from 27 back to 26!
	ins, err = st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   25,
		UpdateKind: "message",
		Outcome:    "duplicate",
		CreatedAt:  t0.Add(48*time.Hour + 2*time.Second),
	}, 26, true)
	if err != nil || ins {
		t.Fatalf("duplicate update 25 should return inserted=false, got ins=%v err=%v", ins, err)
	}
	cur, _, _ = st.GetTelegramBotCursor(ctx, botA)
	if cur.NextOffset != 27 || cur.LastUpdateID != 26 {
		t.Fatalf("duplicate update regressed cursor: %+v", cur)
	}

	// Concurrent dedup race for a single update_id: strictly 1 winner.
	var wg sync.WaitGroup
	var winners int
	var mu sync.Mutex
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, rErr := st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
				BotKeyHash: botA,
				UpdateID:   300,
				UpdateKind: "message",
				Outcome:    "handled",
			}, 301, false)
			if rErr != nil {
				t.Errorf("concurrent update error: %v", rErr)
				return
			}
			if ok {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("concurrent update receipt winners = %d, want 1", winners)
	}
}

func TestTelegramCallbackReceiptDedupIndependentFromUpdateID(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tg_cb", "koigo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	botA := "bot_hash_cb_a"
	botB := "bot_hash_cb_b"
	cbHash1 := "cb_hash_0001"
	cbHash2 := "cb_hash_0002"
	t0 := time.Date(2026, 12, 12, 16, 30, 0, 0, time.UTC)

	// Record update_id=500 and callback cbHash1.
	insU1, err := st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   500,
		UpdateKind: "callback_query",
		Outcome:    "handled",
		CreatedAt:  t0,
	}, 501, false)
	if err != nil || !insU1 {
		t.Fatalf("update 500: %v %v", insU1, err)
	}
	insCB1, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
		BotKeyHash:     botA,
		CallbackIDHash: cbHash1,
		SessionID:      "sess_1",
		Revision:       1,
		Outcome:        "answered_ok",
		CreatedAt:      t0,
	})
	if err != nil || !insCB1 {
		t.Fatalf("first callback receipt: ins=%v err=%v", insCB1, err)
	}

	// A brand new update_id=501 carrying the SAME callback_query.id MUST still dedup on callback_id_hash!
	insU2, err := st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   501,
		UpdateKind: "callback_query",
		Outcome:    "handled",
		CreatedAt:  t0.Add(time.Second),
	}, 502, false)
	if err != nil || !insU2 {
		t.Fatalf("update 501 should be newly recorded: ins=%v err=%v", insU2, err)
	}
	insCB1Dup, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
		BotKeyHash:     botA,
		CallbackIDHash: cbHash1,
		SessionID:      "sess_1",
		Revision:       1,
		Outcome:        "duplicate",
		CreatedAt:      t0.Add(time.Second),
	})
	if err != nil || insCB1Dup {
		t.Fatalf("duplicate callback_id_hash must return inserted=false even under new update_id: ins=%v err=%v", insCB1Dup, err)
	}

	// Distinct callback_id_hash on same session & bot succeeds.
	insCB2, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
		BotKeyHash:     botA,
		CallbackIDHash: cbHash2,
		SessionID:      "sess_1",
		Revision:       2,
		Outcome:        "answered_ok",
		CreatedAt:      t0.Add(2 * time.Second),
	})
	if err != nil || !insCB2 {
		t.Fatalf("distinct callback_id_hash should insert: ins=%v err=%v", insCB2, err)
	}

	// Same callback_id_hash on different bot is isolated.
	insBotB, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
		BotKeyHash:     botB,
		CallbackIDHash: cbHash1,
		SessionID:      "sess_other",
		Revision:       1,
		Outcome:        "answered_ok",
		CreatedAt:      t0,
	})
	if err != nil || !insBotB {
		t.Fatalf("botB callback receipt should be isolated: ins=%v err=%v", insBotB, err)
	}

	// Negative revision rejected.
	if _, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
		BotKeyHash:     botA,
		CallbackIDHash: "cb_neg_rev",
		Revision:       -1,
		Outcome:        "bad",
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for negative revision, got %v", err)
	}

	// Concurrent duplicate callback race: strictly 1 winner.
	var wg sync.WaitGroup
	var winners int
	var mu sync.Mutex
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, rErr := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
				BotKeyHash:     botA,
				CallbackIDHash: "cb_race_hash",
				SessionID:      "sess_1",
				Revision:       2,
				Outcome:        "answered_ok",
			})
			if rErr != nil {
				t.Errorf("concurrent callback err: %v", rErr)
				return
			}
			if ok {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("concurrent callback winners = %d, want 1", winners)
	}
}

func TestTelegramSessionUpsertConcurrentCASAndStartupInvalidation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_sess", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	botA := "bot_hash_sess_a"
	botB := "bot_hash_sess_b"
	t0 := time.Date(2026, 12, 12, 17, 0, 0, 0, time.UTC)

	if _, found, err := st.GetTelegramSessionReceipt(ctx, botA, "missing"); err != nil || found {
		t.Fatalf("expected absent session, got found=%v err=%v", found, err)
	}

	// Validation errors.
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash: botA,
		SessionID:  "s_bad_rev",
		OwnerID:    "tg:id_1",
		ScopeHash:  "scope_1",
		Revision:   0,
		State:      TelegramSessionStateSelecting,
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for revision=0, got %v", err)
	}
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash: botA,
		SessionID:  "s_bad_state",
		OwnerID:    "tg:id_1",
		ScopeHash:  "scope_1",
		Revision:   1,
		State:      "not_a_real_state",
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for invalid state, got %v", err)
	}
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "s_bad_deliv",
		OwnerID:        "tg:id_1",
		ScopeHash:      "scope_1",
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: "bogus",
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for invalid delivery_status, got %v", err)
	}

	// Upsert with default delivery_status='pending'.
	exp1 := t0.Add(10 * time.Minute)
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash: botA,
		SessionID:  "sess_race",
		OwnerID:    "tg:id_owner_1",
		ScopeHash:  "scope_hash_1",
		Revision:   1,
		State:      TelegramSessionStateSelecting,
		ExpiresAt:  exp1,
		CreatedAt:  t0,
		UpdatedAt:  t0,
	}); err != nil {
		t.Fatalf("UpsertTelegramSessionReceipt initial: %v", err)
	}
	got, found, err := st.GetTelegramSessionReceipt(ctx, botA, "sess_race")
	if err != nil || !found {
		t.Fatalf("GetTelegramSessionReceipt: found=%v err=%v", found, err)
	}
	if got.DeliveryStatus != TelegramDeliveryPending || got.Revision != 1 || got.State != TelegramSessionStateSelecting || !got.CreatedAt.Equal(t0) || !got.ExpiresAt.Equal(exp1) {
		t.Fatalf("unexpected initial session receipt: %+v", got)
	}

	// Re-upsert preserves original CreatedAt.
	t1 := t0.Add(5 * time.Second)
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_race",
		OwnerID:        "tg:id_owner_1",
		ScopeHash:      "scope_hash_1",
		Revision:       2,
		State:          TelegramSessionStateAwaitingConfirm,
		LogicalKeyHash: "lkey_hash_1",
		DeliveryStatus: TelegramDeliverySent,
		ExpiresAt:      t1.Add(2 * time.Minute),
		UpdatedAt:      t1,
	}); err != nil {
		t.Fatalf("UpsertTelegramSessionReceipt update: %v", err)
	}
	got, _, _ = st.GetTelegramSessionReceipt(ctx, botA, "sess_race")
	if !got.CreatedAt.Equal(t0) || !got.UpdatedAt.Equal(t1) || got.Revision != 2 || got.LogicalKeyHash != "lkey_hash_1" || got.DeliveryStatus != TelegramDeliverySent {
		t.Fatalf("re-upsert did not preserve created_at or update fields: %+v", got)
	}

	// CAS on missing session returns swapped=false, current zero, err=nil.
	swapped, curMissing, err := st.CompareAndSwapTelegramSessionReceipt(ctx, botA, "no_such_sess", 1, TelegramSessionReceipt{
		Revision: 2,
		State:    TelegramSessionStateCancelled,
	})
	if err != nil || swapped || curMissing.SessionID != "" {
		t.Fatalf("CAS missing session: swapped=%v cur=%+v err=%v", swapped, curMissing, err)
	}

	// CAS rejecting immutable owner/scope change or non-advancing revision.
	if _, _, err := st.CompareAndSwapTelegramSessionReceipt(ctx, botA, "sess_race", 2, TelegramSessionReceipt{
		OwnerID:  "tg:id_attacker",
		Revision: 3,
		State:    TelegramSessionStateConfirming,
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected error on owner_id mutation in CAS, got %v", err)
	}
	if _, _, err := st.CompareAndSwapTelegramSessionReceipt(ctx, botA, "sess_race", 2, TelegramSessionReceipt{
		ScopeHash: "scope_other_chat",
		Revision:  3,
		State:     TelegramSessionStateConfirming,
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected error on scope_hash mutation in CAS, got %v", err)
	}
	if _, _, err := st.CompareAndSwapTelegramSessionReceipt(ctx, botA, "sess_race", 2, TelegramSessionReceipt{
		Revision: 2,
		State:    TelegramSessionStateConfirming,
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected error when next.Revision <= expectedRev, got %v", err)
	}

	// Concurrent CAS race (confirm vs cancel across 12 goroutines on expectedRev=2): strictly 1 winner!
	const racers = 12
	type casOutcome struct {
		swapped bool
		current TelegramSessionReceipt
		err     error
		target  string
	}
	outcomes := make([]casOutcome, racers)
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			targetState := TelegramSessionStateConfirming
			if idx%2 == 1 {
				targetState = TelegramSessionStateCancelled
			}
			<-startCh
			ok, cur, cErr := st.CompareAndSwapTelegramSessionReceipt(ctx, botA, "sess_race", 2, TelegramSessionReceipt{
				State:     targetState,
				UpdatedAt: t1.Add(time.Duration(idx+1) * time.Second),
			})
			outcomes[idx] = casOutcome{swapped: ok, current: cur, err: cErr, target: targetState}
		}(i)
	}
	close(startCh)
	wg.Wait()

	winnerCount := 0
	var winningState string
	for i, o := range outcomes {
		if o.err != nil {
			t.Fatalf("racer %d unexpected error: %v", i, o.err)
		}
		if o.swapped {
			winnerCount++
			winningState = o.target
			if o.current.Revision != 3 || o.current.State != o.target || o.current.LogicalKeyHash != "lkey_hash_1" {
				t.Fatalf("winner %d returned unexpected current: %+v", i, o.current)
			}
		}
	}
	if winnerCount != 1 {
		t.Fatalf("concurrent CAS winners = %d, want strictly 1", winnerCount)
	}
	for i, o := range outcomes {
		if !o.swapped {
			if o.current.Revision != 3 || o.current.State != winningState {
				t.Fatalf("loser %d saw stale/wrong current %+v (want rev=3 state=%s)", i, o.current, winningState)
			}
		}
	}

	// Startup invalidation: seed all 8 states for botA plus 1 active session for botB.
	allStates := []struct {
		id         string
		bot        string
		state      string
		shouldInv  bool
		initRev    int64
		logicalKey string
	}{
		{"s_selecting", botA, TelegramSessionStateSelecting, true, 1, ""},
		{"s_awaiting", botA, TelegramSessionStateAwaitingConfirm, true, 2, "lk_await"},
		{"s_confirming", botA, TelegramSessionStateConfirming, true, 3, "lk_conf"},
		{"s_confirmed_preview", botA, TelegramSessionStateConfirmedPreview, false, 4, "lk_prev"},
		{"s_cancelled", botA, TelegramSessionStateCancelled, false, 2, ""},
		{"s_expired", botA, TelegramSessionStateExpired, false, 2, ""},
		{"s_superseded", botA, TelegramSessionStateSuperseded, false, 2, ""},
		{"s_already_restart", botA, TelegramSessionStateRestartInvalidated, false, 5, ""},
		{"s_other_bot_active", botB, TelegramSessionStateSelecting, false, 1, ""},
	}
	for _, tc := range allStates {
		if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
			BotKeyHash:     tc.bot,
			SessionID:      tc.id,
			OwnerID:        "tg:id_owner_2",
			ScopeHash:      "scope_" + tc.id,
			Revision:       tc.initRev,
			State:          tc.state,
			LogicalKeyHash: tc.logicalKey,
			DeliveryStatus: TelegramDeliverySent,
			ExpiresAt:      t0.Add(30 * time.Minute),
			CreatedAt:      t0,
			UpdatedAt:      t0,
		}); err != nil {
			t.Fatalf("seed session %s: %v", tc.id, err)
		}
	}

	// Note: sess_race may also be in TelegramSessionStateConfirming (if an even racer won) or Cancelled.
	wantInvalidated := int64(3)
	if winningState == TelegramSessionStateConfirming {
		wantInvalidated = 4
	}
	tRestart := t0.Add(time.Hour)
	n, err := st.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tRestart)
	if err != nil {
		t.Fatalf("InvalidateActiveTelegramSessionsOnStartup: %v", err)
	}
	if n != wantInvalidated {
		t.Fatalf("invalidated count = %d, want %d", n, wantInvalidated)
	}

	// Repeat call must be idempotent (0 affected).
	n2, err := st.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tRestart.Add(time.Minute))
	if err != nil || n2 != 0 {
		t.Fatalf("repeat InvalidateActiveTelegramSessionsOnStartup = %d (err=%v), want 0", n2, err)
	}

	// Restart DB and verify all receipt rows are preserved with accurate states & revisions.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	for _, tc := range allStates {
		rec, found, err := st2.GetTelegramSessionReceipt(ctx, tc.bot, tc.id)
		if err != nil || !found {
			t.Fatalf("session %s missing after startup invalidation/restart: found=%v err=%v", tc.id, found, err)
		}
		if tc.shouldInv {
			if rec.State != TelegramSessionStateRestartInvalidated || rec.Revision != tc.initRev+1 || !rec.UpdatedAt.Equal(tRestart) {
				t.Fatalf("active session %s not invalidated properly: %+v", tc.id, rec)
			}
			if rec.OwnerID != "tg:id_owner_2" || rec.LogicalKeyHash != tc.logicalKey {
				t.Fatalf("invalidated session %s lost preserved metadata: %+v", tc.id, rec)
			}
		} else {
			if rec.State != tc.state || rec.Revision != tc.initRev {
				t.Fatalf("non-draft or other-bot session %s was unexpectedly altered: %+v", tc.id, rec)
			}
		}
	}

	// Stale pre-restart button CAS against s_awaiting (old rev=2) must fail and reveal restart_invalidated!
	swapped, curAfterRestart, err := st2.CompareAndSwapTelegramSessionReceipt(ctx, botA, "s_awaiting", 2, TelegramSessionReceipt{
		Revision: 3,
		State:    TelegramSessionStateConfirming,
	})
	if err != nil || swapped || curAfterRestart.State != TelegramSessionStateRestartInvalidated || curAfterRestart.Revision != 3 {
		t.Fatalf("stale pre-restart CAS mismatch: swapped=%v cur=%+v err=%v", swapped, curAfterRestart, err)
	}
}

func TestTelegramPersistenceZeroPlaintextSecretLeakageInDBAndWAL(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_zero_leak", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	_, dk := mustRandomKeyB64(t, 32)
	_, ik := mustRandomKeyB64(t, 32)
	kr, err := NewCryptoKeyRing(dk, ik)
	if err != nil {
		t.Fatal(err)
	}

	const (
		canaryBotToken    = "900000001:CANARY_BOT_TOKEN_XYZ987"
		canaryUID         = "9007199254740993"
		canaryChatID      = "-100900719925474"
		canarySubURL      = "https://sub.example.invalid/feed?secret=CANARY_SUB_URL_SECRET"
		canaryRuleName    = "CANARY_PRIVATE_RULE_VIP"
		canaryCallbackRaw = "cbq_CANARY_RAW_CALLBACK_991"
		canaryOriginRaw   = "origin_CANARY_MSG_TEXT_7788"
		canaryUpdateJSON  = `{"update_id":777,"message":{"text":"/speed CANARY_SUB_URL_SECRET"}}`
	)

	botKeyHash := kr.IndexHMAC("tg:bot", canaryBotToken)
	scopeHash := kr.IndexHMAC("tg:scope", botKeyHash, canaryChatID, canaryUID, "msg:42")
	originKeyHash := kr.IndexHMAC("tg:origin", botKeyHash, canaryChatID, canaryUID, canaryOriginRaw)
	cbHash := kr.IndexHMAC("tg:callback", botKeyHash, canaryCallbackRaw)
	logicalKeyHash := kr.IndexHMAC("tg:logical", botKeyHash, "tg:id_opaque_99", canarySubURL, canaryRuleName)
	now := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)

	// Verify sanitizer actively rejects accidental raw URLs, Bot paths, raw JSON, or whitespace text.
	if err := st.SaveTelegramBotCursor(ctx, TelegramBotCursor{
		BotKeyHash: "/bot" + canaryBotToken + "/getUpdates",
		NextOffset: 1,
	}); !errors.Is(err, ErrInvalidTelegramCursor) {
		t.Fatalf("expected raw bot path to be rejected, got %v", err)
	}
	if _, err := st.RecordTelegramUpdateReceipt(ctx, TelegramUpdateReceipt{
		BotKeyHash: botKeyHash,
		UpdateID:   777,
		UpdateKind: "message",
		Outcome:    canaryUpdateJSON,
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected raw JSON update in outcome to be rejected, got %v", err)
	}
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash:     botKeyHash,
		SessionID:      "sess_reject_url",
		OwnerID:        "tg:id_opaque_99",
		ScopeHash:      scopeHash,
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		LogicalKeyHash: canarySubURL,
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected raw URL in logical_key_hash to be rejected, got %v", err)
	}
	if _, _, err := st.TryClaimTelegramOriginReceipt(ctx, TelegramOriginReceipt{
		BotKeyHash:    botKeyHash,
		OriginKeyHash: canarySubURL,
		OwnerID:       "tg:id_opaque_99",
		ScopeHash:     scopeHash,
		SessionID:     "sess_reject_origin_url",
		State:         TelegramSessionStateSelecting,
	}, TelegramSessionReceipt{
		BotKeyHash: botKeyHash,
		SessionID:  "sess_reject_origin_url",
		OwnerID:    "tg:id_opaque_99",
		ScopeHash:  scopeHash,
		Revision:   1,
		State:      TelegramSessionStateSelecting,
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected raw URL in origin_key_hash to be rejected, got %v", err)
	}

	// Persist sanitized hashed records across all 5 Telegram tables.
	if _, err := st.RecordTelegramUpdateAndAdvanceCursor(ctx, TelegramUpdateReceipt{
		BotKeyHash: botKeyHash,
		UpdateID:   777,
		UpdateKind: "message",
		Outcome:    TelegramUpdateOutcomeCompleted,
		CreatedAt:  now,
	}, 778, false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
		BotKeyHash:     botKeyHash,
		CallbackIDHash: cbHash,
		SessionID:      "tgs_opaque_01",
		Revision:       1,
		Outcome:        "answered_ok",
		CreatedAt:      now,
	}); err != nil {
		t.Fatal(err)
	}
	claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, TelegramOriginReceipt{
		BotKeyHash:     botKeyHash,
		OriginKeyHash:  originKeyHash,
		OwnerID:        "tg:id_opaque_99",
		ScopeHash:      scopeHash,
		SessionID:      "tgs_opaque_01",
		State:          TelegramSessionStateAwaitingConfirm,
		LogicalKeyHash: logicalKeyHash,
		DeliveryStatus: TelegramDeliverySent,
		ExpiresAt:      now.Add(2 * time.Minute),
		CreatedAt:      now,
		UpdatedAt:      now,
	}, TelegramSessionReceipt{
		BotKeyHash:     botKeyHash,
		SessionID:      "tgs_opaque_01",
		OwnerID:        "tg:id_opaque_99",
		ScopeHash:      scopeHash,
		Revision:       1,
		State:          TelegramSessionStateAwaitingConfirm,
		LogicalKeyHash: logicalKeyHash,
		DeliveryStatus: TelegramDeliverySent,
		ExpiresAt:      now.Add(2 * time.Minute),
		CreatedAt:      now,
		UpdatedAt:      now,
	})
	if err != nil || !claimed {
		t.Fatalf("TryClaimTelegramOriginReceipt zero-leak test: claimed=%v err=%v", claimed, err)
	}

	// Scan BOTH open DB + WAL files AND closed DB bytes for zero leakage.
	forbidden := [][]byte{
		[]byte(canaryBotToken),
		[]byte("CANARY_BOT_TOKEN_XYZ987"),
		[]byte(canaryUID),
		[]byte(canaryChatID),
		[]byte(canarySubURL),
		[]byte("CANARY_SUB_URL_SECRET"),
		[]byte(canaryRuleName),
		[]byte(canaryCallbackRaw),
		[]byte(canaryOriginRaw),
	}

	scanFiles := func(stage string) {
		t.Helper()
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			raw, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			for _, marker := range forbidden {
				if bytes.Contains(raw, marker) {
					t.Fatalf("[%s] file %s leaked forbidden plaintext marker %q", stage, filepath.Base(p), string(marker))
				}
			}
		}
	}

	scanFiles("while-open-wal")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	scanFiles("after-close")
}

func TestTelegramUpdateReceiptOutcomeLifecycleAndMinIncomplete(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tg_upd_lifecycle", "koigo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Verify IsTerminalTelegramUpdateOutcome strictly classifies outcomes.
	for _, outcome := range []string{
		TelegramUpdateOutcomeCompleted,
		TelegramUpdateOutcomeIgnored,
		TelegramUpdateOutcomeRejected,
		TelegramUpdateOutcomeDeliveryUnknown,
	} {
		if !IsTerminalTelegramUpdateOutcome(outcome) {
			t.Fatalf("expected %q to be terminal", outcome)
		}
	}
	for _, outcome := range []string{
		TelegramUpdateOutcomeInFlight,
		TelegramUpdateOutcomeAccepted,
		"",
		"handled",
		"pending",
	} {
		if IsTerminalTelegramUpdateOutcome(outcome) {
			t.Fatalf("expected %q to be non-terminal", outcome)
		}
	}

	botA := "bot_r02_a"
	botB := "bot_r02_b"
	t0 := time.Date(2026, 12, 12, 19, 0, 0, 0, time.UTC)

	// Validation and empty state.
	if _, _, err := st.GetTelegramUpdateReceipt(ctx, botA, -1); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for negative updateID, got %v", err)
	}
	if _, found, err := st.GetTelegramUpdateReceipt(ctx, botA, 800); err != nil || found {
		t.Fatalf("expected absent update receipt, got found=%v err=%v", found, err)
	}
	if minID, found, err := st.MinIncompleteTelegramUpdateID(ctx, botA); err != nil || found || minID != 0 {
		t.Fatalf("expected no incomplete update IDs, got minID=%d found=%v err=%v", minID, found, err)
	}

	// Non-terminal insert (in_flight) -> upgrade to accepted -> upgrade to completed; original created_at preserved.
	alreadyTerm, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   800,
		UpdateKind: "message",
		Outcome:    TelegramUpdateOutcomeInFlight,
		CreatedAt:  t0,
	})
	if err != nil || alreadyTerm {
		t.Fatalf("initial in_flight upsert: alreadyTerm=%v err=%v", alreadyTerm, err)
	}
	rec, found, err := st.GetTelegramUpdateReceipt(ctx, botA, 800)
	if err != nil || !found || rec.Outcome != TelegramUpdateOutcomeInFlight || rec.UpdateKind != "message" || !rec.CreatedAt.Equal(t0) {
		t.Fatalf("unexpected in_flight receipt: %+v found=%v err=%v", rec, found, err)
	}

	alreadyTerm, err = st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   800,
		UpdateKind: "message",
		Outcome:    TelegramUpdateOutcomeAccepted,
		CreatedAt:  t0.Add(time.Second),
	})
	if err != nil || alreadyTerm {
		t.Fatalf("in_flight -> accepted upgrade: alreadyTerm=%v err=%v", alreadyTerm, err)
	}
	rec, _, _ = st.GetTelegramUpdateReceipt(ctx, botA, 800)
	if rec.Outcome != TelegramUpdateOutcomeAccepted || !rec.CreatedAt.Equal(t0) {
		t.Fatalf("accepted upgrade damaged receipt: %+v", rec)
	}

	alreadyTerm, err = st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   800,
		UpdateKind: "message",
		Outcome:    TelegramUpdateOutcomeCompleted,
		CreatedAt:  t0.Add(2 * time.Second),
	})
	if err != nil || alreadyTerm {
		t.Fatalf("accepted -> completed upgrade: alreadyTerm=%v err=%v", alreadyTerm, err)
	}
	rec, _, _ = st.GetTelegramUpdateReceipt(ctx, botA, 800)
	if rec.Outcome != TelegramUpdateOutcomeCompleted || !rec.CreatedAt.Equal(t0) {
		t.Fatalf("completed upgrade damaged receipt: %+v", rec)
	}

	// Terminal outcomes MUST NEVER be downgraded or overwritten.
	terminalCases := []struct {
		id      int64
		outcome string
	}{
		{800, TelegramUpdateOutcomeCompleted},
		{801, TelegramUpdateOutcomeIgnored},
		{802, TelegramUpdateOutcomeRejected},
		{803, TelegramUpdateOutcomeDeliveryUnknown},
	}
	for _, tc := range terminalCases[1:] {
		at, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
			BotKeyHash: botA,
			UpdateID:   tc.id,
			UpdateKind: "message",
			Outcome:    tc.outcome,
			CreatedAt:  t0,
		})
		if err != nil || at {
			t.Fatalf("seed terminal %d (%s): alreadyTerm=%v err=%v", tc.id, tc.outcome, at, err)
		}
	}
	for _, tc := range terminalCases {
		for _, attempt := range []string{
			TelegramUpdateOutcomeInFlight,
			TelegramUpdateOutcomeAccepted,
			TelegramUpdateOutcomeCompleted,
			TelegramUpdateOutcomeIgnored,
			TelegramUpdateOutcomeRejected,
			TelegramUpdateOutcomeDeliveryUnknown,
		} {
			at, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
				BotKeyHash: botA,
				UpdateID:   tc.id,
				UpdateKind: "callback_query",
				Outcome:    attempt,
				CreatedAt:  t0.Add(time.Minute),
			})
			if err != nil || !at {
				t.Fatalf("terminal %d (%s) overwrite with %s: alreadyTerm=%v err=%v, want true/nil", tc.id, tc.outcome, attempt, at, err)
			}
			got, _, _ := st.GetTelegramUpdateReceipt(ctx, botA, tc.id)
			if got.Outcome != tc.outcome || got.UpdateKind != "message" {
				t.Fatalf("terminal receipt %d was mutated: got=%+v want outcome=%s", tc.id, got, tc.outcome)
			}
		}
	}

	// Concurrent settlement race on an in_flight update: strictly 1 settles it (alreadyTerminal=false), rest see alreadyTerminal=true.
	if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA,
		UpdateID:   810,
		UpdateKind: "message",
		Outcome:    TelegramUpdateOutcomeInFlight,
		CreatedAt:  t0,
	}); err != nil {
		t.Fatal(err)
	}
	const racers = 12
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	var settledCount int
	var mu sync.Mutex
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			out := TelegramUpdateOutcomeCompleted
			if idx%2 == 1 {
				out = TelegramUpdateOutcomeIgnored
			}
			at, rErr := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
				BotKeyHash: botA,
				UpdateID:   810,
				UpdateKind: "message",
				Outcome:    out,
			})
			if rErr != nil {
				t.Errorf("concurrent upsert err: %v", rErr)
				return
			}
			if !at {
				mu.Lock()
				settledCount++
				mu.Unlock()
			}
		}(i)
	}
	close(startCh)
	wg.Wait()
	if settledCount != 1 {
		t.Fatalf("concurrent terminal settlement winners = %d, want 1", settledCount)
	}

	// MinIncompleteTelegramUpdateID across terminal + non-terminal + update_id=0 + bot isolation.
	if minID, found, err := st.MinIncompleteTelegramUpdateID(ctx, botA); err != nil || found || minID != 0 {
		t.Fatalf("after all settled expected none, got minID=%d found=%v err=%v", minID, found, err)
	}
	// Incomplete on botB must not leak into botA.
	if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botB,
		UpdateID:   5,
		UpdateKind: "message",
		Outcome:    TelegramUpdateOutcomeInFlight,
		CreatedAt:  t0,
	}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.MinIncompleteTelegramUpdateID(ctx, botA); err != nil || found {
		t.Fatalf("botB incomplete receipt leaked into botA: found=%v err=%v", found, err)
	}

	// Insert non-terminal update IDs 905 (in_flight), 902 (accepted), and 0 (in_flight).
	for _, r := range []TelegramUpdateReceipt{
		{BotKeyHash: botA, UpdateID: 905, UpdateKind: "message", Outcome: TelegramUpdateOutcomeInFlight, CreatedAt: t0},
		{BotKeyHash: botA, UpdateID: 902, UpdateKind: "message", Outcome: TelegramUpdateOutcomeAccepted, CreatedAt: t0},
		{BotKeyHash: botA, UpdateID: 0, UpdateKind: "message", Outcome: TelegramUpdateOutcomeInFlight, CreatedAt: t0},
	} {
		if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if minID, found, err := st.MinIncompleteTelegramUpdateID(ctx, botA); err != nil || !found || minID != 0 {
		t.Fatalf("MinIncompleteTelegramUpdateID with update_id=0: minID=%d found=%v err=%v, want 0/true", minID, found, err)
	}
	// Settle 0 -> min becomes 902.
	if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA, UpdateID: 0, UpdateKind: "message", Outcome: TelegramUpdateOutcomeCompleted,
	}); err != nil {
		t.Fatal(err)
	}
	if minID, found, err := st.MinIncompleteTelegramUpdateID(ctx, botA); err != nil || !found || minID != 902 {
		t.Fatalf("MinIncompleteTelegramUpdateID after settling 0: minID=%d found=%v err=%v, want 902/true", minID, found, err)
	}
	// Settle 902 -> min becomes 905.
	if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA, UpdateID: 902, UpdateKind: "message", Outcome: TelegramUpdateOutcomeRejected,
	}); err != nil {
		t.Fatal(err)
	}
	if minID, found, err := st.MinIncompleteTelegramUpdateID(ctx, botA); err != nil || !found || minID != 905 {
		t.Fatalf("MinIncompleteTelegramUpdateID after settling 902: minID=%d found=%v err=%v, want 905/true", minID, found, err)
	}
	// Settle 905 -> none remain.
	if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botA, UpdateID: 905, UpdateKind: "message", Outcome: TelegramUpdateOutcomeDeliveryUnknown,
	}); err != nil {
		t.Fatal(err)
	}
	if minID, found, err := st.MinIncompleteTelegramUpdateID(ctx, botA); err != nil || found || minID != 0 {
		t.Fatalf("MinIncompleteTelegramUpdateID after settling 905: minID=%d found=%v err=%v, want 0/false", minID, found, err)
	}
}

func TestTelegramAdvanceBotCursorMonotonicResetAndValidation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_adv_cursor", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	botA := "bot_adv_a"
	botB := "bot_adv_b"
	t0 := time.Date(2026, 12, 12, 20, 0, 0, 0, time.UTC)

	// Reject negative values and unsafe botKeyHash.
	if err := st.AdvanceTelegramBotCursor(ctx, botA, -1, 10, false, t0); !errors.Is(err, ErrInvalidTelegramCursor) {
		t.Fatalf("expected ErrInvalidTelegramCursor for negative lastUpdateID, got %v", err)
	}
	if err := st.AdvanceTelegramBotCursor(ctx, botA, 10, -1, false, t0); !errors.Is(err, ErrInvalidTelegramCursor) {
		t.Fatalf("expected ErrInvalidTelegramCursor for negative nextOffset, got %v", err)
	}
	if err := st.AdvanceTelegramBotCursor(ctx, "/bot/bad", 10, 11, false, t0); !errors.Is(err, ErrInvalidTelegramCursor) {
		t.Fatalf("expected ErrInvalidTelegramCursor for invalid botKeyHash, got %v", err)
	}
	if _, found, err := st.GetTelegramBotCursor(ctx, botA); err != nil || found {
		t.Fatalf("rejected calls should not create cursor: found=%v err=%v", found, err)
	}

	// First advance creates cursor.
	if err := st.AdvanceTelegramBotCursor(ctx, botA, 100, 101, false, t0); err != nil {
		t.Fatalf("initial advance: %v", err)
	}
	if err := st.AdvanceTelegramBotCursor(ctx, botB, 50, 51, false, t0); err != nil {
		t.Fatalf("botB initial advance: %v", err)
	}
	cur, found, err := st.GetTelegramBotCursor(ctx, botA)
	if err != nil || !found || cur.LastUpdateID != 100 || cur.NextOffset != 101 || !cur.UpdatedAt.Equal(t0) {
		t.Fatalf("initial cursor mismatch: %+v found=%v err=%v", cur, found, err)
	}

	// Monotonic advance moves forward.
	t1 := t0.Add(10 * time.Second)
	if err := st.AdvanceTelegramBotCursor(ctx, botA, 105, 106, false, t1); err != nil {
		t.Fatalf("forward advance: %v", err)
	}
	cur, _, _ = st.GetTelegramBotCursor(ctx, botA)
	if cur.LastUpdateID != 105 || cur.NextOffset != 106 || !cur.UpdatedAt.Equal(t1) {
		t.Fatalf("forward cursor mismatch: %+v", cur)
	}

	// Lower or equal advance with allowReset=false MUST NOT regress cursor or bump updated_at.
	t2 := t1.Add(30 * time.Second)
	if err := st.AdvanceTelegramBotCursor(ctx, botA, 102, 103, false, t2); err != nil {
		t.Fatalf("lower monotonic advance: %v", err)
	}
	if err := st.AdvanceTelegramBotCursor(ctx, botA, 105, 106, false, t2); err != nil {
		t.Fatalf("equal monotonic advance: %v", err)
	}
	cur, _, _ = st.GetTelegramBotCursor(ctx, botA)
	if cur.LastUpdateID != 105 || cur.NextOffset != 106 || !cur.UpdatedAt.Equal(t1) {
		t.Fatalf("non-advancing monotonic call mutated cursor: %+v (want 105/106 at %v)", cur, t1)
	}

	// Partial advance (higher nextOffset, lower lastUpdateID) keeps MAX of both.
	if err := st.AdvanceTelegramBotCursor(ctx, botA, 104, 107, false, t2); err != nil {
		t.Fatalf("partial advance: %v", err)
	}
	cur, _, _ = st.GetTelegramBotCursor(ctx, botA)
	if cur.LastUpdateID != 105 || cur.NextOffset != 107 || !cur.UpdatedAt.Equal(t2) {
		t.Fatalf("partial advance mismatch: %+v", cur)
	}

	// Explicit post-idle re-anchor (allowReset=true) overwrites cursor cleanly.
	tReset := t2.Add(8 * 24 * time.Hour)
	if err := st.AdvanceTelegramBotCursor(ctx, botA, 12, 13, true, tReset); err != nil {
		t.Fatalf("post-idle reset: %v", err)
	}
	cur, _, _ = st.GetTelegramBotCursor(ctx, botA)
	if cur.LastUpdateID != 12 || cur.NextOffset != 13 || !cur.UpdatedAt.Equal(tReset) {
		t.Fatalf("post-idle reset mismatch: %+v", cur)
	}

	// Persist across restart and verify botB isolation.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	curA, found, err := st2.GetTelegramBotCursor(ctx, botA)
	if err != nil || !found || curA.LastUpdateID != 12 || curA.NextOffset != 13 || !curA.UpdatedAt.Equal(tReset) {
		t.Fatalf("botA cursor after restart mismatch: %+v found=%v err=%v", curA, found, err)
	}
	curB, found, err := st2.GetTelegramBotCursor(ctx, botB)
	if err != nil || !found || curB.LastUpdateID != 50 || curB.NextOffset != 51 {
		t.Fatalf("botB cursor after restart mismatch: %+v found=%v err=%v", curB, found, err)
	}
}

func TestTelegramOriginReceiptClaimReclaimRaceAndSessionSync(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_origin", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	botA := "bot_orig_a"
	botB := "bot_orig_b"
	owner := "tg:id_owner_r03"
	scope := "scope_r03_main"
	t0 := time.Date(2026, 12, 12, 21, 0, 0, 0, time.UTC)

	makePair := func(bot, originKey, sc, sessID, state, logicalKey, deliv string, rev int64, ts time.Time) (TelegramOriginReceipt, TelegramSessionReceipt) {
		o := TelegramOriginReceipt{
			BotKeyHash:     bot,
			OriginKeyHash:  originKey,
			OwnerID:        owner,
			ScopeHash:      sc,
			SessionID:      sessID,
			State:          state,
			LogicalKeyHash: logicalKey,
			DeliveryStatus: deliv,
			ExpiresAt:      ts.Add(5 * time.Minute),
			CreatedAt:      ts,
			UpdatedAt:      ts,
		}
		s := TelegramSessionReceipt{
			BotKeyHash:     bot,
			SessionID:      sessID,
			OwnerID:        owner,
			ScopeHash:      sc,
			Revision:       rev,
			State:          state,
			LogicalKeyHash: logicalKey,
			DeliveryStatus: deliv,
			ExpiresAt:      ts.Add(5 * time.Minute),
			CreatedAt:      ts,
			UpdatedAt:      ts,
		}
		return o, s
	}

	// Absent lookup + validation errors leave zero rows.
	if _, found, err := st.GetTelegramOriginReceipt(ctx, botA, "missing_origin"); err != nil || found {
		t.Fatalf("expected absent origin receipt, got found=%v err=%v", found, err)
	}
	oBad, sBad := makePair(botA, "orig_mismatch", scope, "sess_m1", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t0)
	sBad.SessionID = "sess_m2"
	if _, _, err := st.TryClaimTelegramOriginReceipt(ctx, oBad, sBad); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for mismatched session_id, got %v", err)
	}
	sBad.SessionID = "sess_m1"
	sBad.OwnerID = "tg:other_owner"
	if _, _, err := st.TryClaimTelegramOriginReceipt(ctx, oBad, sBad); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for mismatched owner_id, got %v", err)
	}
	sBad.OwnerID = owner
	sBad.ScopeHash = "scope_other"
	if _, _, err := st.TryClaimTelegramOriginReceipt(ctx, oBad, sBad); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for mismatched scope_hash, got %v", err)
	}
	sBad.ScopeHash = scope
	sBad.Revision = 0
	if _, _, err := st.TryClaimTelegramOriginReceipt(ctx, oBad, sBad); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for revision=0, got %v", err)
	}
	if _, found, _ := st.GetTelegramOriginReceipt(ctx, botA, "orig_mismatch"); found {
		t.Fatalf("rejected claim wrote origin receipt")
	}

	// 1. Fresh claim writes BOTH origin and session receipts atomically.
	o1, s1 := makePair(botA, "orig_confirmed_flow", scope, "sess_conf_1", TelegramSessionStateSelecting, "", "", 1, t0)
	claimed, existing, err := st.TryClaimTelegramOriginReceipt(ctx, o1, s1)
	if err != nil || !claimed || existing.OriginKeyHash != "" {
		t.Fatalf("fresh claim failed: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	gotOrig, found, err := st.GetTelegramOriginReceipt(ctx, botA, "orig_confirmed_flow")
	if err != nil || !found || gotOrig.SessionID != "sess_conf_1" || gotOrig.DeliveryStatus != TelegramDeliveryPending || gotOrig.State != TelegramSessionStateSelecting {
		t.Fatalf("fresh origin receipt mismatch: %+v found=%v err=%v", gotOrig, found, err)
	}
	gotSess, found, err := st.GetTelegramSessionReceipt(ctx, botA, "sess_conf_1")
	if err != nil || !found || gotSess.DeliveryStatus != TelegramDeliveryPending || gotSess.Revision != 1 {
		t.Fatalf("fresh session receipt mismatch: %+v found=%v err=%v", gotSess, found, err)
	}

	// 2. Duplicate while active pending MUST fail and return existing.
	o1Dup, s1Dup := makePair(botA, "orig_confirmed_flow", scope, "sess_conf_dup_pending", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t0.Add(time.Second))
	claimed, existing, err = st.TryClaimTelegramOriginReceipt(ctx, o1Dup, s1Dup)
	if err != nil || claimed || existing.SessionID != "sess_conf_1" || existing.DeliveryStatus != TelegramDeliveryPending {
		t.Fatalf("duplicate pending claim should fail: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	if _, found, _ := st.GetTelegramSessionReceipt(ctx, botA, "sess_conf_dup_pending"); found {
		t.Fatalf("duplicate claim leaked session row")
	}

	// 3. UpsertTelegramSessionReceipt syncs telegram_origin_receipts atomically.
	t1 := t0.Add(5 * time.Second)
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_conf_1",
		OwnerID:        owner,
		ScopeHash:      scope,
		Revision:       2,
		State:          TelegramSessionStateAwaitingConfirm,
		LogicalKeyHash: "lk_confirm_1",
		DeliveryStatus: TelegramDeliverySent,
		ExpiresAt:      t1.Add(3 * time.Minute),
		UpdatedAt:      t1,
	}); err != nil {
		t.Fatalf("UpsertTelegramSessionReceipt sync: %v", err)
	}
	gotOrig, _, _ = st.GetTelegramOriginReceipt(ctx, botA, "orig_confirmed_flow")
	if gotOrig.State != TelegramSessionStateAwaitingConfirm || gotOrig.DeliveryStatus != TelegramDeliverySent || gotOrig.LogicalKeyHash != "lk_confirm_1" || !gotOrig.UpdatedAt.Equal(t1) {
		t.Fatalf("UpsertTelegramSessionReceipt did not sync origin receipt: %+v", gotOrig)
	}

	// Duplicate while active sent MUST fail and return synced existing state.
	o1DupSent, s1DupSent := makePair(botA, "orig_confirmed_flow", scope, "sess_conf_dup_sent", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t1.Add(time.Second))
	claimed, existing, err = st.TryClaimTelegramOriginReceipt(ctx, o1DupSent, s1DupSent)
	if err != nil || claimed || existing.State != TelegramSessionStateAwaitingConfirm || existing.DeliveryStatus != TelegramDeliverySent {
		t.Fatalf("duplicate sent claim should fail: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// 4. CompareAndSwapTelegramSessionReceipt syncs origin ONLY when CAS succeeds.
	t2 := t1.Add(5 * time.Second)
	swapped, _, err := st.CompareAndSwapTelegramSessionReceipt(ctx, botA, "sess_conf_1", 1 /* stale rev */, TelegramSessionReceipt{
		Revision: 2,
		State:    TelegramSessionStateCancelled,
	})
	if err != nil || swapped {
		t.Fatalf("stale CAS should fail: swapped=%v err=%v", swapped, err)
	}
	gotOrig, _, _ = st.GetTelegramOriginReceipt(ctx, botA, "orig_confirmed_flow")
	if gotOrig.State != TelegramSessionStateAwaitingConfirm {
		t.Fatalf("failed CAS mutated origin receipt: %+v", gotOrig)
	}

	swapped, _, err = st.CompareAndSwapTelegramSessionReceipt(ctx, botA, "sess_conf_1", 2, TelegramSessionReceipt{
		State:          TelegramSessionStateConfirmedPreview,
		LogicalKeyHash: "lk_confirm_final",
		DeliveryStatus: TelegramDeliverySent,
		UpdatedAt:      t2,
	})
	if err != nil || !swapped {
		t.Fatalf("CAS to confirmed_preview failed: swapped=%v err=%v", swapped, err)
	}
	gotOrig, _, _ = st.GetTelegramOriginReceipt(ctx, botA, "orig_confirmed_flow")
	if gotOrig.State != TelegramSessionStateConfirmedPreview || gotOrig.LogicalKeyHash != "lk_confirm_final" || !gotOrig.UpdatedAt.Equal(t2) {
		t.Fatalf("CAS did not sync origin receipt: %+v", gotOrig)
	}

	// 5. Duplicate confirmed_preview MUST NEVER be reclaimed (even if delivery_status were failed).
	o1DupConf, s1DupConf := makePair(botA, "orig_confirmed_flow", scope, "sess_conf_dup_after", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t2.Add(time.Second))
	claimed, existing, err = st.TryClaimTelegramOriginReceipt(ctx, o1DupConf, s1DupConf)
	if err != nil || claimed || existing.State != TelegramSessionStateConfirmedPreview || existing.LogicalKeyHash != "lk_confirm_final" {
		t.Fatalf("duplicate confirmed_preview claim should fail: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	// Even a confirmed_preview row with delivery_status=failed must NEVER be reclaimed.
	oConfFail, sConfFail := makePair(botA, "orig_conf_deliv_failed", scope, "sess_conf_df", TelegramSessionStateConfirmedPreview, "lk_cf", TelegramDeliveryFailed, 1, t2)
	if claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, oConfFail, sConfFail); err != nil || !claimed {
		t.Fatalf("seed confirmed_preview+failed: claimed=%v err=%v", claimed, err)
	}
	oConfFail2, sConfFail2 := makePair(botA, "orig_conf_deliv_failed", scope, "sess_conf_df_2", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t2.Add(time.Second))
	if claimed, existing, err := st.TryClaimTelegramOriginReceipt(ctx, oConfFail2, sConfFail2); err != nil || claimed || existing.State != TelegramSessionStateConfirmedPreview {
		t.Fatalf("confirmed_preview+failed must NEVER reclaim: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// 6. delivery_unknown MUST NEVER be reclaimed.
	oUnk, sUnk := makePair(botA, "orig_delivery_unknown", scope, "sess_unk_1", TelegramSessionStateSelecting, "", TelegramDeliveryUnknown, 1, t2)
	if claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, oUnk, sUnk); err != nil || !claimed {
		t.Fatalf("seed delivery_unknown: claimed=%v err=%v", claimed, err)
	}
	oUnk2, sUnk2 := makePair(botA, "orig_delivery_unknown", scope, "sess_unk_2", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t2.Add(time.Second))
	if claimed, existing, err := st.TryClaimTelegramOriginReceipt(ctx, oUnk2, sUnk2); err != nil || claimed || existing.DeliveryStatus != TelegramDeliveryUnknown {
		t.Fatalf("delivery_unknown must NEVER reclaim: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// 7. Cancelled/expired/superseded MUST NEVER be reclaimed even when delivery_status=failed.
	for _, stName := range []string{
		TelegramSessionStateCancelled,
		TelegramSessionStateExpired,
		TelegramSessionStateSuperseded,
	} {
		origKey := "orig_term_" + stName
		oT, sT := makePair(botA, origKey, scope, "sess_term_"+stName, stName, "", TelegramDeliveryFailed, 1, t2)
		if claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, oT, sT); err != nil || !claimed {
			t.Fatalf("seed %s: claimed=%v err=%v", stName, claimed, err)
		}
		oT2, sT2 := makePair(botA, origKey, scope, "sess_term_retry_"+stName, TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t2.Add(time.Second))
		if claimed, existing, err := st.TryClaimTelegramOriginReceipt(ctx, oT2, sT2); err != nil || claimed || existing.State != stName {
			t.Fatalf("%s+failed must NEVER reclaim: claimed=%v existing=%+v err=%v", stName, claimed, existing, err)
		}
	}

	// 8. Explicit rev-1 pre-delivery failed active attempt CAN be reclaimed atomically
	// (returning the prior origin receipt in existing so callers can enforce RetryNotBefore),
	// whereas a rev > 1 failed session MUST NOT be reclaimed (defense in depth).
	oRev2Fail, sRev2Fail := makePair(botA, "orig_rev2_failed_no_reclaim", scope, "sess_rev2_fail_1", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 2, t2)
	if claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, oRev2Fail, sRev2Fail); err != nil || !claimed {
		t.Fatalf("seed rev-2 failed: claimed=%v err=%v", claimed, err)
	}
	oRev2Retry, sRev2Retry := makePair(botA, "orig_rev2_failed_no_reclaim", scope, "sess_rev2_fail_2", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t2.Add(time.Second))
	if claimed, existing, err := st.TryClaimTelegramOriginReceipt(ctx, oRev2Retry, sRev2Retry); err != nil || claimed || existing.SessionID != "sess_rev2_fail_1" {
		t.Fatalf("rev-2 failed active origin MUST NOT reclaim: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	oFail, sFail := makePair(botA, "orig_explicit_failed", scope, "sess_fail_1", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t2)
	if claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, oFail, sFail); err != nil || !claimed {
		t.Fatalf("claim before explicit fail: claimed=%v err=%v", claimed, err)
	}
	// Mark explicit rev-1 pre-delivery failure with RetryNotBefore via RecordTelegramOriginPreDeliveryFailure.
	retryDeadline := t2.Add(5 * time.Second)
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, "orig_explicit_failed", "sess_fail_1", retryDeadline, t2.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	tReclaim := t2.Add(3 * time.Second)
	oReclaim, sReclaim := makePair(botA, "orig_explicit_failed", scope, "sess_fail_reclaim_2", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, tReclaim)
	claimed, existing, err = st.TryClaimTelegramOriginReceipt(ctx, oReclaim, sReclaim)
	// R06-A: reclaiming an existing origin row returns claimed=true along with the prior origin
	// receipt in existing (DeliveryStatus=failed, SessionID=prev, RetryNotBefore intact) so the
	// caller can honor any remaining Telegram retry_after deadline before re-sending.
	if err != nil || !claimed || existing.OriginKeyHash != "orig_explicit_failed" || existing.SessionID != "sess_fail_1" || existing.DeliveryStatus != TelegramDeliveryFailed || !existing.RetryNotBefore.Equal(retryDeadline) {
		t.Fatalf("explicit failed active origin MUST reclaim cleanly returning prior receipt: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	gotReclaimedOrig, found, err := st.GetTelegramOriginReceipt(ctx, botA, "orig_explicit_failed")
	if err != nil || !found || gotReclaimedOrig.SessionID != "sess_fail_reclaim_2" || gotReclaimedOrig.DeliveryStatus != TelegramDeliveryPending || !gotReclaimedOrig.RetryNotBefore.IsZero() {
		t.Fatalf("reclaimed origin receipt mismatch: %+v found=%v err=%v", gotReclaimedOrig, found, err)
	}
	gotReclaimedSess, found, err := st.GetTelegramSessionReceipt(ctx, botA, "sess_fail_reclaim_2")
	if err != nil || !found || gotReclaimedSess.State != TelegramSessionStateSelecting {
		t.Fatalf("reclaimed session receipt missing: %+v found=%v err=%v", gotReclaimedSess, found, err)
	}
	// Now that reclaim moved it back to pending, another duplicate MUST be blocked.
	oReclaimDup, sReclaimDup := makePair(botA, "orig_explicit_failed", scope, "sess_fail_reclaim_3", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, tReclaim.Add(time.Second))
	if claimed, existing, err := st.TryClaimTelegramOriginReceipt(ctx, oReclaimDup, sReclaimDup); err != nil || claimed || existing.SessionID != "sess_fail_reclaim_2" {
		t.Fatalf("duplicate after reclaim should fail: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// 9. InvalidateActiveTelegramSessionsOnStartup marks delivered/pending/rev>1 active origins
	// restart_invalidated (blocking reclaim) while preserving provably undelivered rev-1 failed
	// origins + retry_not_before so post-restart recovery can reclaim them (M12 R06-A).
	oActSent, sActSent := makePair(botA, "orig_active_sent_pre_restart", scope, "sess_pre_sent", TelegramSessionStateAwaitingConfirm, "lk_pre", TelegramDeliverySent, 1, tReclaim)
	oActFail, sActFail := makePair(botA, "orig_active_fail_pre_restart", scope, "sess_pre_fail", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, tReclaim)
	preRestartRetry := tReclaim.Add(3 * time.Second)
	oActFail.RetryNotBefore = preRestartRetry
	oOtherBot, sOtherBot := makePair(botB, "orig_other_bot_active", scope, "sess_other_bot", TelegramSessionStateSelecting, "", TelegramDeliverySent, 1, tReclaim)
	for _, pair := range []struct {
		o TelegramOriginReceipt
		s TelegramSessionReceipt
	}{
		{oActSent, sActSent},
		{oActFail, sActFail},
		{oOtherBot, sOtherBot},
	} {
		if claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, pair.o, pair.s); err != nil || !claimed {
			t.Fatalf("seed pre-restart %s: claimed=%v err=%v", pair.o.OriginKeyHash, claimed, err)
		}
	}

	tRestart := tReclaim.Add(time.Hour)
	if _, err := st.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tRestart); err != nil {
		t.Fatalf("InvalidateActiveTelegramSessionsOnStartup: %v", err)
	}

	// Close & reopen to verify cross-restart persistence.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	// Active sent, pending (orig_explicit_failed), and rev-2 failed botA origins became
	// restart_invalidated and MUST NOT be reclaimed.
	for _, origKey := range []string{"orig_active_sent_pre_restart", "orig_explicit_failed", "orig_rev2_failed_no_reclaim"} {
		gotO, found, err := st2.GetTelegramOriginReceipt(ctx, botA, origKey)
		if err != nil || !found || gotO.State != TelegramSessionStateRestartInvalidated || !gotO.UpdatedAt.Equal(tRestart) || !gotO.RetryNotBefore.IsZero() {
			t.Fatalf("origin %s not marked restart_invalidated across restart: %+v found=%v err=%v", origKey, gotO, found, err)
		}
		oRetry, sRetry := makePair(botA, origKey, scope, "sess_post_restart_"+origKey, TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, tRestart.Add(time.Second))
		if claimed, existing, err := st2.TryClaimTelegramOriginReceipt(ctx, oRetry, sRetry); err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated {
			t.Fatalf("restart_invalidated origin %s must NEVER auto-resurrect: claimed=%v existing=%+v err=%v", origKey, claimed, existing, err)
		}
	}
	// Provably undelivered rev-1 pre-delivery failed origin survived startup invalidation with
	// retry_not_before intact and reclaims cleanly across restart!
	gotPreFail, found, err := st2.GetTelegramOriginReceipt(ctx, botA, "orig_active_fail_pre_restart")
	if err != nil || !found || gotPreFail.State != TelegramSessionStateSelecting || gotPreFail.DeliveryStatus != TelegramDeliveryFailed || !gotPreFail.RetryNotBefore.Equal(preRestartRetry) {
		t.Fatalf("rev-1 pre-delivery failed origin was unexpectedly invalidated across restart: %+v found=%v err=%v", gotPreFail, found, err)
	}
	oPreFailRetry, sPreFailRetry := makePair(botA, "orig_active_fail_pre_restart", scope, "sess_post_restart_reclaim_fail", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, tRestart.Add(time.Second))
	if claimed, existing, err := st2.TryClaimTelegramOriginReceipt(ctx, oPreFailRetry, sPreFailRetry); err != nil || !claimed || existing.SessionID != "sess_pre_fail" || existing.DeliveryStatus != TelegramDeliveryFailed || !existing.RetryNotBefore.Equal(preRestartRetry) {
		t.Fatalf("rev-1 pre-delivery failed origin MUST reclaim across restart with RetryNotBefore intact: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	// Confirmed origin and other bot's active origin remained untouched.
	if gotConf, _, _ := st2.GetTelegramOriginReceipt(ctx, botA, "orig_confirmed_flow"); gotConf.State != TelegramSessionStateConfirmedPreview {
		t.Fatalf("confirmed origin was altered by startup invalidation: %+v", gotConf)
	}
	if gotOther, _, _ := st2.GetTelegramOriginReceipt(ctx, botB, "orig_other_bot_active"); gotOther.State != TelegramSessionStateSelecting {
		t.Fatalf("other bot origin was altered by startup invalidation: %+v", gotOther)
	}

	// 10. Concurrent 12-way claim race on a single origin: strictly 1 wins, 0 orphan session rows!
	raceScope := "scope_r03_race_12"
	raceOrigin := "orig_race_12_way"
	const racers = 12
	type claimResult struct {
		claimed  bool
		existing TelegramOriginReceipt
		sessID   string
		err      error
	}
	results := make([]claimResult, racers)
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sid := "sess_race_" + strconv.Itoa(idx)
			oR, sR := makePair(botA, raceOrigin, raceScope, sid, TelegramSessionStateSelecting, "lk_race_shared", TelegramDeliveryPending, 1, tRestart.Add(2*time.Second))
			<-startCh
			ok, ex, rErr := st2.TryClaimTelegramOriginReceipt(ctx, oR, sR)
			results[idx] = claimResult{claimed: ok, existing: ex, sessID: sid, err: rErr}
		}(i)
	}
	close(startCh)
	wg.Wait()

	winners := 0
	var winningSess string
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("racer %d unexpected error: %v", i, r.err)
		}
		if r.claimed {
			winners++
			winningSess = r.sessID
		}
	}
	if winners != 1 {
		t.Fatalf("12-way concurrent origin claim winners = %d, want strictly 1", winners)
	}
	for i, r := range results {
		if !r.claimed && r.existing.SessionID != winningSess {
			t.Fatalf("loser %d saw wrong existing session %q, want %q", i, r.existing.SessionID, winningSess)
		}
	}

	// 11. CountTelegramSessionsByScope assertions (empty scope, race scope, mixed scope).
	tot0, conf0, lk0, err := st2.CountTelegramSessionsByScope(ctx, botA, "scope_never_seen")
	if err != nil || tot0 != 0 || conf0 != 0 || lk0 != 0 {
		t.Fatalf("empty scope count = (%d,%d,%d,err=%v), want (0,0,0,nil)", tot0, conf0, lk0, err)
	}
	totR, confR, lkR, err := st2.CountTelegramSessionsByScope(ctx, botA, raceScope)
	if err != nil || totR != 1 || confR != 0 || lkR != 1 {
		t.Fatalf("race scope count = (%d,%d,%d,err=%v), want (1,0,1,nil)", totR, confR, lkR, err)
	}

	auditScope := "scope_audit_counts"
	for _, rec := range []TelegramSessionReceipt{
		{BotKeyHash: botA, SessionID: "sa_1", OwnerID: owner, ScopeHash: auditScope, Revision: 1, State: TelegramSessionStateSelecting, LogicalKeyHash: "", DeliveryStatus: TelegramDeliverySent, CreatedAt: tRestart, UpdatedAt: tRestart},
		{BotKeyHash: botA, SessionID: "sa_2", OwnerID: owner, ScopeHash: auditScope, Revision: 2, State: TelegramSessionStateConfirmedPreview, LogicalKeyHash: "lk_a", DeliveryStatus: TelegramDeliverySent, CreatedAt: tRestart, UpdatedAt: tRestart},
		{BotKeyHash: botA, SessionID: "sa_3", OwnerID: owner, ScopeHash: auditScope, Revision: 2, State: TelegramSessionStateCancelled, LogicalKeyHash: "lk_a", DeliveryStatus: TelegramDeliverySent, CreatedAt: tRestart, UpdatedAt: tRestart},
		{BotKeyHash: botA, SessionID: "sa_4", OwnerID: owner, ScopeHash: auditScope, Revision: 2, State: TelegramSessionStateConfirmedPreview, LogicalKeyHash: "lk_b", DeliveryStatus: TelegramDeliverySent, CreatedAt: tRestart, UpdatedAt: tRestart},
		{BotKeyHash: botB, SessionID: "sb_1", OwnerID: owner, ScopeHash: auditScope, Revision: 2, State: TelegramSessionStateConfirmedPreview, LogicalKeyHash: "lk_c", DeliveryStatus: TelegramDeliverySent, CreatedAt: tRestart, UpdatedAt: tRestart},
	} {
		if err := st2.UpsertTelegramSessionReceipt(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	totA, confA, lkA, err := st2.CountTelegramSessionsByScope(ctx, botA, auditScope)
	if err != nil || totA != 4 || confA != 2 || lkA != 2 {
		t.Fatalf("audit scope count = (%d,%d,%d,err=%v), want (4,2,2,nil)", totA, confA, lkA, err)
	}
}

func TestTelegramPruneExpiredReceiptsBoundedAndSafe(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tg_prune", "koigo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	botA := "bot_prune_a"
	botB := "bot_prune_b"
	botC := "bot_prune_c"
	cutoff := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	oldBase := cutoff.Add(-2 * time.Hour)
	fresh := cutoff.Add(time.Minute)

	// Validation errors.
	if _, err := st.PruneExpiredTelegramReceipts(ctx, "/bad/bot", cutoff, 10); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for bad botKeyHash, got %v", err)
	}
	if _, err := st.PruneExpiredTelegramReceipts(ctx, botA, time.Time{}, 10); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for zero cutoff, got %v", err)
	}

	// Seed 6 old terminal update receipts for botA (all 4 terminal outcomes).
	oldTerminalUpdates := []struct {
		id      int64
		outcome string
	}{
		{101, TelegramUpdateOutcomeCompleted},
		{102, TelegramUpdateOutcomeIgnored},
		{103, TelegramUpdateOutcomeRejected},
		{104, TelegramUpdateOutcomeDeliveryUnknown},
		{105, TelegramUpdateOutcomeCompleted},
		{106, TelegramUpdateOutcomeIgnored},
	}
	for i, u := range oldTerminalUpdates {
		if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
			BotKeyHash: botA,
			UpdateID:   u.id,
			UpdateKind: "message",
			Outcome:    u.outcome,
			CreatedAt:  oldBase.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Seed 2 old non-terminal update receipts (MUST NOT be pruned!).
	for _, u := range []struct {
		id      int64
		outcome string
	}{
		{201, TelegramUpdateOutcomeInFlight},
		{202, TelegramUpdateOutcomeAccepted},
	} {
		if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
			BotKeyHash: botA,
			UpdateID:   u.id,
			UpdateKind: "message",
			Outcome:    u.outcome,
			CreatedAt:  oldBase,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Seed 2 fresh (>= cutoff, including exact boundary == cutoff) terminal update receipts (MUST NOT be pruned!).
	for _, u := range []struct {
		id int64
		ts time.Time
	}{
		{301, cutoff},
		{302, fresh},
	} {
		if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
			BotKeyHash: botA,
			UpdateID:   u.id,
			UpdateKind: "message",
			Outcome:    TelegramUpdateOutcomeCompleted,
			CreatedAt:  u.ts,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Seed 5 old callback receipts and 2 fresh callback receipts for botA.
	for i := 0; i < 5; i++ {
		if _, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
			BotKeyHash:     botA,
			CallbackIDHash: "cb_old_" + strconv.Itoa(i),
			SessionID:      "sess_cb",
			Revision:       1,
			Outcome:        "answered_ok",
			CreatedAt:      oldBase.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i, ts := range []time.Time{cutoff, fresh} {
		if _, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
			BotKeyHash:     botA,
			CallbackIDHash: "cb_fresh_" + strconv.Itoa(i),
			SessionID:      "sess_cb",
			Revision:       1,
			Outcome:        "answered_ok",
			CreatedAt:      ts,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Seed old active & confirmed origin + session receipts for botA (MUST NEVER be pruned!).
	for _, tc := range []struct {
		origKey, sessID, state string
	}{
		{"orig_old_active", "sess_old_active", TelegramSessionStateSelecting},
		{"orig_old_confirmed", "sess_old_confirmed", TelegramSessionStateConfirmedPreview},
	} {
		if claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, TelegramOriginReceipt{
			BotKeyHash:     botA,
			OriginKeyHash:  tc.origKey,
			OwnerID:        "tg:owner_prune",
			ScopeHash:      "scope_prune",
			SessionID:      tc.sessID,
			State:          tc.state,
			LogicalKeyHash: "lk_" + tc.sessID,
			DeliveryStatus: TelegramDeliverySent,
			ExpiresAt:      oldBase.Add(time.Minute),
			CreatedAt:      oldBase,
			UpdatedAt:      oldBase,
		}, TelegramSessionReceipt{
			BotKeyHash:     botA,
			SessionID:      tc.sessID,
			OwnerID:        "tg:owner_prune",
			ScopeHash:      "scope_prune",
			Revision:       1,
			State:          tc.state,
			LogicalKeyHash: "lk_" + tc.sessID,
			DeliveryStatus: TelegramDeliverySent,
			ExpiresAt:      oldBase.Add(time.Minute),
			CreatedAt:      oldBase,
			UpdatedAt:      oldBase,
		}); err != nil || !claimed {
			t.Fatalf("seed old origin/session %s: claimed=%v err=%v", tc.origKey, claimed, err)
		}
	}
	// Seed old terminal update + callback for botB (MUST NOT be touched when pruning botA!).
	if _, err := st.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
		BotKeyHash: botB, UpdateID: 1, UpdateKind: "message", Outcome: TelegramUpdateOutcomeCompleted, CreatedAt: oldBase,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
		BotKeyHash: botB, CallbackIDHash: "cb_botb_old", Outcome: "answered_ok", CreatedAt: oldBase,
	}); err != nil {
		t.Fatal(err)
	}

	// Bounded pruning with maxRows=4 across 11 eligible rows (6 updates + 5 callbacks): 4 -> 4 -> 3 -> 0.
	n1, err := st.PruneExpiredTelegramReceipts(ctx, botA, cutoff, 4)
	if err != nil || n1 != 4 {
		t.Fatalf("prune round 1 = %d (err=%v), want 4", n1, err)
	}
	n2, err := st.PruneExpiredTelegramReceipts(ctx, botA, cutoff, 4)
	if err != nil || n2 != 4 {
		t.Fatalf("prune round 2 = %d (err=%v), want 4", n2, err)
	}
	n3, err := st.PruneExpiredTelegramReceipts(ctx, botA, cutoff, 4)
	if err != nil || n3 != 3 {
		t.Fatalf("prune round 3 = %d (err=%v), want 3", n3, err)
	}
	n4, err := st.PruneExpiredTelegramReceipts(ctx, botA, cutoff, 4)
	if err != nil || n4 != 0 {
		t.Fatalf("prune round 4 = %d (err=%v), want 0", n4, err)
	}

	// Verify old terminal updates are gone while non-terminal and fresh updates remain intact.
	for _, u := range oldTerminalUpdates {
		if _, found, err := st.GetTelegramUpdateReceipt(ctx, botA, u.id); err != nil || found {
			t.Fatalf("expected old terminal update %d to be pruned (found=%v err=%v)", u.id, found, err)
		}
	}
	for _, id := range []int64{201, 202, 301, 302} {
		if _, found, err := st.GetTelegramUpdateReceipt(ctx, botA, id); err != nil || !found {
			t.Fatalf("expected protected/fresh update %d to survive pruning (found=%v err=%v)", id, found, err)
		}
	}
	// Verify fresh callbacks survived and old callbacks were deleted.
	for i := 0; i < 2; i++ {
		ins, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
			BotKeyHash: botA, CallbackIDHash: "cb_fresh_" + strconv.Itoa(i), Outcome: "dup", CreatedAt: fresh,
		})
		if err != nil || ins {
			t.Fatalf("fresh callback cb_fresh_%d was unexpectedly pruned (ins=%v err=%v)", i, ins, err)
		}
	}
	// Verify old origin & session receipts were NEVER deleted.
	for _, tc := range []struct{ origKey, sessID string }{
		{"orig_old_active", "sess_old_active"},
		{"orig_old_confirmed", "sess_old_confirmed"},
	} {
		if _, found, err := st.GetTelegramOriginReceipt(ctx, botA, tc.origKey); err != nil || !found {
			t.Fatalf("origin receipt %s was unexpectedly pruned (found=%v err=%v)", tc.origKey, found, err)
		}
		if _, found, err := st.GetTelegramSessionReceipt(ctx, botA, tc.sessID); err != nil || !found {
			t.Fatalf("session receipt %s was unexpectedly pruned (found=%v err=%v)", tc.sessID, found, err)
		}
	}
	// Verify botB receipts were untouched.
	if _, found, err := st.GetTelegramUpdateReceipt(ctx, botB, 1); err != nil || !found {
		t.Fatalf("botB update receipt was unexpectedly pruned")
	}
	if ins, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
		BotKeyHash: botB, CallbackIDHash: "cb_botb_old", Outcome: "dup", CreatedAt: fresh,
	}); err != nil || ins {
		t.Fatalf("botB callback receipt was unexpectedly pruned")
	}

	// Verify hard cap at maxTelegramPruneRows (500) even when maxRows > 500 or <= 0.
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldMs := oldBase.UTC().UnixMilli()
	for i := int64(1); i <= 520; i++ {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_update_receipts(bot_key_hash, update_id, update_kind, outcome, created_at)
			 VALUES(?, ?, 'message', ?, ?)`,
			botC, i, TelegramUpdateOutcomeCompleted, oldMs+i,
		); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	capped, err := st.PruneExpiredTelegramReceipts(ctx, botC, cutoff, 5000)
	if err != nil || capped != 500 {
		t.Fatalf("capped prune = %d (err=%v), want 500", capped, err)
	}
	rest, err := st.PruneExpiredTelegramReceipts(ctx, botC, cutoff, 0)
	if err != nil || rest != 20 {
		t.Fatalf("remaining prune with default cap = %d (err=%v), want 20", rest, err)
	}
}

func TestTelegramOriginClaimLegacyV4UpgradeProtection(t *testing.T) {
	ctx := context.Background()
	privDir := filepath.Join(t.TempDir(), "tg_v4_legacy_origin")
	if err := os.Mkdir(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(privDir, 0o700)
	dbPath := filepath.Join(privDir, "koigo.db")

	_, dk := mustRandomKeyB64(t, 32)
	_, ik := mustRandomKeyB64(t, 32)
	kr, err := NewCryptoKeyRing(dk, ik)
	if err != nil {
		t.Fatal(err)
	}

	const (
		canaryBotToken   = "900000002:CANARY_V4_BOT_TOKEN_98765"
		canaryUID        = "9007199254740993"
		canaryOtherUID   = "9007199254740994"
		canaryChatID     = "9007199254740993"
		canarySubURL     = "https://sub.example.invalid/v4-r03?token=CANARY_V4_URL_SECRET"
		canaryRuleName   = "CANARY_V4_PRIVATE_RULE"
		canaryOriginText = "/speed CANARY_V4_RAW_CMD_TEXT"
	)

	botKeyHash := kr.IndexHMAC("tg:bot", canaryBotToken)
	otherBotKeyHash := kr.IndexHMAC("tg:bot", "other-bot-synthetic")
	ownerID := "tg:id_v4_r03_owner"
	otherOwnerID := "tg:id_v4_r03_other"

	scopeFor := func(uid, chat, thread, msg string) string {
		return kr.IndexHMAC("tg:scope", botKeyHash, uid, chat, thread, msg)
	}
	originFor := func(chat, thread, msg string) string {
		return kr.IndexHMAC("tg:origin", botKeyHash, chat, thread, msg)
	}
	logicalFor := func(tag string) string {
		return kr.IndexHMAC("tg:logical", botKeyHash, ownerID, canarySubURL, canaryRuleName, tag)
	}

	t0 := time.Date(2026, 12, 13, 1, 0, 0, 0, time.UTC)

	// 1. Build a genuine schema-v4 DB using schemaMigrations[:4] ONLY (no telegram_origin_receipts table).
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `PRAGMA foreign_keys = ON;`); err != nil {
		t.Fatal(err)
	}
	if err := runMigrationSet(ctx, rawDB, schemaMigrations[:4]); err != nil {
		t.Fatalf("apply schemaMigrations[:4]: %v", err)
	}

	var preVer, originTblCnt int
	if err := rawDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&preVer); err != nil || preVer != 4 {
		t.Fatalf("expected schema version 4 before upgrade, got ver=%d err=%v", preVer, err)
	}
	if err := rawDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='telegram_origin_receipts'`).Scan(&originTblCnt); err != nil || originTblCnt != 0 {
		t.Fatalf("expected telegram_origin_receipts to NOT exist in schema v4, got cnt=%d err=%v", originTblCnt, err)
	}

	insertLegacyV4 := func(bot, sessID, own, sc string, rev int64, state, lk, deliv string, exp, created, updated time.Time) {
		t.Helper()
		if _, err := rawDB.ExecContext(ctx,
			`INSERT INTO telegram_session_receipts(
			     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
			     logical_key_hash, delivery_status, expires_at, created_at, updated_at
			 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			bot, sessID, own, sc, rev, state, lk, deliv,
			timeToUnixMilliOrZero(exp), timeToUnixMilliOrZero(created), timeToUnixMilliOrZero(updated),
		); err != nil {
			t.Fatalf("seed v4 session %s: %v", sessID, err)
		}
	}

	// Case 1: Legacy v4 confirmed_preview (msg 1300).
	scopeConf1300 := scopeFor(canaryUID, canaryChatID, "0", "1300")
	originConf1300 := originFor(canaryChatID, "0", "1300")
	lkConf1300 := logicalFor("msg1300")
	insertLegacyV4(botKeyHash, "sess_v4_conf_1300", ownerID, scopeConf1300, 3,
		TelegramSessionStateConfirmedPreview, lkConf1300, TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0.Add(2*time.Minute))

	// Case 1b: Legacy v4 confirmed_preview tested via backwards-compatible TryClaimTelegramOriginReceipt (msg 1302).
	scopeConfCompat := scopeFor(canaryUID, canaryChatID, "0", "1302")
	originConfCompat := originFor(canaryChatID, "0", "1302")
	lkConfCompat := logicalFor("msg1302")
	insertLegacyV4(botKeyHash, "sess_v4_conf_compat", ownerID, scopeConfCompat, 2,
		TelegramSessionStateConfirmedPreview, lkConfCompat, TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0.Add(time.Minute))

	// Case 2: Legacy v4 restart_invalidated, terminal states (cancelled/expired/superseded),
	// and an active draft invalidated on startup (msgs 1310..1314).
	scopeRestart := scopeFor(canaryUID, canaryChatID, "0", "1310")
	originRestart := originFor(canaryChatID, "0", "1310")
	insertLegacyV4(botKeyHash, "sess_v4_restart_1310", ownerID, scopeRestart, 2,
		TelegramSessionStateRestartInvalidated, "", TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0.Add(time.Minute))

	scopeActivePreUpgrade := scopeFor(canaryUID, canaryChatID, "0", "1311")
	originActivePreUpgrade := originFor(canaryChatID, "0", "1311")
	insertLegacyV4(botKeyHash, "sess_v4_active_1311", ownerID, scopeActivePreUpgrade, 1,
		TelegramSessionStateAwaitingConfirm, "", TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0.Add(time.Minute))

	legacyTerminalCases := []struct {
		state  string
		msgID  string
		sessID string
		scope  string
		origin string
	}{
		{TelegramSessionStateCancelled, "1312", "sess_v4_cancelled_1312", scopeFor(canaryUID, canaryChatID, "0", "1312"), originFor(canaryChatID, "0", "1312")},
		{TelegramSessionStateExpired, "1313", "sess_v4_expired_1313", scopeFor(canaryUID, canaryChatID, "0", "1313"), originFor(canaryChatID, "0", "1313")},
		{TelegramSessionStateSuperseded, "1314", "sess_v4_superseded_1314", scopeFor(canaryUID, canaryChatID, "0", "1314"), originFor(canaryChatID, "0", "1314")},
	}
	for _, tc := range legacyTerminalCases {
		insertLegacyV4(botKeyHash, tc.sessID, ownerID, tc.scope, 2,
			tc.state, "", TelegramDeliveryFailed,
			t0.Add(10*time.Minute), t0, t0.Add(time.Minute))
	}

	// Dedicated scope for bot & owner isolation assertions so Case 1 scope counts remain pure (1,1,1).
	scopeIsolation := scopeFor(canaryUID, canaryChatID, "0", "1319")
	originIsolation := originFor(canaryChatID, "0", "1319")
	insertLegacyV4(botKeyHash, "sess_v4_iso_1319", ownerID, scopeIsolation, 2,
		TelegramSessionStateConfirmedPreview, logicalFor("iso1319"), TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0.Add(time.Minute))

	// Case 3: Legacy v4 delivery_unknown (msg 1320).
	scopeUnknown := scopeFor(canaryUID, canaryChatID, "0", "1320")
	originUnknown := originFor(canaryChatID, "0", "1320")
	insertLegacyV4(botKeyHash, "sess_v4_unknown_1320", ownerID, scopeUnknown, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryUnknown,
		t0.Add(10*time.Minute), t0, t0.Add(time.Minute))

	// Case 4: Legacy v4 rev-1 pre-delivery failed (msg 1330).
	scopeFailedRev1 := scopeFor(canaryUID, canaryChatID, "0", "1330")
	originFailedRev1 := originFor(canaryChatID, "0", "1330")
	insertLegacyV4(botKeyHash, "sess_v4_fail_rev1_1330", ownerID, scopeFailedRev1, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryFailed,
		t0.Add(10*time.Minute), t0, t0.Add(time.Minute))

	// Case 5: Legacy v4 private chat where v4 zeroed topic 77 to 0 (msg 1340).
	scopePrivV4Zeroed := scopeFor(canaryUID, canaryChatID, "0", "1340")
	scopePrivV5Topic77 := scopeFor(canaryUID, canaryChatID, "77", "1340")
	originPrivV5Topic77 := originFor(canaryChatID, "77", "1340")
	lkPrivV4 := logicalFor("msg1340_priv_topic77")
	insertLegacyV4(botKeyHash, "sess_v4_priv_zeroed_1340", ownerID, scopePrivV4Zeroed, 2,
		TelegramSessionStateConfirmedPreview, lkPrivV4, TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0.Add(time.Minute))

	// Priority ordering cases (multiple legacy rows in the same scope).
	// P1: older confirmed_preview beats newer delivery_unknown & newest rev-1 failed.
	scopeP1 := scopeFor(canaryUID, canaryChatID, "0", "1351")
	originP1 := originFor(canaryChatID, "0", "1351")
	lkP1 := logicalFor("prio_p1")
	insertLegacyV4(botKeyHash, "sess_v4_p1_conf", ownerID, scopeP1, 2,
		TelegramSessionStateConfirmedPreview, lkP1, TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0)
	insertLegacyV4(botKeyHash, "sess_v4_p1_unk", ownerID, scopeP1, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryUnknown,
		t0.Add(10*time.Minute), t0, t0.Add(5*time.Second))
	insertLegacyV4(botKeyHash, "sess_v4_p1_fail", ownerID, scopeP1, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryFailed,
		t0.Add(10*time.Minute), t0, t0.Add(10*time.Second))

	// P2: older delivery_unknown beats newer restart_invalidated & newest rev-1 failed.
	scopeP2 := scopeFor(canaryUID, canaryChatID, "0", "1352")
	originP2 := originFor(canaryChatID, "0", "1352")
	insertLegacyV4(botKeyHash, "sess_v4_p2_unk", ownerID, scopeP2, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryUnknown,
		t0.Add(10*time.Minute), t0, t0)
	insertLegacyV4(botKeyHash, "sess_v4_p2_rst", ownerID, scopeP2, 2,
		TelegramSessionStateRestartInvalidated, "", TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0.Add(5*time.Second))
	insertLegacyV4(botKeyHash, "sess_v4_p2_fail", ownerID, scopeP2, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryFailed,
		t0.Add(10*time.Minute), t0, t0.Add(10*time.Second))

	// P3: older restart_invalidated beats newer active sent & newest rev-1 failed.
	scopeP3 := scopeFor(canaryUID, canaryChatID, "0", "1353")
	originP3 := originFor(canaryChatID, "0", "1353")
	insertLegacyV4(botKeyHash, "sess_v4_p3_rst", ownerID, scopeP3, 2,
		TelegramSessionStateRestartInvalidated, "", TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0)
	insertLegacyV4(botKeyHash, "sess_v4_p3_sent", ownerID, scopeP3, 1,
		TelegramSessionStateSelecting, "", TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0.Add(5*time.Second))
	insertLegacyV4(botKeyHash, "sess_v4_p3_fail", ownerID, scopeP3, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryFailed,
		t0.Add(10*time.Minute), t0, t0.Add(10*time.Second))

	// P4: older active sent beats newest rev-1 failed.
	scopeP4 := scopeFor(canaryUID, canaryChatID, "0", "1354")
	originP4 := originFor(canaryChatID, "0", "1354")
	insertLegacyV4(botKeyHash, "sess_v4_p4_sent", ownerID, scopeP4, 1,
		TelegramSessionStateAwaitingConfirm, "", TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0)
	insertLegacyV4(botKeyHash, "sess_v4_p4_fail", ownerID, scopeP4, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryFailed,
		t0.Add(10*time.Minute), t0, t0.Add(10*time.Second))

	// P5: older active rev=2 failed is NOT reclaimable and beats newest rev=1 failed.
	scopeP5 := scopeFor(canaryUID, canaryChatID, "0", "1355")
	originP5 := originFor(canaryChatID, "0", "1355")
	insertLegacyV4(botKeyHash, "sess_v4_p5_rev2fail", ownerID, scopeP5, 2,
		TelegramSessionStateSelecting, "", TelegramDeliveryFailed,
		t0.Add(10*time.Minute), t0, t0)
	insertLegacyV4(botKeyHash, "sess_v4_p5_rev1fail", ownerID, scopeP5, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryFailed,
		t0.Add(10*time.Minute), t0, t0.Add(10*time.Second))

	// Concurrent race legacy rows (msg 1360 confirmed, msg 1361 rev-1 failed).
	scopeRaceConf := scopeFor(canaryUID, canaryChatID, "0", "1360")
	originRaceConf := originFor(canaryChatID, "0", "1360")
	lkRaceConf := logicalFor("race_conf")
	insertLegacyV4(botKeyHash, "sess_v4_race_conf", ownerID, scopeRaceConf, 2,
		TelegramSessionStateConfirmedPreview, lkRaceConf, TelegramDeliverySent,
		t0.Add(10*time.Minute), t0, t0)

	scopeRaceFail := scopeFor(canaryUID, canaryChatID, "0", "1361")
	originRaceFail := originFor(canaryChatID, "0", "1361")
	insertLegacyV4(botKeyHash, "sess_v4_race_fail", ownerID, scopeRaceFail, 1,
		TelegramSessionStateSelecting, "", TelegramDeliveryFailed,
		t0.Add(10*time.Minute), t0, t0)

	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dbPath, 0o600)

	// 2. Upgrade v4 -> v7 via Open.
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open upgrading v4 -> v7: %v", err)
	}
	defer func() { _ = st.Close() }()
	ver, err := st.SchemaVersion(ctx)
	if err != nil || ver != CurrentSchemaVersion {
		t.Fatalf("SchemaVersion = %d (err=%v), want %d", ver, err, CurrentSchemaVersion)
	}
	assertSchemaV7ObjectsExist(t, ctx, st)

	tClaim := t0.Add(30 * time.Minute)
	makeClaimPair := func(bot, own, origKey, sc, sessID string) (TelegramOriginReceipt, TelegramSessionReceipt) {
		o := TelegramOriginReceipt{
			BotKeyHash:     bot,
			OriginKeyHash:  origKey,
			OwnerID:        own,
			ScopeHash:      sc,
			SessionID:      sessID,
			State:          TelegramSessionStateSelecting,
			DeliveryStatus: TelegramDeliveryPending,
			ExpiresAt:      tClaim.Add(5 * time.Minute),
			CreatedAt:      tClaim,
			UpdatedAt:      tClaim,
		}
		s := TelegramSessionReceipt{
			BotKeyHash:     bot,
			SessionID:      sessID,
			OwnerID:        own,
			ScopeHash:      sc,
			Revision:       1,
			State:          TelegramSessionStateSelecting,
			DeliveryStatus: TelegramDeliveryPending,
			ExpiresAt:      tClaim.Add(5 * time.Minute),
			CreatedAt:      tClaim,
			UpdatedAt:      tClaim,
		}
		return o, s
	}

	// Input validation on legacyScopeHashes: raw URL/path/whitespace/overlong rejected with zero writes.
	for _, badLegacy := range []string{
		canarySubURL,
		"/bot" + canaryBotToken + "/sendMessage",
		canaryOriginText,
		"   ",
		string(bytes.Repeat([]byte("a"), maxTelegramTokenLen+1)),
	} {
		oBad, sBad := makeClaimPair(botKeyHash, ownerID, originConf1300, scopeConf1300, "sess_v5_bad_legacy")
		if _, _, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oBad, sBad, []string{badLegacy}); !errors.Is(err, ErrInvalidTelegramReceipt) {
			t.Fatalf("expected ErrInvalidTelegramReceipt for legacyScopeHash %q, got %v", badLegacy, err)
		}
	}
	if _, found, err := st.GetTelegramOriginReceipt(ctx, botKeyHash, originConf1300); err != nil || found {
		t.Fatalf("rejected legacyScopeHashes call wrote origin receipt: found=%v err=%v", found, err)
	}

	// --- Case 1: Legacy v4 confirmed_preview -> claimed=false, protective backfill, counts=(1,1,1) ---
	o1, s1 := makeClaimPair(botKeyHash, ownerID, originConf1300, scopeConf1300, "sess_v5_dup_1300")
	claimed, existing, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o1, s1, []string{"", scopeConf1300})
	if err != nil || claimed {
		t.Fatalf("Case 1 (v4 confirmed_preview): claimed=%v err=%v, want false/nil", claimed, err)
	}
	if existing.State != TelegramSessionStateConfirmedPreview ||
		existing.LogicalKeyHash != lkConf1300 ||
		existing.SessionID != "sess_v4_conf_1300" ||
		existing.OriginKeyHash != originConf1300 ||
		existing.ScopeHash != scopeConf1300 ||
		existing.DeliveryStatus != TelegramDeliverySent {
		t.Fatalf("Case 1 unexpected existing backfilled origin: %+v", existing)
	}
	gotOrig1, found, err := st.GetTelegramOriginReceipt(ctx, botKeyHash, originConf1300)
	if err != nil || !found || gotOrig1.State != TelegramSessionStateConfirmedPreview || gotOrig1.LogicalKeyHash != lkConf1300 || gotOrig1.SessionID != "sess_v4_conf_1300" {
		t.Fatalf("Case 1 backfilled origin missing/mismatched: %+v found=%v err=%v", gotOrig1, found, err)
	}
	if _, dupSessFound, _ := st.GetTelegramSessionReceipt(ctx, botKeyHash, "sess_v5_dup_1300"); dupSessFound {
		t.Fatalf("Case 1 leaked duplicate session receipt")
	}
	tot1, conf1, lk1, err := st.CountTelegramSessionsByScope(ctx, botKeyHash, scopeConf1300)
	if err != nil || tot1 != 1 || conf1 != 1 || lk1 != 1 {
		t.Fatalf("Case 1 CountTelegramSessionsByScope = (%d,%d,%d,err=%v), want (1,1,1,nil)", tot1, conf1, lk1, err)
	}

	// Case 1b: Backwards-compatible TryClaimTelegramOriginReceipt delegates and protects v4 confirmed_preview too.
	o1b, s1b := makeClaimPair(botKeyHash, ownerID, originConfCompat, scopeConfCompat, "sess_v5_dup_compat")
	claimed, existing, err = st.TryClaimTelegramOriginReceipt(ctx, o1b, s1b)
	if err != nil || claimed || existing.State != TelegramSessionStateConfirmedPreview || existing.LogicalKeyHash != lkConfCompat {
		t.Fatalf("Case 1b compat TryClaimTelegramOriginReceipt: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// --- Case 2: Legacy v4 restart_invalidated & terminal states (cancelled/expired/superseded) ---
	o2, s2 := makeClaimPair(botKeyHash, ownerID, originRestart, scopeRestart, "sess_v5_dup_restart")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o2, s2, nil)
	if err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated || existing.SessionID != "sess_v4_restart_1310" {
		t.Fatalf("Case 2 (v4 restart_invalidated): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	for _, tc := range legacyTerminalCases {
		oT, sT := makeClaimPair(botKeyHash, ownerID, tc.origin, tc.scope, "sess_v5_dup_"+tc.state)
		cT, exT, errT := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oT, sT, nil)
		if errT != nil || cT || exT.State != tc.state || exT.SessionID != tc.sessID {
			t.Fatalf("Case 2 terminal (%s): claimed=%v existing=%+v err=%v", tc.state, cT, exT, errT)
		}
	}

	// Priority ordering P4 and P5 must be checked BEFORE startup invalidation converts active drafts.
	oP4, sP4 := makeClaimPair(botKeyHash, ownerID, originP4, scopeP4, "sess_v5_p4")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oP4, sP4, nil)
	if err != nil || claimed || existing.SessionID != "sess_v4_p4_sent" || existing.DeliveryStatus != TelegramDeliverySent {
		t.Fatalf("Priority P4 (active sent beats rev-1 failed): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	oP5, sP5 := makeClaimPair(botKeyHash, ownerID, originP5, scopeP5, "sess_v5_p5")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oP5, sP5, nil)
	if err != nil || claimed || existing.SessionID != "sess_v4_p5_rev2fail" {
		t.Fatalf("Priority P5 (active rev-2 failed blocks reclaim over rev-1 failed): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// Priority P1, P2, P3.
	oP1, sP1 := makeClaimPair(botKeyHash, ownerID, originP1, scopeP1, "sess_v5_p1")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oP1, sP1, nil)
	if err != nil || claimed || existing.SessionID != "sess_v4_p1_conf" || existing.State != TelegramSessionStateConfirmedPreview || existing.LogicalKeyHash != lkP1 {
		t.Fatalf("Priority P1 (confirmed_preview beats unknown & failed): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	oP2, sP2 := makeClaimPair(botKeyHash, ownerID, originP2, scopeP2, "sess_v5_p2")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oP2, sP2, nil)
	if err != nil || claimed || existing.SessionID != "sess_v4_p2_unk" || existing.DeliveryStatus != TelegramDeliveryUnknown {
		t.Fatalf("Priority P2 (delivery_unknown beats restart_invalidated & failed): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	oP3, sP3 := makeClaimPair(botKeyHash, ownerID, originP3, scopeP3, "sess_v5_p3")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oP3, sP3, nil)
	if err != nil || claimed || existing.SessionID != "sess_v4_p3_rst" || existing.State != TelegramSessionStateRestartInvalidated {
		t.Fatalf("Priority P3 (restart_invalidated beats active sent & failed): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// --- Case 3: Legacy v4 delivery_unknown -> claimed=false, never blind-resends ---
	o3, s3 := makeClaimPair(botKeyHash, ownerID, originUnknown, scopeUnknown, "sess_v5_dup_unknown")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o3, s3, nil)
	if err != nil || claimed || existing.DeliveryStatus != TelegramDeliveryUnknown || existing.SessionID != "sess_v4_unknown_1320" {
		t.Fatalf("Case 3 (v4 delivery_unknown): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// --- Case 4: Legacy v4 rev-1 pre-delivery failed -> claimed=true, clean reclaim ---
	o4, s4 := makeClaimPair(botKeyHash, ownerID, originFailedRev1, scopeFailedRev1, "sess_v5_reclaim_1330")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o4, s4, nil)
	if err != nil || !claimed || existing.OriginKeyHash != "" {
		t.Fatalf("Case 4 (v4 rev-1 failed reclaim): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	gotOrig4, found, err := st.GetTelegramOriginReceipt(ctx, botKeyHash, originFailedRev1)
	if err != nil || !found || gotOrig4.SessionID != "sess_v5_reclaim_1330" || gotOrig4.DeliveryStatus != TelegramDeliveryPending {
		t.Fatalf("Case 4 reclaimed origin mismatch: %+v found=%v err=%v", gotOrig4, found, err)
	}
	// Duplicate immediately after reclaim must fail.
	o4Dup, s4Dup := makeClaimPair(botKeyHash, ownerID, originFailedRev1, scopeFailedRev1, "sess_v5_reclaim_1330_dup")
	if claimed, existing, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o4Dup, s4Dup, nil); err != nil || claimed || existing.SessionID != "sess_v5_reclaim_1330" {
		t.Fatalf("Case 4 duplicate after reclaim should fail: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	tot4, conf4, lk4, err := st.CountTelegramSessionsByScope(ctx, botKeyHash, scopeFailedRev1)
	if err != nil || tot4 != 1 || conf4 != 0 || lk4 != 0 {
		t.Fatalf("Case 4 CountTelegramSessionsByScope after clean reclaim = (%d,%d,%d,err=%v), want (1,0,0,nil)", tot4, conf4, lk4, err)
	}

	// Concurrent 12-way race on legacy v4 confirmed_preview -> 0 winners, all 12 see confirmed_preview!
	{
		const racers = 12
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		type resT struct {
			claimed  bool
			existing TelegramOriginReceipt
			err      error
		}
		res := make([]resT, racers)
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				oR, sR := makeClaimPair(botKeyHash, ownerID, originRaceConf, scopeRaceConf, "sess_v5_rc_"+strconv.Itoa(idx))
				<-startCh
				c, ex, rErr := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oR, sR, nil)
				res[idx] = resT{claimed: c, existing: ex, err: rErr}
			}(i)
		}
		close(startCh)
		wg.Wait()
		for i, r := range res {
			if r.err != nil || r.claimed || r.existing.State != TelegramSessionStateConfirmedPreview || r.existing.LogicalKeyHash != lkRaceConf {
				t.Fatalf("legacy confirmed race[%d] unexpected: claimed=%v existing=%+v err=%v", i, r.claimed, r.existing, r.err)
			}
		}
		trc, crc, lrc, err := st.CountTelegramSessionsByScope(ctx, botKeyHash, scopeRaceConf)
		if err != nil || trc != 1 || crc != 1 || lrc != 1 {
			t.Fatalf("legacy confirmed race scope counts = (%d,%d,%d,err=%v), want (1,1,1,nil)", trc, crc, lrc, err)
		}
	}

	// Concurrent 12-way race on legacy v4 rev-1 failed -> strictly 1 winner!
	{
		const racers = 12
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		type resT struct {
			claimed  bool
			existing TelegramOriginReceipt
			sessID   string
			err      error
		}
		res := make([]resT, racers)
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sid := "sess_v5_rf_" + strconv.Itoa(idx)
				oR, sR := makeClaimPair(botKeyHash, ownerID, originRaceFail, scopeRaceFail, sid)
				<-startCh
				c, ex, rErr := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oR, sR, nil)
				res[idx] = resT{claimed: c, existing: ex, sessID: sid, err: rErr}
			}(i)
		}
		close(startCh)
		wg.Wait()
		winners := 0
		var winSess string
		for i, r := range res {
			if r.err != nil {
				t.Fatalf("legacy failed race[%d] err: %v", i, r.err)
			}
			if r.claimed {
				winners++
				winSess = r.sessID
			}
		}
		if winners != 1 {
			t.Fatalf("legacy failed race winners = %d, want strictly 1", winners)
		}
		for i, r := range res {
			if !r.claimed && r.existing.SessionID != winSess {
				t.Fatalf("legacy failed race loser[%d] saw %q, want %q", i, r.existing.SessionID, winSess)
			}
		}
	}

	// Startup invalidation converts remaining active pre-upgrade v4 draft (1311) to restart_invalidated -> never resurrects!
	if _, err := st.InvalidateActiveTelegramSessionsOnStartup(ctx, botKeyHash, tClaim.Add(time.Minute)); err != nil {
		t.Fatalf("InvalidateActiveTelegramSessionsOnStartup: %v", err)
	}
	o2b, s2b := makeClaimPair(botKeyHash, ownerID, originActivePreUpgrade, scopeActivePreUpgrade, "sess_v5_resurrect_1311")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o2b, s2b, nil)
	if err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated || existing.SessionID != "sess_v4_active_1311" {
		t.Fatalf("Case 2b (v4 active draft invalidated on startup): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// --- Case 5: Legacy v4 private chat topic 77 zeroed to 0 + preserved v5 topic isolation ---
	o5, s5 := makeClaimPair(botKeyHash, ownerID, originPrivV5Topic77, scopePrivV5Topic77, "sess_v5_priv_topic77_dup")
	claimed, existing, err = st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o5, s5, []string{scopePrivV4Zeroed})
	if err != nil || claimed {
		t.Fatalf("Case 5 (v4 zeroed private topic 77): claimed=%v err=%v, want false/nil", claimed, err)
	}
	if existing.State != TelegramSessionStateConfirmedPreview ||
		existing.LogicalKeyHash != lkPrivV4 ||
		existing.SessionID != "sess_v4_priv_zeroed_1340" ||
		existing.ScopeHash != scopePrivV4Zeroed ||
		existing.OriginKeyHash != originPrivV5Topic77 {
		t.Fatalf("Case 5 unexpected backfilled origin: %+v", existing)
	}
	tot5v4, conf5v4, lk5v4, err := st.CountTelegramSessionsByScope(ctx, botKeyHash, scopePrivV4Zeroed)
	if err != nil || tot5v4 != 1 || conf5v4 != 1 || lk5v4 != 1 {
		t.Fatalf("Case 5 v4 zeroed scope counts = (%d,%d,%d,err=%v), want (1,1,1,nil)", tot5v4, conf5v4, lk5v4, err)
	}
	tot5v5, conf5v5, lk5v5, err := st.CountTelegramSessionsByScope(ctx, botKeyHash, scopePrivV5Topic77)
	if err != nil || tot5v5 != 0 || conf5v5 != 0 || lk5v5 != 0 {
		t.Fatalf("Case 5 v5 topic 77 leaked duplicate session: (%d,%d,%d,err=%v), want (0,0,0,nil)", tot5v5, conf5v5, lk5v5, err)
	}

	// Genuine v5 session in topic 77 (which HAS a telegram_origin_receipts row) MUST NOT block
	// a distinct v5 origin claim even if its scope_hash is passed in legacyScopeHashes (v5 topic isolation!).
	scopeV5IsoTopic77 := scopeFor(canaryUID, canaryChatID, "77", "1400")
	originV5IsoTopic77 := originFor(canaryChatID, "77", "1400")
	oIso1, sIso1 := makeClaimPair(botKeyHash, ownerID, originV5IsoTopic77, scopeV5IsoTopic77, "sess_v5_iso_topic77")
	oIso1.State = TelegramSessionStateConfirmedPreview
	oIso1.LogicalKeyHash = logicalFor("v5_iso_77")
	oIso1.DeliveryStatus = TelegramDeliverySent
	sIso1.State = TelegramSessionStateConfirmedPreview
	sIso1.LogicalKeyHash = logicalFor("v5_iso_77")
	sIso1.DeliveryStatus = TelegramDeliverySent
	if claimed, _, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oIso1, sIso1, nil); err != nil || !claimed {
		t.Fatalf("seed genuine v5 topic 77 session failed: claimed=%v err=%v", claimed, err)
	}

	scopeV5IsoTopic88 := scopeFor(canaryUID, canaryChatID, "88", "1400")
	originV5IsoTopic88 := originFor(canaryChatID, "88", "1400")
	oIso2, sIso2 := makeClaimPair(botKeyHash, ownerID, originV5IsoTopic88, scopeV5IsoTopic88, "sess_v5_iso_topic88")
	if claimed, existing, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oIso2, sIso2, []string{scopeV5IsoTopic77}); err != nil || !claimed {
		t.Fatalf("Case 5 v5 topic isolation violated: genuine v5 session blocked distinct v5 origin: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// --- Case 6: Distinct origin_message_id (1301) claims cleanly & independently ---
	scopeDistinct1301 := scopeFor(canaryUID, canaryChatID, "0", "1301")
	originDistinct1301 := originFor(canaryChatID, "0", "1301")
	o6, s6 := makeClaimPair(botKeyHash, ownerID, originDistinct1301, scopeDistinct1301, "sess_v5_distinct_1301")
	if claimed, existing, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o6, s6, nil); err != nil || !claimed || existing.OriginKeyHash != "" {
		t.Fatalf("Case 6 (distinct origin_message_id 1301): claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// Bot & owner isolation: different bot or different owner on same legacy scope_hash must NOT be blocked.
	oDiffBot, sDiffBot := makeClaimPair(otherBotKeyHash, ownerID, originIsolation, scopeIsolation, "sess_v5_other_bot")
	if claimed, _, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oDiffBot, sDiffBot, nil); err != nil || !claimed {
		t.Fatalf("other bot isolation failed: claimed=%v err=%v", claimed, err)
	}
	originOtherOwner := kr.IndexHMAC("tg:origin", botKeyHash, canaryOtherUID, "0", "1319")
	oDiffOwn, sDiffOwn := makeClaimPair(botKeyHash, otherOwnerID, originOtherOwner, scopeIsolation, "sess_v5_other_owner")
	if claimed, _, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, oDiffOwn, sDiffOwn, nil); err != nil || !claimed {
		t.Fatalf("other owner isolation failed: claimed=%v err=%v", claimed, err)
	}

	// Scan raw DB + WAL + SHM while open for zero secret/raw UID leakage.
	forbidden := [][]byte{
		[]byte(canaryBotToken),
		[]byte("CANARY_V4_BOT_TOKEN_98765"),
		[]byte(canaryUID),
		[]byte(canaryOtherUID),
		[]byte(canarySubURL),
		[]byte("CANARY_V4_URL_SECRET"),
		[]byte(canaryRuleName),
		[]byte(canaryOriginText),
		[]byte("CANARY_V4_RAW_CMD_TEXT"),
	}
	scanRawFiles := func(stage string) {
		t.Helper()
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				continue
			}
			for _, marker := range forbidden {
				if bytes.Contains(raw, marker) {
					t.Fatalf("[%s] file %s leaked forbidden plaintext marker %q", stage, filepath.Base(p), string(marker))
				}
			}
		}
	}
	scanRawFiles("while-open-wal")

	// 3. Close and reopen a second time; verify all protective backfills persist across restart.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	scanRawFiles("after-first-close")

	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("second Open after v4->v5 upgrade: %v", err)
	}
	defer func() { _ = st2.Close() }()

	o1Re, s1Re := makeClaimPair(botKeyHash, ownerID, originConf1300, scopeConf1300, "sess_v5_dup_1300_reopen")
	if claimed, existing, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o1Re, s1Re, nil); err != nil || claimed || existing.State != TelegramSessionStateConfirmedPreview || existing.LogicalKeyHash != lkConf1300 {
		t.Fatalf("Case 1 after second reopen: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	tot1Re, conf1Re, lk1Re, err := st2.CountTelegramSessionsByScope(ctx, botKeyHash, scopeConf1300)
	if err != nil || tot1Re != 1 || conf1Re != 1 || lk1Re != 1 {
		t.Fatalf("Case 1 counts after second reopen = (%d,%d,%d,err=%v), want (1,1,1,nil)", tot1Re, conf1Re, lk1Re, err)
	}

	o2Re, s2Re := makeClaimPair(botKeyHash, ownerID, originRestart, scopeRestart, "sess_v5_dup_restart_reopen")
	if claimed, existing, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o2Re, s2Re, nil); err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated {
		t.Fatalf("Case 2 after second reopen: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	o3Re, s3Re := makeClaimPair(botKeyHash, ownerID, originUnknown, scopeUnknown, "sess_v5_dup_unknown_reopen")
	if claimed, existing, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o3Re, s3Re, nil); err != nil || claimed || existing.DeliveryStatus != TelegramDeliveryUnknown {
		t.Fatalf("Case 3 after second reopen: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	o5Re, s5Re := makeClaimPair(botKeyHash, ownerID, originPrivV5Topic77, scopePrivV5Topic77, "sess_v5_priv_topic77_reopen")
	if claimed, existing, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, o5Re, s5Re, []string{scopePrivV4Zeroed}); err != nil || claimed || existing.State != TelegramSessionStateConfirmedPreview || existing.LogicalKeyHash != lkPrivV4 {
		t.Fatalf("Case 5 after second reopen: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	scanRawFiles("after-second-close")
}

func TestTelegramPreDeliveryFailureRetryNotBeforeAndStartupPreservation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_r06a", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	_, dk := mustRandomKeyB64(t, 32)
	_, ik := mustRandomKeyB64(t, 32)
	kr, err := NewCryptoKeyRing(dk, ik)
	if err != nil {
		t.Fatal(err)
	}

	const (
		canaryBotToken  = "900000003:CANARY_R06A_BOT_TOKEN_429"
		canaryUID       = "9007199254740993"
		canaryChatID    = "-100900719925479"
		canarySubURL    = "https://sub.example.invalid/r06a?secret=CANARY_R06A_SECRET_URL"
		canaryRuleName  = "CANARY_R06A_RULE"
		canaryOriginRaw = "/test CANARY_R06A_CMD_TEXT"
	)

	botA := kr.IndexHMAC("tg:bot", canaryBotToken)
	botB := kr.IndexHMAC("tg:bot", "other-r06a-bot")
	owner := "tg:id_r06a_owner"
	scopeFor := func(tag string) string {
		return kr.IndexHMAC("tg:scope", botA, canaryUID, canaryChatID, tag)
	}
	originFor := func(tag string) string {
		return kr.IndexHMAC("tg:origin", botA, canaryChatID, canaryUID, canaryOriginRaw, tag)
	}
	logicalFor := func(tag string) string {
		return kr.IndexHMAC("tg:logical", botA, owner, canarySubURL, canaryRuleName, tag)
	}

	// Keep t0 safely in the past relative to wall clock so this test exercises the
	// already-elapsed retry_not_before reclaim path deterministically on any host clock.
	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)

	claimPair := func(bot, origKey, sc, sessID, state, lk, deliv string, rev int64, retryAt, ts time.Time) {
		t.Helper()
		claimed, _, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
			BotKeyHash:     bot,
			OriginKeyHash:  origKey,
			OwnerID:        owner,
			ScopeHash:      sc,
			SessionID:      sessID,
			State:          state,
			LogicalKeyHash: lk,
			DeliveryStatus: deliv,
			RetryNotBefore: retryAt,
			ExpiresAt:      ts.Add(10 * time.Minute),
			CreatedAt:      ts,
			UpdatedAt:      ts,
		}, TelegramSessionReceipt{
			BotKeyHash:     bot,
			SessionID:      sessID,
			OwnerID:        owner,
			ScopeHash:      sc,
			Revision:       rev,
			State:          state,
			LogicalKeyHash: lk,
			DeliveryStatus: deliv,
			ExpiresAt:      ts.Add(10 * time.Minute),
			CreatedAt:      ts,
			UpdatedAt:      ts,
		}, nil)
		if err != nil || !claimed {
			t.Fatalf("seed claim %s/%s failed: claimed=%v err=%v", origKey, sessID, claimed, err)
		}
	}

	// 1. Input validation on RecordTelegramOriginPreDeliveryFailure and TryClaimTelegramOriginReceipt.
	negTime := time.UnixMilli(-1).UTC()
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, "/bot/"+canaryBotToken, originFor("v1"), "sess_v1", t0, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for bad bot_key_hash, got %v", err)
	}
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, canarySubURL, "sess_v1", t0, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for bad origin_key_hash, got %v", err)
	}
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, originFor("v1"), "bad session id", t0, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for bad session_id, got %v", err)
	}
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, originFor("v1"), "sess_v1", negTime, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for negative retry_not_before, got %v", err)
	}
	if _, _, err := st.TryClaimTelegramOriginReceipt(ctx, TelegramOriginReceipt{
		BotKeyHash:     botA,
		OriginKeyHash:  originFor("neg_retry"),
		OwnerID:        owner,
		ScopeHash:      scopeFor("neg_retry"),
		SessionID:      "sess_neg_retry",
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		RetryNotBefore: negTime,
		CreatedAt:      t0,
		UpdatedAt:      t0,
	}, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_neg_retry",
		OwnerID:        owner,
		ScopeHash:      scopeFor("neg_retry"),
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      t0,
		UpdatedAt:      t0,
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for negative origin.RetryNotBefore, got %v", err)
	}

	// 2. RecordTelegramOriginPreDeliveryFailure positive cases (with retry_not_before and zero retry_not_before).
	orig930 := originFor("upd_930")
	scope930 := scopeFor("upd_930")
	claimPair(botA, orig930, scope930, "sess_930_a1", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, t0)

	retry930 := t0.Add(3 * time.Second)
	tFail930 := t0.Add(150 * time.Millisecond)
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, orig930, "sess_930_a1", retry930, tFail930); err != nil {
		t.Fatalf("RecordTelegramOriginPreDeliveryFailure(930): %v", err)
	}
	gotO930, found, err := st.GetTelegramOriginReceipt(ctx, botA, orig930)
	if err != nil || !found || gotO930.DeliveryStatus != TelegramDeliveryFailed || !gotO930.RetryNotBefore.Equal(retry930) || !gotO930.UpdatedAt.Equal(tFail930) {
		t.Fatalf("origin 930 after pre-delivery failure mismatch: %+v found=%v err=%v", gotO930, found, err)
	}
	gotS930, found, err := st.GetTelegramSessionReceipt(ctx, botA, "sess_930_a1")
	if err != nil || !found || gotS930.DeliveryStatus != TelegramDeliveryFailed || gotS930.Revision != 1 || !gotS930.UpdatedAt.Equal(tFail930) {
		t.Fatalf("session 930 after pre-delivery failure mismatch: %+v found=%v err=%v", gotS930, found, err)
	}

	// Calling RecordTelegramOriginPreDeliveryFailure again on an already rev-1 failed session updates retry_not_before cleanly.
	retry930Updated := t0.Add(3500 * time.Millisecond)
	tFail930Updated := t0.Add(200 * time.Millisecond)
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, orig930, "sess_930_a1", retry930Updated, tFail930Updated); err != nil {
		t.Fatalf("RecordTelegramOriginPreDeliveryFailure(930 update): %v", err)
	}
	gotO930, _, _ = st.GetTelegramOriginReceipt(ctx, botA, orig930)
	if !gotO930.RetryNotBefore.Equal(retry930Updated) || !gotO930.UpdatedAt.Equal(tFail930Updated) {
		t.Fatalf("origin 930 updated retry_not_before mismatch: %+v", gotO930)
	}

	// Active awaiting_confirm (with retry_not_before) and confirming (with zero retry_not_before).
	origAwaitFail := originFor("await_fail")
	claimPair(botA, origAwaitFail, scopeFor("await_fail"), "sess_await_fail", TelegramSessionStateAwaitingConfirm, "", TelegramDeliveryPending, 1, time.Time{}, t0)
	retryAwait := t0.Add(5 * time.Second)
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, origAwaitFail, "sess_await_fail", retryAwait, tFail930); err != nil {
		t.Fatalf("RecordTelegramOriginPreDeliveryFailure(await_fail): %v", err)
	}
	origConfFail := originFor("conf_fail_zero")
	claimPair(botA, origConfFail, scopeFor("conf_fail_zero"), "sess_conf_fail_zero", TelegramSessionStateConfirming, "", TelegramDeliveryPending, 1, time.Time{}, t0)
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, origConfFail, "sess_conf_fail_zero", time.Time{}, tFail930); err != nil {
		t.Fatalf("RecordTelegramOriginPreDeliveryFailure(conf_fail_zero): %v", err)
	}
	if gotZero, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origConfFail); gotZero.DeliveryStatus != TelegramDeliveryFailed || !gotZero.RetryNotBefore.IsZero() {
		t.Fatalf("zero retry_not_before pre-delivery failure mismatch: %+v", gotZero)
	}

	// 3. Downgrade protection: RecordTelegramOriginPreDeliveryFailure MUST refuse to downgrade
	// sent, unknown, suppressed, rev>1, confirmed_preview, terminal/invalidated, or mismatched rows!
	downgradeCases := []struct {
		name     string
		state    string
		deliv    string
		rev      int64
		lk       string
		sessID   string
		origKey  string
		callSess string
	}{
		{"rev1_sent", TelegramSessionStateSelecting, TelegramDeliverySent, 1, "", "sess_dg_sent", originFor("dg_sent"), "sess_dg_sent"},
		{"rev1_unknown", TelegramSessionStateSelecting, TelegramDeliveryUnknown, 1, "", "sess_dg_unk", originFor("dg_unk"), "sess_dg_unk"},
		{"rev1_suppressed", TelegramSessionStateSelecting, TelegramDeliverySuppressed, 1, "", "sess_dg_supp", originFor("dg_supp"), "sess_dg_supp"},
		{"rev2_pending", TelegramSessionStateSelecting, TelegramDeliveryPending, 2, "", "sess_dg_rev2_pend", originFor("dg_rev2_pend"), "sess_dg_rev2_pend"},
		{"rev2_failed", TelegramSessionStateSelecting, TelegramDeliveryFailed, 2, "", "sess_dg_rev2_fail", originFor("dg_rev2_fail"), "sess_dg_rev2_fail"},
		{"confirmed_preview_rev1", TelegramSessionStateConfirmedPreview, TelegramDeliverySent, 1, logicalFor("dg_cp1"), "sess_dg_cp1", originFor("dg_cp1"), "sess_dg_cp1"},
		{"confirmed_preview_rev2", TelegramSessionStateConfirmedPreview, TelegramDeliverySent, 2, logicalFor("dg_cp2"), "sess_dg_cp2", originFor("dg_cp2"), "sess_dg_cp2"},
		{"cancelled", TelegramSessionStateCancelled, TelegramDeliveryPending, 1, "", "sess_dg_can", originFor("dg_can"), "sess_dg_can"},
		{"expired", TelegramSessionStateExpired, TelegramDeliveryPending, 1, "", "sess_dg_exp", originFor("dg_exp"), "sess_dg_exp"},
		{"superseded", TelegramSessionStateSuperseded, TelegramDeliveryPending, 1, "", "sess_dg_sup", originFor("dg_sup"), "sess_dg_sup"},
		{"restart_invalidated", TelegramSessionStateRestartInvalidated, TelegramDeliveryPending, 2, "", "sess_dg_rst", originFor("dg_rst"), "sess_dg_rst"},
		{"mismatched_session_id", TelegramSessionStateSelecting, TelegramDeliveryPending, 1, "", "sess_dg_real", originFor("dg_mismatch"), "sess_dg_wrong"},
	}
	for _, tc := range downgradeCases {
		claimPair(botA, tc.origKey, scopeFor(tc.name), tc.sessID, tc.state, tc.lk, tc.deliv, tc.rev, time.Time{}, t0)
		if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, tc.origKey, tc.callSess, t0.Add(9*time.Second), t0.Add(time.Second)); err != nil {
			t.Fatalf("downgrade case %s returned unexpected err: %v", tc.name, err)
		}
		gotO, found, err := st.GetTelegramOriginReceipt(ctx, botA, tc.origKey)
		if err != nil || !found {
			t.Fatalf("downgrade case %s origin missing: found=%v err=%v", tc.name, found, err)
		}
		if gotO.DeliveryStatus != tc.deliv || gotO.State != tc.state || !gotO.RetryNotBefore.IsZero() || !gotO.UpdatedAt.Equal(t0) {
			t.Fatalf("downgrade case %s mutated origin receipt: got=%+v want state=%s deliv=%s retry=0 updated=%v", tc.name, gotO, tc.state, tc.deliv, t0)
		}
		gotS, found, err := st.GetTelegramSessionReceipt(ctx, botA, tc.sessID)
		if err != nil || !found {
			t.Fatalf("downgrade case %s session missing: found=%v err=%v", tc.name, found, err)
		}
		if gotS.DeliveryStatus != tc.deliv || gotS.State != tc.state || gotS.Revision != tc.rev || !gotS.UpdatedAt.Equal(t0) {
			t.Fatalf("downgrade case %s mutated session receipt: got=%+v want state=%s deliv=%s rev=%d updated=%v", tc.name, gotS, tc.state, tc.deliv, tc.rev, t0)
		}
	}

	// Mismatched originKeyHash against a valid pending rev-1 session must NOT partially mutate session either!
	origReal := originFor("dg_orig_real")
	claimPair(botA, origReal, scopeFor("dg_orig_real"), "sess_dg_orig_real", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, t0)
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, originFor("dg_orig_missing"), "sess_dg_orig_real", t0.Add(9*time.Second), t0.Add(time.Second)); err != nil {
		t.Fatalf("mismatched origin_key_hash returned unexpected err: %v", err)
	}
	if gotS, _, _ := st.GetTelegramSessionReceipt(ctx, botA, "sess_dg_orig_real"); gotS.DeliveryStatus != TelegramDeliveryPending || !gotS.UpdatedAt.Equal(t0) {
		t.Fatalf("mismatched origin_key_hash partially mutated session receipt: %+v", gotS)
	}

	// 4. InvalidateActiveTelegramSessionsOnStartup:
	// Seed another bot's active row to verify strict bot isolation.
	origBotB := originFor("botb_active")
	claimPair(botB, origBotB, scopeFor("botb_active"), "sess_botb_active", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, t0)

	// Active botA sessions that MUST be invalidated (7 total):
	//   sess_dg_sent (rev1, sent), sess_dg_unk (rev1, unknown), sess_dg_supp (rev1, suppressed),
	//   sess_dg_rev2_pend (rev2, pending), sess_dg_rev2_fail (rev2, failed),
	//   sess_dg_real (rev1, pending), sess_dg_orig_real (rev1, pending).
	// Preserved active botA rev-1 failed sessions (3 total):
	//   sess_930_a1, sess_await_fail, sess_conf_fail_zero.
	tRestart := t0.Add(400 * time.Millisecond)
	affected, err := st.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tRestart)
	if err != nil {
		t.Fatalf("InvalidateActiveTelegramSessionsOnStartup: %v", err)
	}
	if affected != 7 {
		t.Fatalf("InvalidateActiveTelegramSessionsOnStartup affected = %d, want 7", affected)
	}
	// Repeat call MUST be idempotent (0 affected) while still preserving rev-1 failed rows.
	affected2, err := st.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tRestart.Add(100*time.Millisecond))
	if err != nil || affected2 != 0 {
		t.Fatalf("repeat InvalidateActiveTelegramSessionsOnStartup = %d (err=%v), want 0", affected2, err)
	}

	// Scan raw DB + WAL + SHM while open before restart.
	forbidden := [][]byte{
		[]byte(canaryBotToken),
		[]byte("CANARY_R06A_BOT_TOKEN_429"),
		[]byte(canaryUID),
		[]byte(canaryChatID),
		[]byte(canarySubURL),
		[]byte("CANARY_R06A_SECRET_URL"),
		[]byte(canaryRuleName),
		[]byte(canaryOriginRaw),
		[]byte("CANARY_R06A_CMD_TEXT"),
	}
	scanRaw := func(stage string) {
		t.Helper()
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				continue
			}
			for _, marker := range forbidden {
				if bytes.Contains(raw, marker) {
					t.Fatalf("[%s] file %s leaked forbidden plaintext marker %q", stage, filepath.Base(p), string(marker))
				}
			}
		}
	}
	scanRaw("while-open-wal-before-restart")

	// 5. Simulate process restart: Close & reopen SQLite.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	scanRaw("after-first-close")

	// Closed store rejects RecordTelegramOriginPreDeliveryFailure cleanly.
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, orig930, "sess_930_a1", retry930Updated, tRestart); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed on closed store, got %v", err)
	}

	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen store after restart: %v", err)
	}
	defer func() { _ = st2.Close() }()

	// Verify all 7 invalidated origins & sessions are restart_invalidated and CANNOT be reclaimed.
	for _, tc := range []struct {
		origKey string
		sessID  string
		wantRev int64
	}{
		{originFor("dg_sent"), "sess_dg_sent", 2},
		{originFor("dg_unk"), "sess_dg_unk", 2},
		{originFor("dg_supp"), "sess_dg_supp", 2},
		{originFor("dg_rev2_pend"), "sess_dg_rev2_pend", 3},
		{originFor("dg_rev2_fail"), "sess_dg_rev2_fail", 3},
		{originFor("dg_mismatch"), "sess_dg_real", 2},
		{origReal, "sess_dg_orig_real", 2},
	} {
		gotS, found, err := st2.GetTelegramSessionReceipt(ctx, botA, tc.sessID)
		if err != nil || !found || gotS.State != TelegramSessionStateRestartInvalidated || gotS.Revision != tc.wantRev {
			t.Fatalf("expected %s to be restart_invalidated rev=%d: got=%+v found=%v err=%v", tc.sessID, tc.wantRev, gotS, found, err)
		}
		gotO, found, err := st2.GetTelegramOriginReceipt(ctx, botA, tc.origKey)
		if err != nil || !found || gotO.State != TelegramSessionStateRestartInvalidated || !gotO.RetryNotBefore.IsZero() {
			t.Fatalf("expected origin %s to be restart_invalidated retry=0: got=%+v found=%v err=%v", tc.origKey, gotO, found, err)
		}
		claimed, existing, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
			BotKeyHash:     botA,
			OriginKeyHash:  tc.origKey,
			OwnerID:        owner,
			ScopeHash:      gotO.ScopeHash,
			SessionID:      "sess_retry_" + tc.sessID,
			State:          TelegramSessionStateSelecting,
			DeliveryStatus: TelegramDeliveryPending,
			CreatedAt:      tRestart.Add(time.Second),
			UpdatedAt:      tRestart.Add(time.Second),
		}, TelegramSessionReceipt{
			BotKeyHash:     botA,
			SessionID:      "sess_retry_" + tc.sessID,
			OwnerID:        owner,
			ScopeHash:      gotO.ScopeHash,
			Revision:       1,
			State:          TelegramSessionStateSelecting,
			DeliveryStatus: TelegramDeliveryPending,
			CreatedAt:      tRestart.Add(time.Second),
			UpdatedAt:      tRestart.Add(time.Second),
		}, nil)
		if err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated {
			t.Fatalf("invalidated origin %s must NOT be reclaimed: claimed=%v existing=%+v err=%v", tc.origKey, claimed, existing, err)
		}
	}

	// Verify botB active session was untouched.
	if gotB, found, err := st2.GetTelegramOriginReceipt(ctx, botB, origBotB); err != nil || !found || gotB.State != TelegramSessionStateSelecting || gotB.DeliveryStatus != TelegramDeliveryPending {
		t.Fatalf("botB active origin was unexpectedly altered: %+v found=%v err=%v", gotB, found, err)
	}

	// 6. Post-restart reclaim of update 930 returns claimed=true + existing.RetryNotBefore intact,
	// resets stored retry_not_before to 0, and cleans up replaced session row!
	tReclaim := tRestart.Add(100 * time.Millisecond)
	claimed, existing, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash:     botA,
		OriginKeyHash:  orig930,
		OwnerID:        owner,
		ScopeHash:      scope930,
		SessionID:      "sess_930_a2",
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		ExpiresAt:      tReclaim.Add(10 * time.Minute),
		CreatedAt:      tReclaim,
		UpdatedAt:      tReclaim,
	}, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_930_a2",
		OwnerID:        owner,
		ScopeHash:      scope930,
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		ExpiresAt:      tReclaim.Add(10 * time.Minute),
		CreatedAt:      tReclaim,
		UpdatedAt:      tReclaim,
	}, nil)
	if err != nil || !claimed {
		t.Fatalf("post-restart reclaim of 930 failed: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	if existing.OriginKeyHash != orig930 ||
		existing.SessionID != "sess_930_a1" ||
		existing.DeliveryStatus != TelegramDeliveryFailed ||
		existing.State != TelegramSessionStateSelecting ||
		!existing.RetryNotBefore.Equal(retry930Updated) {
		t.Fatalf("post-restart reclaim existing receipt mismatch: got=%+v want session=sess_930_a1 retry=%v", existing, retry930Updated)
	}

	gotO930After, found, err := st2.GetTelegramOriginReceipt(ctx, botA, orig930)
	if err != nil || !found || gotO930After.SessionID != "sess_930_a2" || gotO930After.DeliveryStatus != TelegramDeliveryPending || !gotO930After.RetryNotBefore.IsZero() {
		t.Fatalf("reclaimed origin 930 row mismatch: %+v found=%v err=%v", gotO930After, found, err)
	}
	if _, oldFound, err := st2.GetTelegramSessionReceipt(ctx, botA, "sess_930_a1"); err != nil || oldFound {
		t.Fatalf("expected replaced pre-delivery failed session sess_930_a1 to be cleaned up: found=%v err=%v", oldFound, err)
	}
	if tot, conf, lk, err := st2.CountTelegramSessionsByScope(ctx, botA, scope930); err != nil || tot != 1 || conf != 0 || lk != 0 {
		t.Fatalf("scope930 counts after reclaim = (%d,%d,%d,err=%v), want (1,0,0,nil)", tot, conf, lk, err)
	}

	// Brand-new claim (no prior row) still returns claimed=true and zero existing receipt.
	origFresh := originFor("fresh_after_restart")
	claimedFresh, existingFresh, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash:     botA,
		OriginKeyHash:  origFresh,
		OwnerID:        owner,
		ScopeHash:      scopeFor("fresh_after_restart"),
		SessionID:      "sess_fresh_1",
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tReclaim,
		UpdatedAt:      tReclaim,
	}, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_fresh_1",
		OwnerID:        owner,
		ScopeHash:      scopeFor("fresh_after_restart"),
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tReclaim,
		UpdatedAt:      tReclaim,
	}, nil)
	if err != nil || !claimedFresh || existingFresh != (TelegramOriginReceipt{}) {
		t.Fatalf("brand-new claim mismatch: claimed=%v existing=%+v err=%v", claimedFresh, existingFresh, err)
	}

	// 7. Concurrent 12-way post-restart reclaim race on preserved origAwaitFail (with retryAwait):
	// strictly 1 winner gets claimed=true + existing.RetryNotBefore==retryAwait; all 11 losers see claimed=false!
	{
		const racers = 12
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		type resT struct {
			claimed  bool
			existing TelegramOriginReceipt
			sessID   string
			err      error
		}
		res := make([]resT, racers)
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sid := "sess_await_reclaim_" + strconv.Itoa(idx)
				<-startCh
				c, ex, rErr := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
					BotKeyHash:     botA,
					OriginKeyHash:  origAwaitFail,
					OwnerID:        owner,
					ScopeHash:      scopeFor("await_fail"),
					SessionID:      sid,
					State:          TelegramSessionStateAwaitingConfirm,
					DeliveryStatus: TelegramDeliveryPending,
					CreatedAt:      tReclaim,
					UpdatedAt:      tReclaim,
				}, TelegramSessionReceipt{
					BotKeyHash:     botA,
					SessionID:      sid,
					OwnerID:        owner,
					ScopeHash:      scopeFor("await_fail"),
					Revision:       1,
					State:          TelegramSessionStateAwaitingConfirm,
					DeliveryStatus: TelegramDeliveryPending,
					CreatedAt:      tReclaim,
					UpdatedAt:      tReclaim,
				}, nil)
				res[idx] = resT{claimed: c, existing: ex, sessID: sid, err: rErr}
			}(i)
		}
		close(startCh)
		wg.Wait()

		winners := 0
		var winSess string
		for i, r := range res {
			if r.err != nil {
				t.Fatalf("reclaim race[%d] unexpected error: %v", i, r.err)
			}
			if r.claimed {
				winners++
				winSess = r.sessID
				if r.existing.SessionID != "sess_await_fail" || r.existing.DeliveryStatus != TelegramDeliveryFailed || !r.existing.RetryNotBefore.Equal(retryAwait) {
					t.Fatalf("reclaim race winner[%d] wrong prior receipt: %+v", i, r.existing)
				}
			}
		}
		if winners != 1 {
			t.Fatalf("concurrent reclaim winners = %d, want strictly 1", winners)
		}
		for i, r := range res {
			if !r.claimed && r.existing.SessionID != winSess {
				t.Fatalf("reclaim race loser[%d] saw session %q, want %q", i, r.existing.SessionID, winSess)
			}
		}
	}

	// 8. Defense-in-depth reclaim check when origin row has no companion session row:
	// orphan origin with selecting + failed is allowed to reclaim cleanly returning prior RetryNotBefore.
	origOrphan := originFor("orphan_failed_origin")
	orphanRetry := t0.Add(7 * time.Second)
	if _, err := st2.db.ExecContext(ctx,
		`INSERT INTO telegram_origin_receipts(
		     bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
		     logical_key_hash, delivery_status, retry_not_before, expires_at, created_at, updated_at
		 ) VALUES(?, ?, ?, ?, 'sess_missing_orphan', 'selecting', '', 'failed', ?, ?, ?, ?)`,
		botA, origOrphan, owner, scopeFor("orphan_failed_origin"),
		orphanRetry.UTC().UnixMilli(), t0.Add(10*time.Minute).UTC().UnixMilli(), t0.UTC().UnixMilli(), t0.UTC().UnixMilli(),
	); err != nil {
		t.Fatalf("seed orphan failed origin: %v", err)
	}
	claimedOrp, existingOrp, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash:     botA,
		OriginKeyHash:  origOrphan,
		OwnerID:        owner,
		ScopeHash:      scopeFor("orphan_failed_origin"),
		SessionID:      "sess_orphan_reclaimed",
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tReclaim,
		UpdatedAt:      tReclaim,
	}, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_orphan_reclaimed",
		OwnerID:        owner,
		ScopeHash:      scopeFor("orphan_failed_origin"),
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tReclaim,
		UpdatedAt:      tReclaim,
	}, nil)
	if err != nil || !claimedOrp || existingOrp.SessionID != "sess_missing_orphan" || !existingOrp.RetryNotBefore.Equal(orphanRetry) {
		t.Fatalf("orphan failed origin reclaim mismatch: claimed=%v existing=%+v err=%v", claimedOrp, existingOrp, err)
	}

	// UpsertTelegramSessionReceipt transitioning away from rev-1 failed clears retry_not_before to 0.
	if err := st2.RecordTelegramOriginPreDeliveryFailure(ctx, botA, origOrphan, "sess_orphan_reclaimed", tReclaim.Add(4*time.Second), tReclaim.Add(time.Second)); err != nil {
		t.Fatalf("RecordTelegramOriginPreDeliveryFailure(orphan_reclaimed): %v", err)
	}
	if err := st2.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_orphan_reclaimed",
		OwnerID:        owner,
		ScopeHash:      scopeFor("orphan_failed_origin"),
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliverySent,
		UpdatedAt:      tReclaim.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("UpsertTelegramSessionReceipt -> sent: %v", err)
	}
	if gotSent, _, _ := st2.GetTelegramOriginReceipt(ctx, botA, origOrphan); gotSent.DeliveryStatus != TelegramDeliverySent || !gotSent.RetryNotBefore.IsZero() {
		t.Fatalf("UpsertTelegramSessionReceipt -> sent did not clear retry_not_before: %+v", gotSent)
	}

	// Final raw DB + WAL + SHM byte scan both while open and after closing st2.
	scanRaw("while-open-wal-after-reclaim")
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	scanRaw("after-second-close")
}

func TestTelegramOriginRateLimitedExclusivityDoubleCrashAndInFlightTransition(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_r06a1", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	_, dk := mustRandomKeyB64(t, 32)
	_, ik := mustRandomKeyB64(t, 32)
	kr, err := NewCryptoKeyRing(dk, ik)
	if err != nil {
		t.Fatal(err)
	}

	const (
		canaryBotToken  = "900000004:CANARY_R06A1_BOT_TOKEN_429"
		canaryUID       = "9007199254740995"
		canaryChatID    = "-100900719925480"
		canarySubURL    = "https://sub.example.invalid/r06a1?secret=CANARY_R06A1_SECRET_URL"
		canaryRuleName  = "CANARY_R06A1_RULE"
		canaryOriginRaw = "/test CANARY_R06A1_CMD_TEXT"
	)

	botA := kr.IndexHMAC("tg:bot", canaryBotToken)
	botB := kr.IndexHMAC("tg:bot", "other-r06a1-bot")
	owner := "tg:id_r06a1_owner"
	scopeFor := func(tag string) string {
		return kr.IndexHMAC("tg:scope", botA, canaryUID, canaryChatID, tag)
	}
	originFor := func(tag string) string {
		return kr.IndexHMAC("tg:origin", botA, canaryChatID, canaryUID, canaryOriginRaw, tag)
	}
	logicalFor := func(tag string) string {
		return kr.IndexHMAC("tg:logical", botA, owner, canarySubURL, canaryRuleName, tag)
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	t0 := now.Add(-2 * time.Second)
	futureDeadline1 := now.Add(45 * time.Second)
	futureDeadline2 := now.Add(60 * time.Second)
	pastDeadline := now.Add(-10 * time.Second)

	claimPair := func(target *Store, bot, origKey, sc, sessID, state, lk, deliv string, rev int64, retryAt, ts time.Time) {
		t.Helper()
		claimed, _, err := target.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
			BotKeyHash:     bot,
			OriginKeyHash:  origKey,
			OwnerID:        owner,
			ScopeHash:      sc,
			SessionID:      sessID,
			State:          state,
			LogicalKeyHash: lk,
			DeliveryStatus: deliv,
			RetryNotBefore: retryAt,
			ExpiresAt:      ts.Add(10 * time.Minute),
			CreatedAt:      ts,
			UpdatedAt:      ts,
		}, TelegramSessionReceipt{
			BotKeyHash:     bot,
			SessionID:      sessID,
			OwnerID:        owner,
			ScopeHash:      sc,
			Revision:       rev,
			State:          state,
			LogicalKeyHash: lk,
			DeliveryStatus: deliv,
			ExpiresAt:      ts.Add(10 * time.Minute),
			CreatedAt:      ts,
			UpdatedAt:      ts,
		}, nil)
		if err != nil || !claimed {
			t.Fatalf("seed claim %s/%s failed: claimed=%v err=%v", origKey, sessID, claimed, err)
		}
	}

	// 1. Input validation on RecordTelegramOriginRateLimited and TransitionTelegramOriginToInFlight.
	if err := st.RecordTelegramOriginRateLimited(ctx, "/bot/"+canaryBotToken, originFor("val"), "sess_val", futureDeadline1, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for bad bot_key_hash, got %v", err)
	}
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, canarySubURL, "sess_val", futureDeadline1, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for bad origin_key_hash, got %v", err)
	}
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, originFor("val"), "bad session", futureDeadline1, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for bad session_id, got %v", err)
	}
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, originFor("val"), "sess_val", time.Time{}, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for zero retry_not_before, got %v", err)
	}
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, originFor("val"), "sess_val", time.UnixMilli(0).UTC(), t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for epoch-0 retry_not_before, got %v", err)
	}
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, originFor("val"), "sess_val", time.UnixMilli(-5).UTC(), t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for negative retry_not_before, got %v", err)
	}
	if _, err := st.TransitionTelegramOriginToInFlight(ctx, "/bad/bot", originFor("val"), "sess_val", t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for TransitionTelegramOriginToInFlight bad bot, got %v", err)
	}
	if _, err := st.TransitionTelegramOriginToInFlight(ctx, botA, canarySubURL, "sess_val", t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for TransitionTelegramOriginToInFlight bad origin, got %v", err)
	}
	if _, err := st.TransitionTelegramOriginToInFlight(ctx, botA, originFor("val"), "bad session", t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for TransitionTelegramOriginToInFlight bad session, got %v", err)
	}

	// 2. Exclusive pre-wait RecordTelegramOriginRateLimited transitions pending -> rate_limited
	// across all 3 active states, updates deadline cleanly, and strictly blocks competing claims!
	origWait := originFor("wait_940")
	scopeWait := scopeFor("wait_940")
	claimPair(st, botA, origWait, scopeWait, "sess_940_p1", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, t0)

	tRate1 := t0.Add(100 * time.Millisecond)
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origWait, "sess_940_p1", futureDeadline1, tRate1); err != nil {
		t.Fatalf("RecordTelegramOriginRateLimited(940): %v", err)
	}
	gotO, found, err := st.GetTelegramOriginReceipt(ctx, botA, origWait)
	if err != nil || !found || gotO.DeliveryStatus != TelegramDeliveryRateLimited || !gotO.RetryNotBefore.Equal(futureDeadline1) || !gotO.UpdatedAt.Equal(tRate1) {
		t.Fatalf("origin 940 after rate_limited mismatch: %+v found=%v err=%v", gotO, found, err)
	}
	gotS, found, err := st.GetTelegramSessionReceipt(ctx, botA, "sess_940_p1")
	if err != nil || !found || gotS.DeliveryStatus != TelegramDeliveryRateLimited || gotS.Revision != 1 || !gotS.UpdatedAt.Equal(tRate1) {
		t.Fatalf("session 940 after rate_limited mismatch: %+v found=%v err=%v", gotS, found, err)
	}

	// Updating an already rate_limited row with a newer deadline advances monotonically,
	// while a shorter deadline NEVER shrinks the existing active 429 deadline.
	tRate2 := t0.Add(200 * time.Millisecond)
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origWait, "sess_940_p1", futureDeadline2, tRate2); err != nil {
		t.Fatalf("RecordTelegramOriginRateLimited(940 update): %v", err)
	}
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origWait, "sess_940_p1", futureDeadline1, tRate2.Add(5*time.Millisecond)); err != nil {
		t.Fatalf("RecordTelegramOriginRateLimited(940 shorter): %v", err)
	}
	if gotO2, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origWait); gotO2.DeliveryStatus != TelegramDeliveryRateLimited || !gotO2.RetryNotBefore.Equal(futureDeadline2) {
		t.Fatalf("origin 940 should retain MAX deadline %v: got %+v", futureDeadline2, gotO2)
	}

	// UpsertTelegramSessionReceipt keeping rev-1 active rate_limited preserves retry_not_before.
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_940_p1",
		OwnerID:        owner,
		ScopeHash:      scopeWait,
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryRateLimited,
		ExpiresAt:      tRate2.Add(10 * time.Minute),
		UpdatedAt:      tRate2.Add(10 * time.Millisecond),
	}); err != nil {
		t.Fatalf("UpsertTelegramSessionReceipt(rate_limited): %v", err)
	}
	if gotO3, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origWait); !gotO3.RetryNotBefore.Equal(futureDeadline2) || gotO3.DeliveryStatus != TelegramDeliveryRateLimited {
		t.Fatalf("UpsertTelegramSessionReceipt(rate_limited) clobbered retry_not_before: %+v", gotO3)
	}

	// Live exclusivity: 12 concurrent competing TryClaim calls MUST ALL return claimed=false!
	{
		const racers = 12
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		type resT struct {
			claimed  bool
			existing TelegramOriginReceipt
			err      error
		}
		res := make([]resT, racers)
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sid := "sess_940_stealer_" + strconv.Itoa(idx)
				<-startCh
				c, ex, rErr := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
					BotKeyHash:     botA,
					OriginKeyHash:  origWait,
					OwnerID:        owner,
					ScopeHash:      scopeWait,
					SessionID:      sid,
					State:          TelegramSessionStateSelecting,
					DeliveryStatus: TelegramDeliveryPending,
					CreatedAt:      tRate2,
					UpdatedAt:      tRate2,
				}, TelegramSessionReceipt{
					BotKeyHash:     botA,
					SessionID:      sid,
					OwnerID:        owner,
					ScopeHash:      scopeWait,
					Revision:       1,
					State:          TelegramSessionStateSelecting,
					DeliveryStatus: TelegramDeliveryPending,
					CreatedAt:      tRate2,
					UpdatedAt:      tRate2,
				}, nil)
				res[idx] = resT{claimed: c, existing: ex, err: rErr}
			}(i)
		}
		close(startCh)
		wg.Wait()
		for i, r := range res {
			if r.err != nil || r.claimed || r.existing.SessionID != "sess_940_p1" || r.existing.DeliveryStatus != TelegramDeliveryRateLimited || !r.existing.RetryNotBefore.Equal(futureDeadline2) {
				t.Fatalf("competing claim[%d] during rate_limited wait should be blocked: claimed=%v existing=%+v err=%v", i, r.claimed, r.existing, r.err)
			}
		}
	}

	// Also verify awaiting_confirm and confirming active states + failed <-> rate_limited transitions.
	origAwaitRL := originFor("await_rl")
	claimPair(st, botA, origAwaitRL, scopeFor("await_rl"), "sess_await_rl", TelegramSessionStateAwaitingConfirm, "", TelegramDeliveryPending, 1, time.Time{}, t0)
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origAwaitRL, "sess_await_rl", futureDeadline1, tRate1); err != nil {
		t.Fatalf("RecordTelegramOriginRateLimited(await_rl): %v", err)
	}
	origConfRL := originFor("conf_rl")
	claimPair(st, botA, origConfRL, scopeFor("conf_rl"), "sess_conf_rl", TelegramSessionStateConfirming, "", TelegramDeliveryFailed, 1, futureDeadline1, t0)
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origConfRL, "sess_conf_rl", futureDeadline2, tRate1); err != nil {
		t.Fatalf("RecordTelegramOriginRateLimited(failed -> rate_limited): %v", err)
	}
	if gotC, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origConfRL); gotC.DeliveryStatus != TelegramDeliveryRateLimited || !gotC.RetryNotBefore.Equal(futureDeadline2) {
		t.Fatalf("failed -> rate_limited mismatch: %+v", gotC)
	}

	// Clean abort transition rate_limited -> failed via RecordTelegramOriginPreDeliveryFailure:
	// passing zero retryNotBefore MUST preserve the persisted 429 deadline (never zeroing it on
	// clean-shutdown abort!), and passing a shorter non-zero deadline also preserves the longer deadline.
	origAbortRL := originFor("abort_rl")
	claimPair(st, botA, origAbortRL, scopeFor("abort_rl"), "sess_abort_rl", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, t0)
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origAbortRL, "sess_abort_rl", futureDeadline2, tRate1); err != nil {
		t.Fatalf("RecordTelegramOriginRateLimited(abort_rl): %v", err)
	}
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, origAbortRL, "sess_abort_rl", time.Time{}, tRate2); err != nil {
		t.Fatalf("RecordTelegramOriginPreDeliveryFailure(rate_limited -> failed zero): %v", err)
	}
	if gotAb, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origAbortRL); gotAb.DeliveryStatus != TelegramDeliveryFailed || !gotAb.RetryNotBefore.Equal(futureDeadline2) {
		t.Fatalf("rate_limited -> failed with zero retry must preserve persisted deadline %v: got %+v", futureDeadline2, gotAb)
	}
	// Also test rate_limited -> failed with a shorter non-zero deadline preserves the longer deadline.
	origAbortRLShort := originFor("abort_rl_short")
	claimPair(st, botA, origAbortRLShort, scopeFor("abort_rl_short"), "sess_abort_rl_short", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, t0)
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origAbortRLShort, "sess_abort_rl_short", futureDeadline2, tRate1); err != nil {
		t.Fatalf("RecordTelegramOriginRateLimited(abort_rl_short): %v", err)
	}
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, origAbortRLShort, "sess_abort_rl_short", futureDeadline1, tRate2); err != nil {
		t.Fatalf("RecordTelegramOriginPreDeliveryFailure(rate_limited -> failed shorter): %v", err)
	}
	if gotAbS, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origAbortRLShort); gotAbS.DeliveryStatus != TelegramDeliveryFailed || !gotAbS.RetryNotBefore.Equal(futureDeadline2) {
		t.Fatalf("rate_limited -> failed with shorter retry must preserve MAX deadline %v: got %+v", futureDeadline2, gotAbS)
	}

	// Seed an active rev-1 failed row with an already-elapsed past retry_not_before to verify
	// elapsed-deadline reclaim still transitions directly to pending (retry_not_before = 0).
	origPastFail := originFor("past_fail")
	claimPair(st, botA, origPastFail, scopeFor("past_fail"), "sess_past_fail", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, pastDeadline, t0)

	// 3. Downgrade protection on RecordTelegramOriginRateLimited.
	downgradeCases := []struct {
		name     string
		state    string
		deliv    string
		rev      int64
		lk       string
		sessID   string
		origKey  string
		callSess string
	}{
		{"rl_dg_sent", TelegramSessionStateSelecting, TelegramDeliverySent, 1, "", "sess_rldg_sent", originFor("rldg_sent"), "sess_rldg_sent"},
		{"rl_dg_unk", TelegramSessionStateSelecting, TelegramDeliveryUnknown, 1, "", "sess_rldg_unk", originFor("rldg_unk"), "sess_rldg_unk"},
		{"rl_dg_supp", TelegramSessionStateSelecting, TelegramDeliverySuppressed, 1, "", "sess_rldg_supp", originFor("rldg_supp"), "sess_rldg_supp"},
		{"rl_dg_rev2_pend", TelegramSessionStateSelecting, TelegramDeliveryPending, 2, "", "sess_rldg_rev2_pend", originFor("rldg_rev2_pend"), "sess_rldg_rev2_pend"},
		{"rl_dg_rev2_rl", TelegramSessionStateSelecting, TelegramDeliveryRateLimited, 2, "", "sess_rldg_rev2_rl", originFor("rldg_rev2_rl"), "sess_rldg_rev2_rl"},
		{"rl_dg_rev2_fail", TelegramSessionStateSelecting, TelegramDeliveryFailed, 2, "", "sess_rldg_rev2_fail", originFor("rldg_rev2_fail"), "sess_rldg_rev2_fail"},
		{"rl_dg_cp1", TelegramSessionStateConfirmedPreview, TelegramDeliverySent, 1, logicalFor("rldg_cp1"), "sess_rldg_cp1", originFor("rldg_cp1"), "sess_rldg_cp1"},
		{"rl_dg_cp2", TelegramSessionStateConfirmedPreview, TelegramDeliverySent, 2, logicalFor("rldg_cp2"), "sess_rldg_cp2", originFor("rldg_cp2"), "sess_rldg_cp2"},
		{"rl_dg_can", TelegramSessionStateCancelled, TelegramDeliveryPending, 1, "", "sess_rldg_can", originFor("rldg_can"), "sess_rldg_can"},
		{"rl_dg_exp", TelegramSessionStateExpired, TelegramDeliveryPending, 1, "", "sess_rldg_exp", originFor("rldg_exp"), "sess_rldg_exp"},
		{"rl_dg_sup", TelegramSessionStateSuperseded, TelegramDeliveryPending, 1, "", "sess_rldg_sup", originFor("rldg_sup"), "sess_rldg_sup"},
		{"rl_dg_rst", TelegramSessionStateRestartInvalidated, TelegramDeliveryPending, 2, "", "sess_rldg_rst", originFor("rldg_rst"), "sess_rldg_rst"},
		{"rl_dg_mismatch", TelegramSessionStateSelecting, TelegramDeliveryPending, 1, "", "sess_rldg_real", originFor("rldg_mismatch"), "sess_rldg_wrong"},
	}
	for _, tc := range downgradeCases {
		claimPair(st, botA, tc.origKey, scopeFor(tc.name), tc.sessID, tc.state, tc.lk, tc.deliv, tc.rev, time.Time{}, t0)
		if err := st.RecordTelegramOriginRateLimited(ctx, botA, tc.origKey, tc.callSess, futureDeadline1, tRate2); err != nil {
			t.Fatalf("rate_limited downgrade case %s returned unexpected err: %v", tc.name, err)
		}
		gotDO, found, err := st.GetTelegramOriginReceipt(ctx, botA, tc.origKey)
		if err != nil || !found || gotDO.DeliveryStatus != tc.deliv || gotDO.State != tc.state || !gotDO.RetryNotBefore.IsZero() || !gotDO.UpdatedAt.Equal(t0) {
			t.Fatalf("rate_limited downgrade case %s mutated origin: got=%+v found=%v err=%v", tc.name, gotDO, found, err)
		}
		gotDS, found, err := st.GetTelegramSessionReceipt(ctx, botA, tc.sessID)
		if err != nil || !found || gotDS.DeliveryStatus != tc.deliv || gotDS.State != tc.state || gotDS.Revision != tc.rev || !gotDS.UpdatedAt.Equal(t0) {
			t.Fatalf("rate_limited downgrade case %s mutated session: got=%+v found=%v err=%v", tc.name, gotDS, found, err)
		}
	}
	// Mismatched origin_key_hash must not partially mutate a valid rev-1 pending session.
	origMidHTTP := originFor("mid_http_pending")
	claimPair(st, botA, origMidHTTP, scopeFor("mid_http_pending"), "sess_mid_http_pending", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, t0)
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, originFor("missing_origin_hash"), "sess_mid_http_pending", futureDeadline1, tRate2); err != nil {
		t.Fatalf("mismatched origin_key_hash returned err: %v", err)
	}
	if gotMS, _, _ := st.GetTelegramSessionReceipt(ctx, botA, "sess_mid_http_pending"); gotMS.DeliveryStatus != TelegramDeliveryPending || !gotMS.UpdatedAt.Equal(t0) {
		t.Fatalf("mismatched origin_key_hash mutated session: %+v", gotMS)
	}

	// Seed an orphan rate_limited origin row with no companion session row -> MUST fail-closed on startup!
	origOrphanRL := originFor("orphan_rl_origin")
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO telegram_origin_receipts(
		     bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
		     logical_key_hash, delivery_status, retry_not_before, expires_at, created_at, updated_at
		 ) VALUES(?, ?, ?, ?, 'sess_missing_rl_orphan', 'selecting', '', 'rate_limited', ?, ?, ?, ?)`,
		botA, origOrphanRL, owner, scopeFor("orphan_rl_origin"),
		futureDeadline1.UnixMilli(), t0.Add(10*time.Minute).UnixMilli(), t0.UnixMilli(), t0.UnixMilli(),
	); err != nil {
		t.Fatalf("seed orphan rate_limited origin: %v", err)
	}

	// Seed an orphan rate_limited session row with NO companion origin row -> MUST fail-closed on startup
	// and NEVER leak into reclaimable via findLegacyOrphanSessionReceipt!
	scopeOrphanSessRL := scopeFor("orphan_rl_session")
	origOrphanSessRL := originFor("orphan_rl_session")
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO telegram_session_receipts(
		     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
		     logical_key_hash, delivery_status, expires_at, created_at, updated_at
		 ) VALUES(?, 'sess_orphan_rl_only', ?, ?, 1, 'selecting', '', 'rate_limited', ?, ?, ?)`,
		botA, owner, scopeOrphanSessRL,
		t0.Add(10*time.Minute).UnixMilli(), t0.UnixMilli(), t0.UnixMilli(),
	); err != nil {
		t.Fatalf("seed orphan rate_limited session: %v", err)
	}

	// Seed a rev-1 active rate_limited pair with retry_not_before = 0 (zero explicit 429 proof) ->
	// MUST fail-closed on startup in BOTH tables!
	origZeroRetryRL := originFor("zero_retry_rl")
	claimPair(st, botA, origZeroRetryRL, scopeFor("zero_retry_rl"), "sess_zero_retry_rl", TelegramSessionStateSelecting, "", TelegramDeliveryRateLimited, 1, time.Time{}, t0)

	// Seed mismatched pairs: (origin=pending, session=rate_limited) and (origin=sent, session=rate_limited) ->
	// MUST fail-closed on startup in BOTH tables (zero split-brain)!
	origMismatchPend := originFor("mismatch_origin_pending")
	claimPair(st, botA, origMismatchPend, scopeFor("mismatch_origin_pending"), "sess_mismatch_origin_pending", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, futureDeadline1, t0)
	if _, err := st.db.ExecContext(ctx,
		`UPDATE telegram_session_receipts SET delivery_status = 'rate_limited' WHERE bot_key_hash = ? AND session_id = 'sess_mismatch_origin_pending'`,
		botA,
	); err != nil {
		t.Fatalf("seed mismatched origin=pending session=rate_limited: %v", err)
	}
	origMismatchSent := originFor("mismatch_origin_sent")
	claimPair(st, botA, origMismatchSent, scopeFor("mismatch_origin_sent"), "sess_mismatch_origin_sent", TelegramSessionStateSelecting, "", TelegramDeliverySent, 1, futureDeadline1, t0)
	if _, err := st.db.ExecContext(ctx,
		`UPDATE telegram_session_receipts SET delivery_status = 'rate_limited' WHERE bot_key_hash = ? AND session_id = 'sess_mismatch_origin_sent'`,
		botA,
	); err != nil {
		t.Fatalf("seed mismatched origin=sent session=rate_limited: %v", err)
	}

	// Seed botB active rev-1 rate_limited row to verify strict bot isolation on startup recovery.
	origBotBRL := originFor("botb_rl")
	claimPair(st, botB, origBotBRL, scopeFor("botb_rl"), "sess_botb_rl", TelegramSessionStateSelecting, "", TelegramDeliveryRateLimited, 1, futureDeadline1, t0)

	// Raw DB + WAL + SHM leak scan helper.
	forbidden := [][]byte{
		[]byte(canaryBotToken),
		[]byte("CANARY_R06A1_BOT_TOKEN_429"),
		[]byte(canaryUID),
		[]byte(canaryChatID),
		[]byte(canarySubURL),
		[]byte("CANARY_R06A1_SECRET_URL"),
		[]byte(canaryRuleName),
		[]byte(canaryOriginRaw),
		[]byte("CANARY_R06A1_CMD_TEXT"),
	}
	scanRaw := func(stage string) {
		t.Helper()
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				continue
			}
			for _, marker := range forbidden {
				if bytes.Contains(raw, marker) {
					t.Fatalf("[%s] file %s leaked forbidden plaintext marker %q", stage, filepath.Base(p), string(marker))
				}
			}
		}
	}
	scanRaw("before-crash-1")

	// 4. Simulate Crash 1 (abrupt close during Process 1's rate_limited wait) and reopen as Process 2.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Closed store rejects both new R06-A1 methods cleanly.
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origWait, "sess_940_p1", futureDeadline1, tRate2); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed on RecordTelegramOriginRateLimited, got %v", err)
	}
	if _, err := st.TransitionTelegramOriginToInFlight(ctx, botA, origWait, "sess_940_p1", tRate2); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed on TransitionTelegramOriginToInFlight, got %v", err)
	}

	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen as Process 2: %v", err)
	}

	// Startup recovery:
	// - Preserves (converting matched rev-1 active rate_limited with retry_not_before > 0 -> failed):
	//   sess_940_p1, sess_await_rl, sess_conf_rl
	// - Preserves untouched (rev-1 failed):
	//   sess_abort_rl, sess_abort_rl_short, sess_past_fail
	// - Invalidates (12 active sessions):
	//   sess_rldg_sent (rev1 sent), sess_rldg_unk (rev1 unknown), sess_rldg_supp (rev1 suppressed),
	//   sess_rldg_rev2_pend (rev2 pending), sess_rldg_rev2_rl (rev2 rate_limited!), sess_rldg_rev2_fail (rev2 failed),
	//   sess_rldg_real (rev1 pending), sess_mid_http_pending (rev1 pending — crashed mid-HTTP!),
	//   sess_orphan_rl_only (orphan rate_limited session!), sess_zero_retry_rl (rate_limited with retry_not_before=0!),
	//   sess_mismatch_origin_pending (origin=pending, session=rate_limited!),
	//   sess_mismatch_origin_sent (origin=sent, session=rate_limited!)
	tRestart1 := t0.Add(500 * time.Millisecond)
	affected, err := st2.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tRestart1)
	if err != nil {
		t.Fatalf("Process 2 InvalidateActiveTelegramSessionsOnStartup: %v", err)
	}
	if affected != 12 {
		t.Fatalf("Process 2 InvalidateActiveTelegramSessionsOnStartup affected = %d, want 12", affected)
	}
	// Repeat startup invalidation is strictly idempotent.
	if aff2, err := st2.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tRestart1.Add(50*time.Millisecond)); err != nil || aff2 != 0 {
		t.Fatalf("repeat InvalidateActiveTelegramSessionsOnStartup = %d (err=%v), want 0", aff2, err)
	}

	// Verify Step A converted rev-1 active rate_limited -> failed while keeping state active and retry_not_before intact.
	for _, tc := range []struct {
		origKey   string
		sessID    string
		wantState string
		wantRetry time.Time
	}{
		{origWait, "sess_940_p1", TelegramSessionStateSelecting, futureDeadline2},
		{origAwaitRL, "sess_await_rl", TelegramSessionStateAwaitingConfirm, futureDeadline1},
		{origConfRL, "sess_conf_rl", TelegramSessionStateConfirming, futureDeadline2},
	} {
		oRec, found, err := st2.GetTelegramOriginReceipt(ctx, botA, tc.origKey)
		if err != nil || !found || oRec.State != tc.wantState || oRec.DeliveryStatus != TelegramDeliveryFailed || !oRec.RetryNotBefore.Equal(tc.wantRetry) {
			t.Fatalf("Step A origin %s mismatch: got=%+v found=%v err=%v", tc.origKey, oRec, found, err)
		}
		sRec, found, err := st2.GetTelegramSessionReceipt(ctx, botA, tc.sessID)
		if err != nil || !found || sRec.State != tc.wantState || sRec.DeliveryStatus != TelegramDeliveryFailed || sRec.Revision != 1 {
			t.Fatalf("Step A session %s mismatch: got=%+v found=%v err=%v", tc.sessID, sRec, found, err)
		}
	}

	// Verify Step B preserved rev-1 active failed rows untouched (including UpdatedAt & RetryNotBefore).
	if gotAb, found, err := st2.GetTelegramOriginReceipt(ctx, botA, origAbortRL); err != nil || !found || gotAb.DeliveryStatus != TelegramDeliveryFailed || !gotAb.RetryNotBefore.Equal(futureDeadline2) || !gotAb.UpdatedAt.Equal(tRate2) {
		t.Fatalf("Step B rev-1 failed origin was unexpectedly altered: %+v found=%v err=%v", gotAb, found, err)
	}

	// Verify Step C invalidated pending (mid-HTTP crash!), sent, unknown, suppressed, rev>1 (incl. rev2 rate_limited),
	// zero-retry rate_limited, mismatched pairs, and orphan rate_limited origin/session rows!
	for _, tc := range []struct {
		origKey string
		sessID  string
		wantRev int64
	}{
		{origMidHTTP, "sess_mid_http_pending", 2},
		{originFor("rldg_sent"), "sess_rldg_sent", 2},
		{originFor("rldg_unk"), "sess_rldg_unk", 2},
		{originFor("rldg_supp"), "sess_rldg_supp", 2},
		{originFor("rldg_rev2_pend"), "sess_rldg_rev2_pend", 3},
		{originFor("rldg_rev2_rl"), "sess_rldg_rev2_rl", 3},
		{originFor("rldg_rev2_fail"), "sess_rldg_rev2_fail", 3},
		{originFor("rldg_mismatch"), "sess_rldg_real", 2},
		{origZeroRetryRL, "sess_zero_retry_rl", 2},
		{origMismatchPend, "sess_mismatch_origin_pending", 2},
		{origMismatchSent, "sess_mismatch_origin_sent", 2},
	} {
		sRec, found, err := st2.GetTelegramSessionReceipt(ctx, botA, tc.sessID)
		if err != nil || !found || sRec.State != TelegramSessionStateRestartInvalidated || sRec.Revision != tc.wantRev {
			t.Fatalf("Step C session %s not invalidated: got=%+v found=%v err=%v", tc.sessID, sRec, found, err)
		}
		oRec, found, err := st2.GetTelegramOriginReceipt(ctx, botA, tc.origKey)
		if err != nil || !found || oRec.State != TelegramSessionStateRestartInvalidated || !oRec.RetryNotBefore.IsZero() {
			t.Fatalf("Step C origin %s not invalidated: got=%+v found=%v err=%v", tc.origKey, oRec, found, err)
		}
		// None of these invalidated origins may be reclaimed!
		if claimed, existing, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
			BotKeyHash: botA, OriginKeyHash: tc.origKey, OwnerID: owner, ScopeHash: oRec.ScopeHash,
			SessionID: "sess_reclaim_blocked_" + tc.sessID, State: TelegramSessionStateSelecting,
			DeliveryStatus: TelegramDeliveryPending, CreatedAt: tRestart1, UpdatedAt: tRestart1,
		}, TelegramSessionReceipt{
			BotKeyHash: botA, SessionID: "sess_reclaim_blocked_" + tc.sessID, OwnerID: owner, ScopeHash: oRec.ScopeHash,
			Revision: 1, State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
			CreatedAt: tRestart1, UpdatedAt: tRestart1,
		}, nil); err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated {
			t.Fatalf("Step C invalidated origin %s must NOT be reclaimed: claimed=%v existing=%+v err=%v", tc.origKey, claimed, existing, err)
		}
	}
	// Verify orphan rate_limited origin AND orphan rate_limited session both fail-closed and CANNOT be reclaimed!
	if orpRec, found, err := st2.GetTelegramOriginReceipt(ctx, botA, origOrphanRL); err != nil || !found || orpRec.State != TelegramSessionStateRestartInvalidated || !orpRec.RetryNotBefore.IsZero() {
		t.Fatalf("orphan rate_limited origin must fail-closed on startup: got=%+v found=%v err=%v", orpRec, found, err)
	}
	if orpSess, found, err := st2.GetTelegramSessionReceipt(ctx, botA, "sess_orphan_rl_only"); err != nil || !found || orpSess.State != TelegramSessionStateRestartInvalidated || orpSess.Revision != 2 {
		t.Fatalf("orphan rate_limited session must fail-closed on startup: got=%+v found=%v err=%v", orpSess, found, err)
	}
	if claimed, existing, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash: botA, OriginKeyHash: origOrphanSessRL, OwnerID: owner, ScopeHash: scopeOrphanSessRL,
		SessionID: "sess_orphan_rl_reclaim_blocked", State: TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending, CreatedAt: tRestart1, UpdatedAt: tRestart1,
	}, TelegramSessionReceipt{
		BotKeyHash: botA, SessionID: "sess_orphan_rl_reclaim_blocked", OwnerID: owner, ScopeHash: scopeOrphanSessRL,
		Revision: 1, State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: tRestart1, UpdatedAt: tRestart1,
	}, nil); err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated || existing.SessionID != "sess_orphan_rl_only" {
		t.Fatalf("orphan rate_limited session must NOT leak into reclaimable: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	// Verify botB rev-1 rate_limited row stayed completely untouched.
	if botBRec, found, err := st2.GetTelegramOriginReceipt(ctx, botB, origBotBRL); err != nil || !found || botBRec.DeliveryStatus != TelegramDeliveryRateLimited || !botBRec.RetryNotBefore.Equal(futureDeadline1) {
		t.Fatalf("botB rate_limited origin was altered by botA startup invalidation: %+v found=%v err=%v", botBRec, found, err)
	}

	// 5. Process 2 reclaims origWait while cur.RetryNotBefore > now (12-way concurrent race):
	// strictly 1 winner claims AND atomically writes delivery_status='rate_limited' + retry_not_before=futureDeadline2!
	var p2WinSess string
	tReclaimP2 := tRestart1.Add(100 * time.Millisecond)
	{
		const racers = 12
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		type resT struct {
			claimed  bool
			existing TelegramOriginReceipt
			sessID   string
			err      error
		}
		res := make([]resT, racers)
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sid := "sess_940_p2_" + strconv.Itoa(idx)
				<-startCh
				c, ex, rErr := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
					BotKeyHash:     botA,
					OriginKeyHash:  origWait,
					OwnerID:        owner,
					ScopeHash:      scopeWait,
					SessionID:      sid,
					State:          TelegramSessionStateSelecting,
					DeliveryStatus: TelegramDeliveryPending,
					ExpiresAt:      tReclaimP2.Add(10 * time.Minute),
					CreatedAt:      tReclaimP2,
					UpdatedAt:      tReclaimP2,
				}, TelegramSessionReceipt{
					BotKeyHash:     botA,
					SessionID:      sid,
					OwnerID:        owner,
					ScopeHash:      scopeWait,
					Revision:       1,
					State:          TelegramSessionStateSelecting,
					DeliveryStatus: TelegramDeliveryPending,
					ExpiresAt:      tReclaimP2.Add(10 * time.Minute),
					CreatedAt:      tReclaimP2,
					UpdatedAt:      tReclaimP2,
				}, nil)
				res[idx] = resT{claimed: c, existing: ex, sessID: sid, err: rErr}
			}(i)
		}
		close(startCh)
		wg.Wait()

		winners := 0
		for i, r := range res {
			if r.err != nil {
				t.Fatalf("Process 2 reclaim race[%d] err: %v", i, r.err)
			}
			if r.claimed {
				winners++
				p2WinSess = r.sessID
				if r.existing.SessionID != "sess_940_p1" || r.existing.DeliveryStatus != TelegramDeliveryFailed || !r.existing.RetryNotBefore.Equal(futureDeadline2) {
					t.Fatalf("Process 2 reclaim winner prior receipt mismatch: %+v", r.existing)
				}
			}
		}
		if winners != 1 {
			t.Fatalf("Process 2 reclaim winners = %d, want strictly 1", winners)
		}
		for i, r := range res {
			if !r.claimed && (r.existing.SessionID != p2WinSess || r.existing.DeliveryStatus != TelegramDeliveryRateLimited || !r.existing.RetryNotBefore.Equal(futureDeadline2)) {
				t.Fatalf("Process 2 reclaim loser[%d] saw unexpected state: %+v (want sess=%s rate_limited retry=%v)", i, r.existing, p2WinSess, futureDeadline2)
			}
		}
	}
	// Verify Process 2 stored row in BOTH tables is rate_limited with futureDeadline2 and old sess_940_p1 was cleaned up!
	if oP2, found, err := st2.GetTelegramOriginReceipt(ctx, botA, origWait); err != nil || !found || oP2.SessionID != p2WinSess || oP2.DeliveryStatus != TelegramDeliveryRateLimited || !oP2.RetryNotBefore.Equal(futureDeadline2) {
		t.Fatalf("Process 2 reclaimed origin must be rate_limited with preserved deadline: %+v found=%v err=%v", oP2, found, err)
	}
	if sP2, found, err := st2.GetTelegramSessionReceipt(ctx, botA, p2WinSess); err != nil || !found || sP2.Revision != 1 || sP2.DeliveryStatus != TelegramDeliveryRateLimited {
		t.Fatalf("Process 2 reclaimed session must be rev-1 rate_limited: %+v found=%v err=%v", sP2, found, err)
	}
	if _, oldFound, err := st2.GetTelegramSessionReceipt(ctx, botA, "sess_940_p1"); err != nil || oldFound {
		t.Fatalf("Process 2 did not clean up replaced sess_940_p1: found=%v err=%v", oldFound, err)
	}
	if tot, conf, lk, err := st2.CountTelegramSessionsByScope(ctx, botA, scopeWait); err != nil || tot != 1 || conf != 0 || lk != 0 {
		t.Fatalf("scopeWait counts after Process 2 reclaim = (%d,%d,%d,err=%v), want (1,0,0,nil)", tot, conf, lk, err)
	}

	// Reclaiming a same-sessionID failed row with future deadline also writes rate_limited + cur.RetryNotBefore!
	claimedSame, existingSame, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash:     botA,
		OriginKeyHash:  origAwaitRL,
		OwnerID:        owner,
		ScopeHash:      scopeFor("await_rl"),
		SessionID:      "sess_await_rl",
		State:          TelegramSessionStateAwaitingConfirm,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tReclaimP2,
		UpdatedAt:      tReclaimP2,
	}, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_await_rl",
		OwnerID:        owner,
		ScopeHash:      scopeFor("await_rl"),
		Revision:       1,
		State:          TelegramSessionStateAwaitingConfirm,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tReclaimP2,
		UpdatedAt:      tReclaimP2,
	}, nil)
	if err != nil || !claimedSame || !existingSame.RetryNotBefore.Equal(futureDeadline1) {
		t.Fatalf("same-sessionID future reclaim failed: claimed=%v existing=%+v err=%v", claimedSame, existingSame, err)
	}
	if oSame, _, _ := st2.GetTelegramOriginReceipt(ctx, botA, origAwaitRL); oSame.DeliveryStatus != TelegramDeliveryRateLimited || !oSame.RetryNotBefore.Equal(futureDeadline1) {
		t.Fatalf("same-sessionID future reclaim origin not rate_limited: %+v", oSame)
	}
	if sSame, _, _ := st2.GetTelegramSessionReceipt(ctx, botA, "sess_await_rl"); sSame.DeliveryStatus != TelegramDeliveryRateLimited {
		t.Fatalf("same-sessionID future reclaim session not rate_limited: %+v", sSame)
	}

	// Reclaiming an elapsed-deadline (<= now) rev-1 failed row writes pending + retry_not_before=0.
	claimedPast, existingPast, err := st2.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash:     botA,
		OriginKeyHash:  origPastFail,
		OwnerID:        owner,
		ScopeHash:      scopeFor("past_fail"),
		SessionID:      "sess_past_reclaimed",
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tReclaimP2,
		UpdatedAt:      tReclaimP2,
	}, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_past_reclaimed",
		OwnerID:        owner,
		ScopeHash:      scopeFor("past_fail"),
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tReclaimP2,
		UpdatedAt:      tReclaimP2,
	}, nil)
	if err != nil || !claimedPast || !existingPast.RetryNotBefore.Equal(pastDeadline) {
		t.Fatalf("elapsed-deadline reclaim failed: claimed=%v existing=%+v err=%v", claimedPast, existingPast, err)
	}
	if oPast, _, _ := st2.GetTelegramOriginReceipt(ctx, botA, origPastFail); oPast.DeliveryStatus != TelegramDeliveryPending || !oPast.RetryNotBefore.IsZero() {
		t.Fatalf("elapsed-deadline reclaim should write pending + retry=0: %+v", oPast)
	}
	if sPast, _, _ := st2.GetTelegramSessionReceipt(ctx, botA, "sess_past_reclaimed"); sPast.DeliveryStatus != TelegramDeliveryPending {
		t.Fatalf("elapsed-deadline reclaim session should be pending: %+v", sPast)
	}

	// 6. Simulate Crash 2 (DOUBLE CRASH during Process 2's remaining wait — no Shutdown!)
	// Reopen as Process 3 and verify origWait STILL survives with the exact same futureDeadline2!
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	st3, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen as Process 3 after double crash: %v", err)
	}

	tRestart2 := tReclaimP2.Add(200 * time.Millisecond)
	// Only sess_past_reclaimed (pending) should be invalidated (affected == 1);
	// p2WinSess (rate_limited), sess_await_rl (rate_limited), sess_conf_rl (failed), sess_abort_rl (failed) all survive!
	affP3, err := st3.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tRestart2)
	if err != nil || affP3 != 1 {
		t.Fatalf("Process 3 startup invalidation after double crash = %d (err=%v), want 1", affP3, err)
	}
	if oP3Pre, found, err := st3.GetTelegramOriginReceipt(ctx, botA, origWait); err != nil || !found || oP3Pre.State != TelegramSessionStateSelecting || oP3Pre.DeliveryStatus != TelegramDeliveryFailed || !oP3Pre.RetryNotBefore.Equal(futureDeadline2) {
		t.Fatalf("double-crash recovery lost origWait deadline: %+v found=%v err=%v", oP3Pre, found, err)
	}

	// Process 3 reclaims origWait -> again written as rate_limited + futureDeadline2.
	tReclaimP3 := tRestart2.Add(50 * time.Millisecond)
	claimedP3, existingP3, err := st3.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash:     botA,
		OriginKeyHash:  origWait,
		OwnerID:        owner,
		ScopeHash:      scopeWait,
		SessionID:      "sess_940_p3",
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		ExpiresAt:      tReclaimP3.Add(10 * time.Minute),
		CreatedAt:      tReclaimP3,
		UpdatedAt:      tReclaimP3,
	}, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_940_p3",
		OwnerID:        owner,
		ScopeHash:      scopeWait,
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		ExpiresAt:      tReclaimP3.Add(10 * time.Minute),
		CreatedAt:      tReclaimP3,
		UpdatedAt:      tReclaimP3,
	}, nil)
	if err != nil || !claimedP3 || existingP3.SessionID != p2WinSess || !existingP3.RetryNotBefore.Equal(futureDeadline2) {
		t.Fatalf("Process 3 reclaim mismatch: claimed=%v existing=%+v err=%v", claimedP3, existingP3, err)
	}

	// 7. TransitionTelegramOriginToInFlight: benign-race false checks, owner-isolated concurrency,
	// idempotent pending -> pending normalization (eliminating T±0.5ms reclaim boundary race), and failed -> pending.
	tInFlight := tReclaimP3.Add(100 * time.Millisecond)
	// Wrong sessionID, missing origin, invalidated origin, sent, unknown, suppressed, rev>1 -> all return (false, nil)!
	if ok, err := st3.TransitionTelegramOriginToInFlight(ctx, botA, origWait, "sess_wrong_owner", tInFlight); err != nil || ok {
		t.Fatalf("wrong owner TransitionTelegramOriginToInFlight = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := st3.TransitionTelegramOriginToInFlight(ctx, botA, originFor("no_such_origin"), "sess_940_p3", tInFlight); err != nil || ok {
		t.Fatalf("missing origin TransitionTelegramOriginToInFlight = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := st3.TransitionTelegramOriginToInFlight(ctx, botA, origMidHTTP, "sess_mid_http_pending", tInFlight); err != nil || ok {
		t.Fatalf("invalidated origin TransitionTelegramOriginToInFlight = (%v, %v), want (false, nil)", ok, err)
	}
	// Seed active sent, unknown, suppressed, and rev>1 pairs on st3 to verify TransitionTelegramOriginToInFlight refuses all of them!
	for _, tc := range []struct {
		tag   string
		deliv string
		rev   int64
	}{
		{"if_reject_sent", TelegramDeliverySent, 1},
		{"if_reject_unk", TelegramDeliveryUnknown, 1},
		{"if_reject_supp", TelegramDeliverySuppressed, 1},
		{"if_reject_rev2", TelegramDeliveryRateLimited, 2},
	} {
		oKey := originFor(tc.tag)
		sID := "sess_" + tc.tag
		claimPair(st3, botA, oKey, scopeFor(tc.tag), sID, TelegramSessionStateSelecting, "", tc.deliv, tc.rev, futureDeadline1, tReclaimP3)
		if ok, err := st3.TransitionTelegramOriginToInFlight(ctx, botA, oKey, sID, tInFlight); err != nil || ok {
			t.Fatalf("TransitionTelegramOriginToInFlight(%s) = (%v, %v), want (false, nil)", tc.tag, ok, err)
		}
		if oStill, _, _ := st3.GetTelegramOriginReceipt(ctx, botA, oKey); oStill.DeliveryStatus != tc.deliv || !oStill.RetryNotBefore.Equal(futureDeadline1) {
			t.Fatalf("rejected TransitionTelegramOriginToInFlight(%s) mutated origin: %+v", tc.tag, oStill)
		}
	}
	// origWait must still be rate_limited with futureDeadline2 untouched.
	if oCheck, _, _ := st3.GetTelegramOriginReceipt(ctx, botA, origWait); oCheck.DeliveryStatus != TelegramDeliveryRateLimited || !oCheck.RetryNotBefore.Equal(futureDeadline2) {
		t.Fatalf("benign TransitionTelegramOriginToInFlight failures mutated origWait: %+v", oCheck)
	}

	// Concurrent 12-way TransitionTelegramOriginToInFlight race: 1 owning sessionID + 11 wrong sessionIDs.
	// Strictly ONLY the owning sessionID returns (true, nil); all 11 wrong owners return (false, nil).
	{
		const racers = 12
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		type resT struct {
			ok    bool
			owner bool
			err   error
		}
		res := make([]resT, racers)
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sid := "sess_wrong_" + strconv.Itoa(idx)
				isOwner := idx == 5
				if isOwner {
					sid = "sess_940_p3"
				}
				<-startCh
				ok, rErr := st3.TransitionTelegramOriginToInFlight(ctx, botA, origWait, sid, tInFlight)
				res[idx] = resT{ok: ok, owner: isOwner, err: rErr}
			}(i)
		}
		close(startCh)
		wg.Wait()
		for i, r := range res {
			if r.err != nil {
				t.Fatalf("TransitionTelegramOriginToInFlight race[%d] err: %v", i, r.err)
			}
			if r.owner && !r.ok {
				t.Fatalf("owning session TransitionTelegramOriginToInFlight failed: %+v", r)
			}
			if !r.owner && r.ok {
				t.Fatalf("wrong-owner TransitionTelegramOriginToInFlight[%d] unexpectedly succeeded", i)
			}
		}
	}
	if oInF, found, err := st3.GetTelegramOriginReceipt(ctx, botA, origWait); err != nil || !found || oInF.DeliveryStatus != TelegramDeliveryPending || !oInF.RetryNotBefore.IsZero() || !oInF.UpdatedAt.Equal(tInFlight) {
		t.Fatalf("origWait after TransitionTelegramOriginToInFlight mismatch: %+v found=%v err=%v", oInF, found, err)
	}
	if sInF, found, err := st3.GetTelegramSessionReceipt(ctx, botA, "sess_940_p3"); err != nil || !found || sInF.DeliveryStatus != TelegramDeliveryPending || sInF.Revision != 1 || !sInF.UpdatedAt.Equal(tInFlight) {
		t.Fatalf("sess_940_p3 after TransitionTelegramOriginToInFlight mismatch: %+v found=%v err=%v", sInF, found, err)
	}
	// Idempotent pending -> pending for the exact same owning sessionID returns (true, nil) and keeps
	// delivery_status='pending', retry_not_before=0 (eliminating any T±0.5ms reclaim boundary race),
	// while a wrong sessionID still returns (false, nil)!
	tInFlight2 := tInFlight.Add(50 * time.Millisecond)
	if ok, err := st3.TransitionTelegramOriginToInFlight(ctx, botA, origWait, "sess_940_p3", tInFlight2); err != nil || !ok {
		t.Fatalf("idempotent pending -> pending TransitionTelegramOriginToInFlight = (%v, %v), want (true, nil)", ok, err)
	}
	if oInF2, _, _ := st3.GetTelegramOriginReceipt(ctx, botA, origWait); oInF2.DeliveryStatus != TelegramDeliveryPending || !oInF2.RetryNotBefore.IsZero() || !oInF2.UpdatedAt.Equal(tInFlight2) {
		t.Fatalf("origWait after idempotent pending -> pending mismatch: %+v", oInF2)
	}
	if ok, err := st3.TransitionTelegramOriginToInFlight(ctx, botA, origWait, "sess_wrong_on_pending", tInFlight2); err != nil || ok {
		t.Fatalf("wrong owner on pending TransitionTelegramOriginToInFlight = (%v, %v), want (false, nil)", ok, err)
	}

	// Verify TransitionTelegramOriginToInFlight also transitions rev-1 active failed -> pending (retry_not_before=0).
	if ok, err := st3.TransitionTelegramOriginToInFlight(ctx, botA, origConfRL, "sess_conf_rl", tInFlight); err != nil || !ok {
		t.Fatalf("TransitionTelegramOriginToInFlight(failed -> pending) = (%v, %v), want (true, nil)", ok, err)
	}
	if oConfInF, _, _ := st3.GetTelegramOriginReceipt(ctx, botA, origConfRL); oConfInF.DeliveryStatus != TelegramDeliveryPending || !oConfInF.RetryNotBefore.IsZero() {
		t.Fatalf("origConfRL after failed -> pending mismatch: %+v", oConfInF)
	}

	// 8. Simulate Crash 3 (mid-HTTP crash AFTER TransitionTelegramOriginToInFlight set pending!):
	// Process 4 MUST fail-closed (restart_invalidated, NOT reclaimable, 0 blind resends!).
	scanRaw("while-open-before-crash-3")
	if err := st3.Close(); err != nil {
		t.Fatal(err)
	}
	st4, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen as Process 4 after mid-HTTP crash: %v", err)
	}
	defer func() { _ = st4.Close() }()

	// Invalidated in Process 4 (6 total): sess_940_p3 (pending), sess_conf_rl (pending),
	// plus the 4 seeded TransitionTelegramOriginToInFlight reject cases (sent, unk, supp, rev2 rl).
	affP4, err := st4.InvalidateActiveTelegramSessionsOnStartup(ctx, botA, tInFlight.Add(200*time.Millisecond))
	if err != nil || affP4 != 6 {
		t.Fatalf("Process 4 startup invalidation after mid-HTTP crash = %d (err=%v), want 6", affP4, err)
	}
	if oFailClosed, found, err := st4.GetTelegramOriginReceipt(ctx, botA, origWait); err != nil || !found || oFailClosed.State != TelegramSessionStateRestartInvalidated || !oFailClosed.RetryNotBefore.IsZero() {
		t.Fatalf("mid-HTTP crash must fail-closed to restart_invalidated: %+v found=%v err=%v", oFailClosed, found, err)
	}
	if claimed, existing, err := st4.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash:     botA,
		OriginKeyHash:  origWait,
		OwnerID:        owner,
		ScopeHash:      scopeWait,
		SessionID:      "sess_940_p4_blocked",
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tInFlight.Add(time.Second),
		UpdatedAt:      tInFlight.Add(time.Second),
	}, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_940_p4_blocked",
		OwnerID:        owner,
		ScopeHash:      scopeWait,
		Revision:       1,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryPending,
		CreatedAt:      tInFlight.Add(time.Second),
		UpdatedAt:      tInFlight.Add(time.Second),
	}, nil); err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated {
		t.Fatalf("mid-HTTP crash origin must NOT be reclaimed: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	scanRaw("while-open-final")
	if err := st4.Close(); err != nil {
		t.Fatal(err)
	}
	scanRaw("after-final-close")
}

func TestTelegramSendBackoffsCRUDPruneAndZeroLeak(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_r06a2", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	_, dk := mustRandomKeyB64(t, 32)
	_, ik := mustRandomKeyB64(t, 32)
	kr, err := NewCryptoKeyRing(dk, ik)
	if err != nil {
		t.Fatal(err)
	}

	const (
		canaryBotToken  = "900000005:CANARY_R06A2_BOT_TOKEN_PLAIN"
		canaryUID       = "9007199254740996"
		canaryChatID    = "-100900719925481"
		canaryPlainText = "/version CANARY_R06A2_PLAIN_REPLY_SECRET"
		canarySubURL    = "https://sub.example.invalid/r06a2?secret=CANARY_R06A2_URL"
	)

	botA := kr.IndexHMAC("tg:bot", canaryBotToken)
	botB := kr.IndexHMAC("tg:bot", "other-r06a2-bot")
	botC := kr.IndexHMAC("tg:bot", "cap-r06a2-bot")
	orig1 := kr.IndexHMAC("tg:origin", botA, canaryChatID, canaryUID, canaryPlainText, "1001")
	orig2 := kr.IndexHMAC("tg:origin", botA, canaryChatID, canaryUID, canarySubURL, "1002")

	t0 := time.Date(2026, 12, 13, 4, 0, 0, 0, time.UTC)
	d3s := t0.Add(3 * time.Second)
	d5s := t0.Add(5 * time.Second)
	d2s := t0.Add(2 * time.Second)
	d9s := t0.Add(9 * time.Second)

	// 1. Input validation on Get / Upsert / Delete.
	if _, _, err := st.GetTelegramSendBackoff(ctx, "/bot/"+canaryBotToken, orig1); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Get bad bot, got %v", err)
	}
	if _, _, err := st.GetTelegramSendBackoff(ctx, botA, canaryPlainText); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Get bad origin, got %v", err)
	}
	if err := st.UpsertTelegramSendBackoff(ctx, "/bot/"+canaryBotToken, orig1, d3s, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Upsert bad bot, got %v", err)
	}
	if err := st.UpsertTelegramSendBackoff(ctx, botA, canarySubURL, d3s, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Upsert bad origin, got %v", err)
	}
	if err := st.UpsertTelegramSendBackoff(ctx, botA, orig1, time.Time{}, t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Upsert zero retry_not_before, got %v", err)
	}
	if err := st.UpsertTelegramSendBackoff(ctx, botA, orig1, time.UnixMilli(0).UTC(), t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Upsert epoch-0 retry_not_before, got %v", err)
	}
	if err := st.UpsertTelegramSendBackoff(ctx, botA, orig1, time.UnixMilli(-1).UTC(), t0); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Upsert negative retry_not_before, got %v", err)
	}
	if err := st.DeleteTelegramSendBackoff(ctx, "/bad/bot", orig1); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Delete bad bot, got %v", err)
	}
	if err := st.DeleteTelegramSendBackoff(ctx, botA, "bad origin"); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("expected ErrInvalidTelegramReceipt for Delete bad origin, got %v", err)
	}

	// 2. Absent lookup & no-op Delete.
	if until, found, err := st.GetTelegramSendBackoff(ctx, botA, orig1); err != nil || found || !until.IsZero() {
		t.Fatalf("absent backoff lookup = (%v, %v, %v), want (zero, false, nil)", until, found, err)
	}
	if err := st.DeleteTelegramSendBackoff(ctx, botA, orig1); err != nil {
		t.Fatalf("delete absent backoff returned err: %v", err)
	}

	// 3. Upsert + monotonic MAX(existing, excluded) + bot/origin isolation.
	if err := st.UpsertTelegramSendBackoff(ctx, botA, orig1, d5s, t0); err != nil {
		t.Fatalf("UpsertTelegramSendBackoff(orig1, 5s): %v", err)
	}
	// Shorter deadline must NOT shrink an existing backoff window!
	if err := st.UpsertTelegramSendBackoff(ctx, botA, orig1, d2s, t0.Add(time.Second)); err != nil {
		t.Fatalf("UpsertTelegramSendBackoff(orig1, 2s): %v", err)
	}
	if until, found, err := st.GetTelegramSendBackoff(ctx, botA, orig1); err != nil || !found || !until.Equal(d5s) {
		t.Fatalf("backoff should retain MAX(5s, 2s)=5s: got=(%v, %v, %v)", until, found, err)
	}
	// Longer deadline advances cleanly.
	if err := st.UpsertTelegramSendBackoff(ctx, botA, orig1, d9s, t0.Add(2*time.Second)); err != nil {
		t.Fatalf("UpsertTelegramSendBackoff(orig1, 9s): %v", err)
	}
	if until, found, err := st.GetTelegramSendBackoff(ctx, botA, orig1); err != nil || !found || !until.Equal(d9s) {
		t.Fatalf("backoff should advance to 9s: got=(%v, %v, %v)", until, found, err)
	}
	// Separate origin and separate bot are isolated.
	if err := st.UpsertTelegramSendBackoff(ctx, botA, orig2, d3s, t0); err != nil {
		t.Fatalf("UpsertTelegramSendBackoff(botA, orig2): %v", err)
	}
	if err := st.UpsertTelegramSendBackoff(ctx, botB, orig1, d2s, t0); err != nil {
		t.Fatalf("UpsertTelegramSendBackoff(botB, orig1): %v", err)
	}

	// 4. Persistence across Close + Open restart + Delete isolation.
	forbidden := [][]byte{
		[]byte(canaryBotToken),
		[]byte("CANARY_R06A2_BOT_TOKEN_PLAIN"),
		[]byte(canaryUID),
		[]byte(canaryChatID),
		[]byte(canaryPlainText),
		[]byte("CANARY_R06A2_PLAIN_REPLY_SECRET"),
		[]byte(canarySubURL),
		[]byte("CANARY_R06A2_URL"),
	}
	scanRaw := func(stage string) {
		t.Helper()
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				continue
			}
			for _, marker := range forbidden {
				if bytes.Contains(raw, marker) {
					t.Fatalf("[%s] file %s leaked forbidden plaintext marker %q", stage, filepath.Base(p), string(marker))
				}
			}
		}
	}
	scanRaw("while-open-before-restart")

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GetTelegramSendBackoff(ctx, botA, orig1); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed on GetTelegramSendBackoff, got %v", err)
	}
	if err := st.UpsertTelegramSendBackoff(ctx, botA, orig1, d9s, t0); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed on UpsertTelegramSendBackoff, got %v", err)
	}
	if err := st.DeleteTelegramSendBackoff(ctx, botA, orig1); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("expected ErrStoreClosed on DeleteTelegramSendBackoff, got %v", err)
	}
	scanRaw("after-first-close")

	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = st2.Close() }()

	if until, found, err := st2.GetTelegramSendBackoff(ctx, botA, orig1); err != nil || !found || !until.Equal(d9s) {
		t.Fatalf("persisted (botA, orig1) backoff mismatch: (%v, %v, %v)", until, found, err)
	}
	if until, found, err := st2.GetTelegramSendBackoff(ctx, botA, orig2); err != nil || !found || !until.Equal(d3s) {
		t.Fatalf("persisted (botA, orig2) backoff mismatch: (%v, %v, %v)", until, found, err)
	}
	if until, found, err := st2.GetTelegramSendBackoff(ctx, botB, orig1); err != nil || !found || !until.Equal(d2s) {
		t.Fatalf("persisted (botB, orig1) backoff mismatch: (%v, %v, %v)", until, found, err)
	}

	if err := st2.DeleteTelegramSendBackoff(ctx, botA, orig1); err != nil {
		t.Fatalf("DeleteTelegramSendBackoff(botA, orig1): %v", err)
	}
	if _, found, err := st2.GetTelegramSendBackoff(ctx, botA, orig1); err != nil || found {
		t.Fatalf("deleted (botA, orig1) still present: found=%v err=%v", found, err)
	}
	if _, found, err := st2.GetTelegramSendBackoff(ctx, botA, orig2); err != nil || !found {
		t.Fatalf("deleting orig1 disturbed orig2: found=%v err=%v", found, err)
	}
	if _, found, err := st2.GetTelegramSendBackoff(ctx, botB, orig1); err != nil || !found {
		t.Fatalf("deleting botA orig1 disturbed botB orig1: found=%v err=%v", found, err)
	}

	// 5. Bounded pruning of expired telegram_send_backoffs via PruneExpiredTelegramReceipts.
	cutoff := t0.Add(10 * time.Minute)
	oldBase := cutoff.Add(-5 * time.Minute)
	// Seed 2 old terminal updates, 2 old callbacks, 5 expired backoffs (< cutoff),
	// 1 exact-boundary backoff (== cutoff), and 1 future backoff (> cutoff) for botA.
	// Note: orig2 (d3s < cutoff) is already present -> 6 expired backoffs total for botA!
	for i := int64(1); i <= 2; i++ {
		if _, err := st2.UpsertTelegramUpdateReceiptOutcome(ctx, TelegramUpdateReceipt{
			BotKeyHash: botA, UpdateID: i, UpdateKind: "message", Outcome: TelegramUpdateOutcomeCompleted, CreatedAt: oldBase,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st2.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
			BotKeyHash: botA, CallbackIDHash: "cb_bo_" + strconv.FormatInt(i, 10), Outcome: "ok", CreatedAt: oldBase,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		if err := st2.UpsertTelegramSendBackoff(ctx, botA, "orig_exp_"+strconv.Itoa(i), oldBase.Add(time.Duration(i)*time.Second), oldBase); err != nil {
			t.Fatal(err)
		}
	}
	if err := st2.UpsertTelegramSendBackoff(ctx, botA, "orig_exact_cutoff", cutoff, oldBase); err != nil {
		t.Fatal(err)
	}
	if err := st2.UpsertTelegramSendBackoff(ctx, botA, "orig_future", cutoff.Add(time.Minute), oldBase); err != nil {
		t.Fatal(err)
	}
	// Total eligible for botA = 2 updates + 2 callbacks + 6 expired backoffs (orig2 + orig_exp_0..4) = 10 rows.
	// With maxRows = 3: rounds should delete 3 -> 3 -> 3 -> 1 -> 0 strictly within budget!
	wantRounds := []int64{3, 3, 3, 1, 0}
	for idx, want := range wantRounds {
		got, err := st2.PruneExpiredTelegramReceipts(ctx, botA, cutoff, 3)
		if err != nil || got != want {
			t.Fatalf("bounded prune round %d = %d (err=%v), want %d", idx+1, got, err, want)
		}
	}
	// Verify all expired botA backoffs are gone while exact-cutoff, future, and botB backoffs survive!
	if _, found, err := st2.GetTelegramSendBackoff(ctx, botA, orig2); err != nil || found {
		t.Fatalf("expired orig2 backoff should be pruned (found=%v err=%v)", found, err)
	}
	for i := 0; i < 5; i++ {
		if _, found, err := st2.GetTelegramSendBackoff(ctx, botA, "orig_exp_"+strconv.Itoa(i)); err != nil || found {
			t.Fatalf("expired orig_exp_%d should be pruned (found=%v err=%v)", i, found, err)
		}
	}
	if until, found, err := st2.GetTelegramSendBackoff(ctx, botA, "orig_exact_cutoff"); err != nil || !found || !until.Equal(cutoff) {
		t.Fatalf("exact-cutoff backoff should survive pruning: (%v, %v, %v)", until, found, err)
	}
	if until, found, err := st2.GetTelegramSendBackoff(ctx, botA, "orig_future"); err != nil || !found || !until.Equal(cutoff.Add(time.Minute)) {
		t.Fatalf("future backoff should survive pruning: (%v, %v, %v)", until, found, err)
	}
	if until, found, err := st2.GetTelegramSendBackoff(ctx, botB, orig1); err != nil || !found || !until.Equal(d2s) {
		t.Fatalf("botB expired backoff should NOT be touched when pruning botA: (%v, %v, %v)", until, found, err)
	}

	// Verify 500-row hard cap applies to telegram_send_backoffs pruning as well.
	tx, err := st2.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldMs := oldBase.UTC().UnixMilli()
	for i := 0; i < 515; i++ {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_send_backoffs(bot_key_hash, origin_key_hash, retry_not_before, updated_at) VALUES(?, ?, ?, ?)`,
			botC, "orig_cap_"+strconv.Itoa(i), oldMs+int64(i), oldMs,
		); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if nCap, err := st2.PruneExpiredTelegramReceipts(ctx, botC, cutoff, 5000); err != nil || nCap != 500 {
		t.Fatalf("capped send backoff prune = %d (err=%v), want 500", nCap, err)
	}
	if nRest, err := st2.PruneExpiredTelegramReceipts(ctx, botC, cutoff, 0); err != nil || nRest != 15 {
		t.Fatalf("remaining send backoff prune = %d (err=%v), want 15", nRest, err)
	}

	scanRaw("while-open-final")
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	scanRaw("after-final-close")
}

func TestTelegramUnifiedOriginSendBackoffR06A3(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_r06a3", "koigo.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	_, dk := mustRandomKeyB64(t, 32)
	_, ik := mustRandomKeyB64(t, 32)
	kr, err := NewCryptoKeyRing(dk, ik)
	if err != nil {
		t.Fatal(err)
	}

	const (
		canaryBotToken = "900000006:CANARY_R06A3_BOT_TOKEN_UNIFIED"
		canaryUID      = "9007199254740997"
		canaryChatID   = "-100900719925482"
		canarySubURL   = "https://sub.example.invalid/r06a3?secret=CANARY_R06A3_URL"
		canaryText     = "/test CANARY_R06A3_RAW_COMMAND_TEXT"
	)

	botA := kr.IndexHMAC("tg:bot", canaryBotToken)
	botB := kr.IndexHMAC("tg:bot", "other-r06a3-bot")
	owner := "tg:id_r06a3_owner"
	originFor := func(tag string) string {
		return kr.IndexHMAC("tg:origin", botA, canaryChatID, canaryUID, canarySubURL, canaryText, tag)
	}
	scopeFor := func(tag string) string {
		return kr.IndexHMAC("tg:scope", botA, canaryChatID, canaryUID, tag)
	}

	claimPair := func(target *Store, bot, origKey, sc, sessID, state, lk, deliv string, rev int64, retryUntil, ts time.Time) {
		t.Helper()
		claimed, _, cErr := target.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
			BotKeyHash:     bot,
			OriginKeyHash:  origKey,
			OwnerID:        owner,
			ScopeHash:      sc,
			SessionID:      sessID,
			State:          state,
			LogicalKeyHash: lk,
			DeliveryStatus: deliv,
			RetryNotBefore: retryUntil,
			ExpiresAt:      ts.Add(10 * time.Minute),
			CreatedAt:      ts,
			UpdatedAt:      ts,
		}, TelegramSessionReceipt{
			BotKeyHash:     bot,
			SessionID:      sessID,
			OwnerID:        owner,
			ScopeHash:      sc,
			Revision:       rev,
			State:          state,
			LogicalKeyHash: lk,
			DeliveryStatus: deliv,
			ExpiresAt:      ts.Add(10 * time.Minute),
			CreatedAt:      ts,
			UpdatedAt:      ts,
		}, nil)
		if cErr != nil || !claimed {
			t.Fatalf("seed claim %s/%s failed: claimed=%v err=%v", origKey, sessID, claimed, cErr)
		}
	}

	countRows := func(target *Store, table, bot string) int {
		t.Helper()
		var n int
		if qErr := target.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE bot_key_hash = ?", bot).Scan(&n); qErr != nil {
			t.Fatalf("count %s: %v", table, qErr)
		}
		return n
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	d2s := now.Add(2 * time.Second)
	d5s := now.Add(5 * time.Second)
	d8s := now.Add(8 * time.Second)
	d12s := now.Add(12 * time.Second)
	dPast := now.Add(-5 * time.Second)

	// 1. Input validation on GetEffectiveTelegramSendBackoff and ClearTelegramOriginSendBackoff.
	if _, _, err := st.GetEffectiveTelegramSendBackoff(ctx, "/bot/"+canaryBotToken, originFor("val")); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("GetEffective bad bot = %v, want ErrInvalidTelegramReceipt", err)
	}
	if _, _, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, canarySubURL); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("GetEffective bad origin = %v, want ErrInvalidTelegramReceipt", err)
	}
	if err := st.ClearTelegramOriginSendBackoff(ctx, "/bot/"+canaryBotToken, originFor("val"), now); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("ClearOrigin bad bot = %v, want ErrInvalidTelegramReceipt", err)
	}
	if err := st.ClearTelegramOriginSendBackoff(ctx, botA, canaryText, now); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("ClearOrigin bad origin = %v, want ErrInvalidTelegramReceipt", err)
	}

	// 2. GetEffectiveTelegramSendBackoff: absent, single-table, MAX across both tables, and ineligible filtering.
	origEmpty := originFor("empty")
	if until, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, origEmpty); err != nil || found || !until.IsZero() {
		t.Fatalf("empty GetEffective = (%v, %v, %v), want (zero, false, nil)", until, found, err)
	}
	if countRows(st, "telegram_origin_receipts", botA) != 0 || countRows(st, "telegram_session_receipts", botA) != 0 || countRows(st, "telegram_send_backoffs", botA) != 0 {
		t.Fatalf("GetEffective mutated tables on empty lookup")
	}

	// Only telegram_send_backoffs.
	origBackoffOnly := originFor("backoff_only")
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origBackoffOnly, d5s, now); err != nil {
		t.Fatal(err)
	}
	if until, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, origBackoffOnly); err != nil || !found || !until.Equal(d5s) {
		t.Fatalf("backoff-only GetEffective = (%v, %v, %v), want (%v, true, nil)", until, found, err, d5s)
	}
	// Bot isolation.
	if until, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botB, origBackoffOnly); err != nil || found || !until.IsZero() {
		t.Fatalf("botB leaked botA backoff: (%v, %v, %v)", until, found, err)
	}

	// Only telegram_origin_receipts: rev-1 active failed & rate_limited across all 3 active states.
	for _, tc := range []struct {
		tag   string
		state string
		deliv string
		until time.Time
	}{
		{"orig_only_sel_fail", TelegramSessionStateSelecting, TelegramDeliveryFailed, d5s},
		{"orig_only_await_rl", TelegramSessionStateAwaitingConfirm, TelegramDeliveryRateLimited, d8s},
		{"orig_only_conf_fail", TelegramSessionStateConfirming, TelegramDeliveryFailed, d2s},
	} {
		okKey := originFor(tc.tag)
		claimPair(st, botA, okKey, scopeFor(tc.tag), "sess_"+tc.tag, tc.state, "", tc.deliv, 1, tc.until, now)
		if got, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, okKey); err != nil || !found || !got.Equal(tc.until) {
			t.Fatalf("origin-only %s GetEffective = (%v, %v, %v), want (%v, true, nil)", tc.tag, got, found, err, tc.until)
		}
	}

	// Both tables present: backoff > origin AND origin > backoff.
	origBothBO := originFor("both_backoff_gt_origin")
	claimPair(st, botA, origBothBO, scopeFor("both_bo"), "sess_both_bo", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, d2s, now)
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origBothBO, d8s, now); err != nil {
		t.Fatal(err)
	}
	if got, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, origBothBO); err != nil || !found || !got.Equal(d8s) {
		t.Fatalf("both (backoff > origin) GetEffective = (%v, %v, %v), want %v", got, found, err, d8s)
	}

	origBothOG := originFor("both_origin_gt_backoff")
	claimPair(st, botA, origBothOG, scopeFor("both_og"), "sess_both_og", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, d8s, now)
	// Insert a shorter backoff directly via SQL to verify GetEffective still picks MAX (origin > backoff).
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO telegram_send_backoffs(bot_key_hash, origin_key_hash, retry_not_before, updated_at) VALUES(?, ?, ?, ?)`,
		botA, origBothOG, d2s.UnixMilli(), now.UnixMilli(),
	); err != nil {
		t.Fatal(err)
	}
	if got, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, origBothOG); err != nil || !found || !got.Equal(d8s) {
		t.Fatalf("both (origin > backoff) GetEffective = (%v, %v, %v), want %v", got, found, err, d8s)
	}

	// Ineligible origin rows MUST be ignored by GetEffectiveTelegramSendBackoff (even if retry_not_before > 0!).
	for _, tc := range []struct {
		tag   string
		state string
		deliv string
		rev   int64
	}{
		{"inelig_sent", TelegramSessionStateSelecting, TelegramDeliverySent, 1},
		{"inelig_pending", TelegramSessionStateSelecting, TelegramDeliveryPending, 1},
		{"inelig_unknown", TelegramSessionStateSelecting, TelegramDeliveryUnknown, 1},
		{"inelig_suppressed", TelegramSessionStateSelecting, TelegramDeliverySuppressed, 1},
		{"inelig_restart_inv", TelegramSessionStateRestartInvalidated, TelegramDeliveryFailed, 2},
		{"inelig_expired", TelegramSessionStateExpired, TelegramDeliveryFailed, 2},
		{"inelig_cancelled", TelegramSessionStateCancelled, TelegramDeliveryFailed, 2},
		{"inelig_confirmed", TelegramSessionStateConfirmedPreview, TelegramDeliverySent, 2},
		{"inelig_rev2_fail", TelegramSessionStateSelecting, TelegramDeliveryFailed, 2},
		{"inelig_rev2_rl", TelegramSessionStateSelecting, TelegramDeliveryRateLimited, 2},
	} {
		oKey := originFor(tc.tag)
		claimPair(st, botA, oKey, scopeFor(tc.tag), "sess_"+tc.tag, tc.state, "", tc.deliv, tc.rev, d8s, now)
		if got, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, oKey); err != nil || found || !got.IsZero() {
			t.Fatalf("ineligible %s leaked into GetEffective: (%v, %v, %v)", tc.tag, got, found, err)
		}
	}
	// Orphan origin (no session) and mismatched delivery_status (origin=failed, session=pending) MUST be ignored!
	origOrphan := originFor("inelig_orphan")
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO telegram_origin_receipts(
		     bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
		     logical_key_hash, delivery_status, retry_not_before, expires_at, created_at, updated_at
		 ) VALUES(?, ?, ?, ?, 'sess_no_row', 'selecting', '', 'failed', ?, ?, ?, ?)`,
		botA, origOrphan, owner, scopeFor("inelig_orphan"), d8s.UnixMilli(), now.Add(time.Hour).UnixMilli(), now.UnixMilli(), now.UnixMilli(),
	); err != nil {
		t.Fatal(err)
	}
	if got, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, origOrphan); err != nil || found || !got.IsZero() {
		t.Fatalf("orphan origin leaked into GetEffective: (%v, %v, %v)", got, found, err)
	}
	origMismatch := originFor("inelig_mismatch")
	claimPair(st, botA, origMismatch, scopeFor("inelig_mismatch"), "sess_inelig_mismatch", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, d8s, now)
	if _, err := st.db.ExecContext(ctx,
		`UPDATE telegram_session_receipts SET delivery_status = 'pending' WHERE bot_key_hash = ? AND session_id = 'sess_inelig_mismatch'`,
		botA,
	); err != nil {
		t.Fatal(err)
	}
	if got, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, origMismatch); err != nil || found || !got.IsZero() {
		t.Fatalf("mismatched session leaked into GetEffective: (%v, %v, %v)", got, found, err)
	}

	// 3. ClearTelegramOriginSendBackoff: deletes backoff, retires ONLY rev-1 active failed pairs,
	// NEVER creates origin/session rows for plain replies, NEVER touches protected states!
	tClear := now.Add(300 * time.Millisecond)
	origPlain := originFor("clear_plain_only")
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origPlain, d5s, now); err != nil {
		t.Fatal(err)
	}
	origBefore := countRows(st, "telegram_origin_receipts", botA)
	sessBefore := countRows(st, "telegram_session_receipts", botA)
	if err := st.ClearTelegramOriginSendBackoff(ctx, botA, origPlain, tClear); err != nil {
		t.Fatalf("ClearTelegramOriginSendBackoff(plain): %v", err)
	}
	if _, found, err := st.GetTelegramSendBackoff(ctx, botA, origPlain); err != nil || found {
		t.Fatalf("plain backoff was not deleted: found=%v err=%v", found, err)
	}
	if countRows(st, "telegram_origin_receipts", botA) != origBefore || countRows(st, "telegram_session_receipts", botA) != sessBefore {
		t.Fatalf("ClearTelegramOriginSendBackoff(plain) created unexpected origin/session rows")
	}

	// Direction 1 cleanup: retires rev-1 active failed pair (and deletes backoff) -> rev=2, expired, suppressed, retry=0!
	if err := st.ClearTelegramOriginSendBackoff(ctx, botA, origBothBO, tClear); err != nil {
		t.Fatalf("ClearTelegramOriginSendBackoff(origBothBO): %v", err)
	}
	if _, found, err := st.GetTelegramSendBackoff(ctx, botA, origBothBO); err != nil || found {
		t.Fatalf("origBothBO backoff still present: found=%v err=%v", found, err)
	}
	if _, found, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, origBothBO); err != nil || found {
		t.Fatalf("origBothBO effective backoff still present: found=%v err=%v", found, err)
	}
	gotOrigRetired, found, err := st.GetTelegramOriginReceipt(ctx, botA, origBothBO)
	if err != nil || !found || gotOrigRetired.State != TelegramSessionStateExpired || gotOrigRetired.DeliveryStatus != TelegramDeliverySuppressed || !gotOrigRetired.RetryNotBefore.IsZero() || !gotOrigRetired.UpdatedAt.Equal(tClear) {
		t.Fatalf("retired origin mismatch: %+v found=%v err=%v", gotOrigRetired, found, err)
	}
	gotSessRetired, found, err := st.GetTelegramSessionReceipt(ctx, botA, "sess_both_bo")
	if err != nil || !found || gotSessRetired.Revision != 2 || gotSessRetired.State != TelegramSessionStateExpired || gotSessRetired.DeliveryStatus != TelegramDeliverySuppressed || !gotSessRetired.UpdatedAt.Equal(tClear) {
		t.Fatalf("retired session mismatch: %+v found=%v err=%v", gotSessRetired, found, err)
	}
	// Retired origin MUST NOT be reclaimable!
	if claimed, existing, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash: botA, OriginKeyHash: origBothBO, OwnerID: owner, ScopeHash: scopeFor("both_bo"),
		SessionID: "sess_both_bo_resurrect", State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: tClear, UpdatedAt: tClear,
	}, TelegramSessionReceipt{
		BotKeyHash: botA, SessionID: "sess_both_bo_resurrect", OwnerID: owner, ScopeHash: scopeFor("both_bo"),
		Revision: 1, State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: tClear, UpdatedAt: tClear,
	}, nil); err != nil || claimed || existing.State != TelegramSessionStateExpired || existing.DeliveryStatus != TelegramDeliverySuppressed {
		t.Fatalf("retired origin must NOT be reclaimable: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}

	// Protected origin rows MUST NOT be modified by ClearTelegramOriginSendBackoff (sent, pending,
	// rate_limited, unknown, confirmed_preview, cancelled, expired, restart_invalidated, rev>1, orphan, mismatch).
	for _, tc := range []struct {
		origKey  string
		sessID   string
		wantStat string
		wantDel  string
		wantRev  int64
	}{
		{originFor("orig_only_await_rl"), "sess_orig_only_await_rl", TelegramSessionStateAwaitingConfirm, TelegramDeliveryRateLimited, 1},
		{originFor("inelig_sent"), "sess_inelig_sent", TelegramSessionStateSelecting, TelegramDeliverySent, 1},
		{originFor("inelig_pending"), "sess_inelig_pending", TelegramSessionStateSelecting, TelegramDeliveryPending, 1},
		{originFor("inelig_unknown"), "sess_inelig_unknown", TelegramSessionStateSelecting, TelegramDeliveryUnknown, 1},
		{originFor("inelig_confirmed"), "sess_inelig_confirmed", TelegramSessionStateConfirmedPreview, TelegramDeliverySent, 2},
		{originFor("inelig_cancelled"), "sess_inelig_cancelled", TelegramSessionStateCancelled, TelegramDeliveryFailed, 2},
		{originFor("inelig_restart_inv"), "sess_inelig_restart_inv", TelegramSessionStateRestartInvalidated, TelegramDeliveryFailed, 2},
		{originFor("inelig_rev2_fail"), "sess_inelig_rev2_fail", TelegramSessionStateSelecting, TelegramDeliveryFailed, 2},
	} {
		if err := st.ClearTelegramOriginSendBackoff(ctx, botA, tc.origKey, tClear); err != nil {
			t.Fatalf("ClearTelegramOriginSendBackoff(%s): %v", tc.sessID, err)
		}
		gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, tc.origKey)
		gotS, _, _ := st.GetTelegramSessionReceipt(ctx, botA, tc.sessID)
		if gotO.State != tc.wantStat || gotO.DeliveryStatus != tc.wantDel || gotS.Revision != tc.wantRev || gotS.State != tc.wantStat || gotS.DeliveryStatus != tc.wantDel {
			t.Fatalf("ClearTelegramOriginSendBackoff mutated protected %s: orig=%+v sess=%+v", tc.sessID, gotO, gotS)
		}
	}
	// Orphan & mismatched failed rows are also untouched by ClearTelegramOriginSendBackoff.
	if err := st.ClearTelegramOriginSendBackoff(ctx, botA, origOrphan, tClear); err != nil {
		t.Fatal(err)
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origOrphan); gotO.State != TelegramSessionStateSelecting || gotO.DeliveryStatus != TelegramDeliveryFailed {
		t.Fatalf("ClearTelegramOriginSendBackoff mutated orphan origin: %+v", gotO)
	}
	if err := st.ClearTelegramOriginSendBackoff(ctx, botA, origMismatch, tClear); err != nil {
		t.Fatal(err)
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origMismatch); gotO.State != TelegramSessionStateSelecting || gotO.DeliveryStatus != TelegramDeliveryFailed {
		t.Fatalf("ClearTelegramOriginSendBackoff mutated mismatched origin: %+v", gotO)
	}

	// 4. TryClaimTelegramOriginReceiptWithLegacyScopes: Direction 2 migration, reclaim MAX, and !claimed preservation.
	// 4a. Brand-new claim migrating future telegram_send_backoffs -> rate_limited + deleted backoff!
	origMigFuture := originFor("mig_future")
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origMigFuture, d8s, now); err != nil {
		t.Fatal(err)
	}
	claimedMig, existingMig, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash: botA, OriginKeyHash: origMigFuture, OwnerID: owner, ScopeHash: scopeFor("mig_future"),
		SessionID: "sess_mig_future", State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now, UpdatedAt: now,
	}, TelegramSessionReceipt{
		BotKeyHash: botA, SessionID: "sess_mig_future", OwnerID: owner, ScopeHash: scopeFor("mig_future"),
		Revision: 1, State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now, UpdatedAt: now,
	}, nil)
	if err != nil || !claimedMig || !existingMig.RetryNotBefore.Equal(d8s) {
		t.Fatalf("Direction 2 future migration claim = (%v, %+v, %v), want (true, RetryNotBefore=%v, nil)", claimedMig, existingMig, err, d8s)
	}
	if _, found, err := st.GetTelegramSendBackoff(ctx, botA, origMigFuture); err != nil || found {
		t.Fatalf("migrated telegram_send_backoffs row was not atomically deleted: found=%v err=%v", found, err)
	}
	if gotO, found, err := st.GetTelegramOriginReceipt(ctx, botA, origMigFuture); err != nil || !found || gotO.DeliveryStatus != TelegramDeliveryRateLimited || !gotO.RetryNotBefore.Equal(d8s) {
		t.Fatalf("migrated origin must be rate_limited + %v: %+v found=%v err=%v", d8s, gotO, found, err)
	}
	if gotS, found, err := st.GetTelegramSessionReceipt(ctx, botA, "sess_mig_future"); err != nil || !found || gotS.DeliveryStatus != TelegramDeliveryRateLimited || gotS.Revision != 1 {
		t.Fatalf("migrated session must be rev-1 rate_limited: %+v found=%v err=%v", gotS, found, err)
	}

	// 4b. Brand-new claim migrating elapsed (<= now) telegram_send_backoffs -> pending + retry=0 + deleted backoff + returns prior deadline.
	origMigPast := originFor("mig_past")
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origMigPast, dPast, now); err != nil {
		t.Fatal(err)
	}
	claimedPast, existingPast, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash: botA, OriginKeyHash: origMigPast, OwnerID: owner, ScopeHash: scopeFor("mig_past"),
		SessionID: "sess_mig_past", State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now, UpdatedAt: now,
	}, TelegramSessionReceipt{
		BotKeyHash: botA, SessionID: "sess_mig_past", OwnerID: owner, ScopeHash: scopeFor("mig_past"),
		Revision: 1, State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now, UpdatedAt: now,
	}, nil)
	if err != nil || !claimedPast || !existingPast.RetryNotBefore.Equal(dPast) {
		t.Fatalf("elapsed backoff migration = (%v, %+v, %v), want (true, RetryNotBefore=%v, nil)", claimedPast, existingPast, err, dPast)
	}
	if _, found, err := st.GetTelegramSendBackoff(ctx, botA, origMigPast); err != nil || found {
		t.Fatalf("elapsed migrated backoff was not deleted: found=%v err=%v", found, err)
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origMigPast); gotO.DeliveryStatus != TelegramDeliveryPending || !gotO.RetryNotBefore.IsZero() {
		t.Fatalf("elapsed migrated origin should be pending + retry=0: %+v", gotO)
	}

	// 4c. Reclaim of rev-1 failed origin with LONGER backoff -> MAX(cur, backoff) = backoff, deletes backoff!
	origReclaimMax1 := originFor("reclaim_max_backoff_wins")
	claimPair(st, botA, origReclaimMax1, scopeFor("rm1"), "sess_rm1_old", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, d2s, now)
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origReclaimMax1, d12s, now); err != nil {
		t.Fatal(err)
	}
	claimedRM1, existingRM1, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash: botA, OriginKeyHash: origReclaimMax1, OwnerID: owner, ScopeHash: scopeFor("rm1"),
		SessionID: "sess_rm1_new", State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: now, UpdatedAt: now,
	}, TelegramSessionReceipt{
		BotKeyHash: botA, SessionID: "sess_rm1_new", OwnerID: owner, ScopeHash: scopeFor("rm1"),
		Revision: 1, State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: now, UpdatedAt: now,
	}, nil)
	if err != nil || !claimedRM1 || !existingRM1.RetryNotBefore.Equal(d12s) {
		t.Fatalf("reclaim MAX (backoff wins) = (%v, %+v, %v), want %v", claimedRM1, existingRM1, err, d12s)
	}
	if _, found, _ := st.GetTelegramSendBackoff(ctx, botA, origReclaimMax1); found {
		t.Fatalf("reclaim MAX (backoff wins) left backoff row behind")
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origReclaimMax1); gotO.DeliveryStatus != TelegramDeliveryRateLimited || !gotO.RetryNotBefore.Equal(d12s) {
		t.Fatalf("reclaim MAX (backoff wins) stored wrong origin: %+v", gotO)
	}

	// 4d. Reclaim of rev-1 failed origin with SHORTER backoff -> MAX(cur, backoff) = cur (NEVER shortens!), deletes backoff!
	origReclaimMax2 := originFor("reclaim_max_origin_wins")
	claimPair(st, botA, origReclaimMax2, scopeFor("rm2"), "sess_rm2_old", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, d12s, now)
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO telegram_send_backoffs(bot_key_hash, origin_key_hash, retry_not_before, updated_at) VALUES(?, ?, ?, ?)`,
		botA, origReclaimMax2, d5s.UnixMilli(), now.UnixMilli(),
	); err != nil {
		t.Fatal(err)
	}
	claimedRM2, existingRM2, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash: botA, OriginKeyHash: origReclaimMax2, OwnerID: owner, ScopeHash: scopeFor("rm2"),
		SessionID: "sess_rm2_new", State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: now, UpdatedAt: now,
	}, TelegramSessionReceipt{
		BotKeyHash: botA, SessionID: "sess_rm2_new", OwnerID: owner, ScopeHash: scopeFor("rm2"),
		Revision: 1, State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: now, UpdatedAt: now,
	}, nil)
	if err != nil || !claimedRM2 || !existingRM2.RetryNotBefore.Equal(d12s) {
		t.Fatalf("reclaim MAX (origin wins) = (%v, %+v, %v), want %v", claimedRM2, existingRM2, err, d12s)
	}
	if _, found, _ := st.GetTelegramSendBackoff(ctx, botA, origReclaimMax2); found {
		t.Fatalf("reclaim MAX (origin wins) left backoff row behind")
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origReclaimMax2); gotO.DeliveryStatus != TelegramDeliveryRateLimited || !gotO.RetryNotBefore.Equal(d12s) {
		t.Fatalf("reclaim MAX (origin wins) shortened deadline: %+v", gotO)
	}

	// 4e. !claimed MUST NOT delete or modify telegram_send_backoffs!
	origNoClaim := originFor("no_claim_keeps_backoff")
	claimPair(st, botA, origNoClaim, scopeFor("nc"), "sess_nc", TelegramSessionStateSelecting, "", TelegramDeliverySent, 1, time.Time{}, now)
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origNoClaim, d8s, now); err != nil {
		t.Fatal(err)
	}
	if claimed, _, err := st.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, TelegramOriginReceipt{
		BotKeyHash: botA, OriginKeyHash: origNoClaim, OwnerID: owner, ScopeHash: scopeFor("nc"),
		SessionID: "sess_nc_dup", State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: now, UpdatedAt: now,
	}, TelegramSessionReceipt{
		BotKeyHash: botA, SessionID: "sess_nc_dup", OwnerID: owner, ScopeHash: scopeFor("nc"),
		Revision: 1, State: TelegramSessionStateSelecting, DeliveryStatus: TelegramDeliveryPending,
		CreatedAt: now, UpdatedAt: now,
	}, nil); err != nil || claimed {
		t.Fatalf("expected !claimed for sent origin, got claimed=%v err=%v", claimed, err)
	}
	if gotBO, found, err := st.GetTelegramSendBackoff(ctx, botA, origNoClaim); err != nil || !found || !gotBO.Equal(d8s) {
		t.Fatalf("!claimed disturbed telegram_send_backoffs: (%v, %v, %v)", gotBO, found, err)
	}

	// 5. Defense-in-depth monotonic MAX in UpsertTelegramSendBackoff, RecordTelegramOriginRateLimited,
	// RecordTelegramOriginPreDeliveryFailure, and cleanup in TransitionTelegramOriginToInFlight + CAS!
	// 5a. UpsertTelegramSendBackoff never stores shorter deadline than active rev-1 origin.
	origUpsertMax := originFor("upsert_max_origin")
	claimPair(st, botA, origUpsertMax, scopeFor("um"), "sess_um", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, d12s, now)
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origUpsertMax, d2s, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if gotBO, found, err := st.GetTelegramSendBackoff(ctx, botA, origUpsertMax); err != nil || !found || !gotBO.Equal(d12s) {
		t.Fatalf("UpsertTelegramSendBackoff shortened active origin deadline: (%v, %v, %v), want %v", gotBO, found, err, d12s)
	}

	// 5b. RecordTelegramOriginRateLimited & RecordTelegramOriginPreDeliveryFailure take MAX with telegram_send_backoffs.
	origRLMax := originFor("rl_max_backoff")
	claimPair(st, botA, origRLMax, scopeFor("rlm"), "sess_rlm", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, now)
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origRLMax, d12s, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTelegramOriginRateLimited(ctx, botA, origRLMax, "sess_rlm", d2s, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origRLMax); gotO.DeliveryStatus != TelegramDeliveryRateLimited || !gotO.RetryNotBefore.Equal(d12s) {
		t.Fatalf("RecordTelegramOriginRateLimited did not take MAX with backoff: %+v (want %v)", gotO, d12s)
	}
	// TransitionTelegramOriginToInFlight clears retry_not_before=0 AND deletes telegram_send_backoffs!
	if ok, err := st.TransitionTelegramOriginToInFlight(ctx, botA, origRLMax, "sess_wrong", now.Add(2*time.Second)); err != nil || ok {
		t.Fatalf("wrong owner transition should fail: (%v, %v)", ok, err)
	}
	if _, found, _ := st.GetTelegramSendBackoff(ctx, botA, origRLMax); !found {
		t.Fatalf("rejected TransitionTelegramOriginToInFlight deleted backoff!")
	}
	if ok, err := st.TransitionTelegramOriginToInFlight(ctx, botA, origRLMax, "sess_rlm", now.Add(2*time.Second)); err != nil || !ok {
		t.Fatalf("owning TransitionTelegramOriginToInFlight failed: (%v, %v)", ok, err)
	}
	if _, found, _ := st.GetTelegramSendBackoff(ctx, botA, origRLMax); found {
		t.Fatalf("TransitionTelegramOriginToInFlight did not delete telegram_send_backoffs row")
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origRLMax); gotO.DeliveryStatus != TelegramDeliveryPending || !gotO.RetryNotBefore.IsZero() {
		t.Fatalf("TransitionTelegramOriginToInFlight origin mismatch: %+v", gotO)
	}

	// 5c. RecordTelegramOriginPreDeliveryFailure takes MAX with telegram_send_backoffs AND CAS (suppressTerminal) clears both!
	origFailMax := originFor("fail_max_backoff")
	claimPair(st, botA, origFailMax, scopeFor("fm"), "sess_fm", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, time.Time{}, now)
	if err := st.UpsertTelegramSendBackoff(ctx, botA, origFailMax, d12s, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTelegramOriginPreDeliveryFailure(ctx, botA, origFailMax, "sess_fm", d2s, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origFailMax); gotO.DeliveryStatus != TelegramDeliveryFailed || !gotO.RetryNotBefore.Equal(d12s) {
		t.Fatalf("RecordTelegramOriginPreDeliveryFailure did not take MAX with backoff: %+v (want %v)", gotO, d12s)
	}
	swapped, _, err := st.CompareAndSwapTelegramSessionReceipt(ctx, botA, "sess_fm", 1, TelegramSessionReceipt{
		Revision:       2,
		State:          TelegramSessionStateExpired,
		DeliveryStatus: TelegramDeliverySuppressed,
		UpdatedAt:      now.Add(2 * time.Second),
	})
	if err != nil || !swapped {
		t.Fatalf("CAS suppressTerminal failed: swapped=%v err=%v", swapped, err)
	}
	if gotO, _, _ := st.GetTelegramOriginReceipt(ctx, botA, origFailMax); gotO.State != TelegramSessionStateExpired || gotO.DeliveryStatus != TelegramDeliverySuppressed || !gotO.RetryNotBefore.IsZero() {
		t.Fatalf("CAS suppressTerminal did not clear retry_not_before: %+v", gotO)
	}
	if _, found, _ := st.GetTelegramSendBackoff(ctx, botA, origFailMax); found {
		t.Fatalf("CAS suppressTerminal left telegram_send_backoffs row behind")
	}

	// 6. Zero plaintext/canary leak + closed-store errors.
	forbidden := [][]byte{
		[]byte(canaryBotToken),
		[]byte("CANARY_R06A3_BOT_TOKEN_UNIFIED"),
		[]byte(canaryUID),
		[]byte(canaryChatID),
		[]byte(canarySubURL),
		[]byte("CANARY_R06A3_URL"),
		[]byte(canaryText),
		[]byte("CANARY_R06A3_RAW_COMMAND_TEXT"),
	}
	scanRaw := func(stage string) {
		t.Helper()
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				continue
			}
			for _, marker := range forbidden {
				if bytes.Contains(raw, marker) {
					t.Fatalf("[%s] file %s leaked forbidden plaintext marker %q", stage, filepath.Base(p), string(marker))
				}
			}
		}
	}
	scanRaw("while-open")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	scanRaw("after-close")
	if _, _, err := st.GetEffectiveTelegramSendBackoff(ctx, botA, origEmpty); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("closed GetEffective = %v, want ErrStoreClosed", err)
	}
	if err := st.ClearTelegramOriginSendBackoff(ctx, botA, origEmpty, now); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("closed ClearOrigin = %v, want ErrStoreClosed", err)
	}
}

func TestSchemaV8TaskIDAndResultDeliveries(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tg_v8_m13", "schema_v8_m13.db")

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	if ver, err := st.SchemaVersion(ctx); err != nil || ver != CurrentSchemaVersion {
		t.Fatalf("SchemaVersion = (%d, %v), want (%d, nil)", ver, err, CurrentSchemaVersion)
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	exp := now.Add(15 * time.Minute)
	botHash := "bot_v8_hash"
	owner := "tg:owner_v8_1"

	// 1. Seed preparing (active draft), task_active (committed running), and task_terminal (committed finished) sessions.
	seed := func(origHash, sessID, scopeHash, state, taskID string) {
		t.Helper()
		claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, TelegramOriginReceipt{
			BotKeyHash:     botHash,
			OriginKeyHash:  origHash,
			OwnerID:        owner,
			ScopeHash:      scopeHash,
			SessionID:      sessID,
			State:          state,
			TaskID:         taskID,
			DeliveryStatus: TelegramDeliverySent,
			ExpiresAt:      exp,
			CreatedAt:      now,
			UpdatedAt:      now,
		}, TelegramSessionReceipt{
			BotKeyHash:     botHash,
			SessionID:      sessID,
			OwnerID:        owner,
			ScopeHash:      scopeHash,
			Revision:       1,
			State:          state,
			TaskID:         taskID,
			DeliveryStatus: TelegramDeliverySent,
			ExpiresAt:      exp,
			CreatedAt:      now,
			UpdatedAt:      now,
		})
		if err != nil || !claimed {
			t.Fatalf("seed %s failed: claimed=%v err=%v", sessID, claimed, err)
		}
	}
	seed("orig_v8_prep", "sess_v8_prep", "scope_prep", TelegramSessionStatePreparing, "")
	seed("orig_v8_act", "sess_v8_act", "scope_act", TelegramSessionStateTaskActive, "task_v8_active_1")
	seed("orig_v8_term", "sess_v8_term", "scope_term", TelegramSessionStateTaskTerminal, "task_v8_term_1")

	// Verify CAS propagates task_id and forbids reassigning task_id once committed.
	swapped, cur, err := st.CompareAndSwapTelegramSessionReceipt(ctx, botHash, "sess_v8_prep", 1, TelegramSessionReceipt{
		State:          TelegramSessionStatePreparing,
		DeliveryStatus: TelegramDeliverySent,
		UpdatedAt:      now.Add(time.Second),
	})
	if err != nil || !swapped || cur.Revision != 2 {
		t.Fatalf("CAS preparing failed: swapped=%v cur=%+v err=%v", swapped, cur, err)
	}
	if _, _, err := st.CompareAndSwapTelegramSessionReceipt(ctx, botHash, "sess_v8_act", 1, TelegramSessionReceipt{
		State:  TelegramSessionStateTaskTerminal,
		TaskID: "task_v8_other",
	}); !errors.Is(err, ErrInvalidTelegramReceipt) {
		t.Fatalf("reassigning committed task_id must fail, got err=%v", err)
	}

	// 2. Startup invalidation MUST invalidate preparing drafts, while preserving task_active & task_terminal untouched!
	invalidated, err := st.InvalidateActiveTelegramSessionsOnStartup(ctx, botHash, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("InvalidateActiveTelegramSessionsOnStartup failed: %v", err)
	}
	if invalidated != 1 {
		t.Fatalf("expected only 1 draft (preparing) invalidated, got %d", invalidated)
	}
	prepRec, _, _ := st.GetTelegramSessionReceipt(ctx, botHash, "sess_v8_prep")
	actRec, _, _ := st.GetTelegramSessionReceipt(ctx, botHash, "sess_v8_act")
	termRec, _, _ := st.GetTelegramSessionReceipt(ctx, botHash, "sess_v8_term")
	if prepRec.State != TelegramSessionStateRestartInvalidated {
		t.Fatalf("preparing draft should be restart_invalidated, got %s", prepRec.State)
	}
	if actRec.State != TelegramSessionStateTaskActive || actRec.TaskID != "task_v8_active_1" {
		t.Fatalf("task_active must survive startup invalidation with task_id, got %+v", actRec)
	}
	if termRec.State != TelegramSessionStateTaskTerminal || termRec.TaskID != "task_v8_term_1" {
		t.Fatalf("task_terminal must survive startup invalidation with task_id, got %+v", termRec)
	}

	// 3. Independent telegram_result_deliveries claim, rate_limited backoff, suppressed terminal guard, and unknown non-reclaim.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO tasks(id, owner_id, idem_hash, request_hash, mode, public_options_json, status, cancel_requested, seq, summary_json, created_at, reason_code)
		 VALUES(?, ?, 'idem_v8_1', 'req_v8_1', 'ping', '{}', 'succeeded', 0, 5, '{}', ?, '')`,
		"task_v8_term_1", owner, now.UnixMilli(),
	); err != nil {
		t.Fatalf("seed tasks row failed: %v", err)
	}
	baseRec := TelegramResultDelivery{
		BotKeyHash:    botHash,
		TaskID:        "task_v8_term_1",
		DestHash:      "dest_dm_hash_1",
		BackendID:     "beA",
		PageIndex:     1,
		RenderVersion: "v1_text",
		OwnerID:       owner,
		LastSeq:       5,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	claimed, got, err := st.TryClaimTelegramResultDelivery(ctx, baseRec, false)
	if err != nil || !claimed || got.DeliveryStatus != TelegramDeliveryPending {
		t.Fatalf("initial claim failed: claimed=%v got=%+v err=%v", claimed, got, err)
	}
	// Duplicate concurrent claim while pending -> MUST NOT claim.
	if c2, _, err := st.TryClaimTelegramResultDelivery(ctx, baseRec, true); err != nil || c2 {
		t.Fatalf("pending row must not be reclaimed: claimed=%v err=%v", c2, err)
	}
	// Transition to rate_limited with retry_not_before = now + 5s -> blocked before deadline, claimable at/after deadline!
	retryUntil := now.Add(5 * time.Second)
	rlRec := baseRec
	rlRec.DeliveryStatus = TelegramDeliveryRateLimited
	rlRec.RetryNotBefore = retryUntil
	rlRec.UpdatedAt = now.Add(time.Second)
	if err := st.UpdateTelegramResultDelivery(ctx, rlRec); err != nil {
		t.Fatalf("UpdateTelegramResultDelivery rate_limited: %v", err)
	}
	earlyClaim := baseRec
	earlyClaim.UpdatedAt = now.Add(2 * time.Second)
	if cEarly, _, err := st.TryClaimTelegramResultDelivery(ctx, earlyClaim, true); err != nil || cEarly {
		t.Fatalf("rate_limited row reclaimed before retry_not_before: claimed=%v err=%v", cEarly, err)
	}
	afterClaim := baseRec
	afterClaim.UpdatedAt = retryUntil
	if cAfter, _, err := st.TryClaimTelegramResultDelivery(ctx, afterClaim, false); err != nil || !cAfter {
		t.Fatalf("rate_limited row should be reclaimable at retry_not_before: claimed=%v err=%v", cAfter, err)
	}
	// Mark sent -> terminal! Cannot be downgraded or reclaimed!
	sentRec := baseRec
	sentRec.DeliveryStatus = TelegramDeliverySent
	sentRec.LastSeq = 9
	sentRec.UpdatedAt = retryUntil.Add(time.Second)
	if err := st.UpdateTelegramResultDelivery(ctx, sentRec); err != nil {
		t.Fatalf("UpdateTelegramResultDelivery sent: %v", err)
	}
	downgrade := baseRec
	downgrade.DeliveryStatus = TelegramDeliveryFailed
	downgrade.UpdatedAt = retryUntil.Add(2 * time.Second)
	if err := st.UpdateTelegramResultDelivery(ctx, downgrade); err != nil {
		t.Fatalf("UpdateTelegramResultDelivery downgrade attempt: %v", err)
	}
	persisted, found, err := st.GetTelegramResultDelivery(ctx, botHash, "task_v8_term_1", "dest_dm_hash_1", "beA", 1, "v1_text")
	if err != nil || !found || persisted.DeliveryStatus != TelegramDeliverySent || persisted.LastSeq != 9 {
		t.Fatalf("sent record was unexpectedly mutated: %+v found=%v err=%v", persisted, found, err)
	}
	if cSent, _, err := st.TryClaimTelegramResultDelivery(ctx, baseRec, true); err != nil || cSent {
		t.Fatalf("sent record must never be reclaimed: claimed=%v err=%v", cSent, err)
	}

	// Page 2 marked unknown -> never auto-reclaimed; Page 3 marked suppressed -> terminal & never reclaimed.
	p2 := baseRec
	p2.PageIndex = 2
	p2.DeliveryStatus = TelegramDeliveryUnknown
	if err := st.UpdateTelegramResultDelivery(ctx, p2); err != nil {
		t.Fatal(err)
	}
	if cUnk, _, err := st.TryClaimTelegramResultDelivery(ctx, p2, true); err != nil || cUnk {
		t.Fatalf("unknown record must never be auto-reclaimed: claimed=%v err=%v", cUnk, err)
	}
	p3 := baseRec
	p3.PageIndex = 3
	p3.DeliveryStatus = TelegramDeliverySuppressed
	if err := st.UpdateTelegramResultDelivery(ctx, p3); err != nil {
		t.Fatal(err)
	}
	if cSup, _, err := st.TryClaimTelegramResultDelivery(ctx, p3, true); err != nil || cSup {
		t.Fatalf("suppressed record must never be reclaimed: claimed=%v err=%v", cSup, err)
	}
	list, err := st.ListTelegramResultDeliveriesForTask(ctx, botHash, owner, "task_v8_term_1")
	if err != nil || len(list) != 3 {
		t.Fatalf("ListTelegramResultDeliveriesForTask len=%d err=%v, want 3", len(list), err)
	}
}
