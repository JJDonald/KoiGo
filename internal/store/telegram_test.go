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

func assertSchemaV5ObjectsExist(t *testing.T, ctx context.Context, st *Store) {
	t.Helper()
	wantTables := []string{
		"telegram_bot_cursors",
		"telegram_update_receipts",
		"telegram_callback_receipts",
		"telegram_session_receipts",
		"telegram_origin_receipts",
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
	}
	for _, idx := range wantIndexes {
		var cnt int
		if err := st.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx,
		).Scan(&cnt); err != nil || cnt != 1 {
			t.Fatalf("expected index %s to exist (cnt=%d err=%v)", idx, cnt, err)
		}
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
	if len(versions) != 5 || versions[0] != 1 || versions[1] != 2 || versions[2] != 3 || versions[3] != 4 || versions[4] != 5 {
		t.Fatalf("schema_migrations versions = %v, want [1 2 3 4 5]", versions)
	}
}

func TestSchemaV1V2V3V4UpgradeToV5PreservesAllDataAndPrecheck(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)

	if CurrentSchemaVersion != 5 {
		t.Fatalf("CurrentSchemaVersion = %d, want 5", CurrentSchemaVersion)
	}

	for _, startVer := range []int{1, 2, 3, 4} {
		startVer := startVer
		t.Run("upgrade_v"+strconv.Itoa(startVer)+"_to_v5", func(t *testing.T) {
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
			if startVer == 4 {
				v4BotHash, v4CBHash, v4SessID = seedLegacyV4TelegramRows(t, ctx, rawDB, now)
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
				// Read-only precheck on v3/v4 M06 DB must succeed without creating sidecars or upgrading schema.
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

			// Now Open upgrades atomically to v5.
			st, err := Open(ctx, dbPath)
			if err != nil {
				t.Fatalf("Open upgrading v%d -> v5 failed: %v", startVer, err)
			}
			defer st.Close()

			ver, err := st.SchemaVersion(ctx)
			if err != nil || ver != 5 {
				t.Fatalf("SchemaVersion = %d (err=%v), want 5", ver, err)
			}
			assertSchemaV5ObjectsExist(t, ctx, st)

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

			// Verify preserved v4 Telegram rows when upgrading v4 -> v5.
			if startVer == 4 {
				cur, curFound, err := st.GetTelegramBotCursor(ctx, v4BotHash)
				if err != nil || !curFound || cur.NextOffset != 501 || cur.LastUpdateID != 500 {
					t.Fatalf("v4 cursor damaged after v4->v5 upgrade: cur=%+v found=%v err=%v", cur, curFound, err)
				}
				updRec, updFound, err := st.GetTelegramUpdateReceipt(ctx, v4BotHash, 500)
				if err != nil || !updFound || updRec.Outcome != TelegramUpdateOutcomeCompleted || updRec.UpdateKind != "message" {
					t.Fatalf("v4 update receipt damaged after v4->v5 upgrade: rec=%+v found=%v err=%v", updRec, updFound, err)
				}
				insCB, err := st.RecordTelegramCallbackReceipt(ctx, TelegramCallbackReceipt{
					BotKeyHash:     v4BotHash,
					CallbackIDHash: v4CBHash,
					SessionID:      v4SessID,
					Revision:       2,
					Outcome:        "dup",
				})
				if err != nil || insCB {
					t.Fatalf("v4 callback receipt damaged after v4->v5 upgrade: ins=%v err=%v", insCB, err)
				}
				sessRec, sessFound, err := st.GetTelegramSessionReceipt(ctx, v4BotHash, v4SessID)
				if err != nil || !sessFound || sessRec.State != TelegramSessionStateConfirmedPreview || sessRec.LogicalKeyHash != "lkey_v4_1" {
					t.Fatalf("v4 session receipt damaged after v4->v5 upgrade: rec=%+v found=%v err=%v", sessRec, sessFound, err)
				}
			}

			// Verify preserved M06 identities/grants/private_rules and post-upgrade precheck.
			if startVer >= 3 {
				if err := st.VerifyCryptoKeyRing(ctx, kr); err != nil {
					t.Fatalf("VerifyCryptoKeyRing after v%d->v5 failed: %v", startVer, err)
				}
				gs, err := st.LookupTelegramGrantState(ctx, kr, tgUID, now)
				if err != nil || !gs.Exists || gs.IdentityID != identityID || gs.OwnerNamespaceID != ownerNS || gs.Revision != 2 || !gs.EffectiveUse {
					t.Fatalf("M06 identity/grant damaged after v%d->v5: %+v err=%v", startVer, gs, err)
				}
				rules, err := st.ListActivePrivateRulesByOwner(ctx, kr, identityID)
				if err != nil || len(rules) != 1 || rules[0].Payload.Name != ruleName {
					t.Fatalf("M06 private_rules damaged after v%d->v5: rules=%+v err=%v", startVer, rules, err)
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
				if err := PrecheckInitializedTelegramDB(ctx, dbPath, kr); err != nil {
					t.Fatalf("PrecheckInitializedTelegramDB on upgraded v5 DB failed: %v", err)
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

	// 8. Explicit pre-delivery failed active attempt CAN be reclaimed atomically.
	oFail, sFail := makePair(botA, "orig_explicit_failed", scope, "sess_fail_1", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, t2)
	if claimed, _, err := st.TryClaimTelegramOriginReceipt(ctx, oFail, sFail); err != nil || !claimed {
		t.Fatalf("claim before explicit fail: claimed=%v err=%v", claimed, err)
	}
	// Mark explicit delivery failure via UpsertTelegramSessionReceipt (syncs origin!).
	if err := st.UpsertTelegramSessionReceipt(ctx, TelegramSessionReceipt{
		BotKeyHash:     botA,
		SessionID:      "sess_fail_1",
		OwnerID:        owner,
		ScopeHash:      scope,
		Revision:       2,
		State:          TelegramSessionStateSelecting,
		DeliveryStatus: TelegramDeliveryFailed,
		UpdatedAt:      t2.Add(2 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	tReclaim := t2.Add(3 * time.Second)
	oReclaim, sReclaim := makePair(botA, "orig_explicit_failed", scope, "sess_fail_reclaim_2", TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, tReclaim)
	claimed, existing, err = st.TryClaimTelegramOriginReceipt(ctx, oReclaim, sReclaim)
	if err != nil || !claimed || existing.OriginKeyHash != "" {
		t.Fatalf("explicit failed active origin MUST reclaim cleanly: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	gotReclaimedOrig, found, err := st.GetTelegramOriginReceipt(ctx, botA, "orig_explicit_failed")
	if err != nil || !found || gotReclaimedOrig.SessionID != "sess_fail_reclaim_2" || gotReclaimedOrig.DeliveryStatus != TelegramDeliveryPending {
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

	// 9. InvalidateActiveTelegramSessionsOnStartup marks active origins restart_invalidated AND blocks reclaim!
	oActSent, sActSent := makePair(botA, "orig_active_sent_pre_restart", scope, "sess_pre_sent", TelegramSessionStateAwaitingConfirm, "lk_pre", TelegramDeliverySent, 1, tReclaim)
	oActFail, sActFail := makePair(botA, "orig_active_fail_pre_restart", scope, "sess_pre_fail", TelegramSessionStateSelecting, "", TelegramDeliveryFailed, 1, tReclaim)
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

	// Active botA origins became restart_invalidated and MUST NOT be reclaimed (neither sent nor failed!).
	for _, origKey := range []string{"orig_active_sent_pre_restart", "orig_active_fail_pre_restart", "orig_explicit_failed"} {
		gotO, found, err := st2.GetTelegramOriginReceipt(ctx, botA, origKey)
		if err != nil || !found || gotO.State != TelegramSessionStateRestartInvalidated || !gotO.UpdatedAt.Equal(tRestart) {
			t.Fatalf("origin %s not marked restart_invalidated across restart: %+v found=%v err=%v", origKey, gotO, found, err)
		}
		oRetry, sRetry := makePair(botA, origKey, scope, "sess_post_restart_"+origKey, TelegramSessionStateSelecting, "", TelegramDeliveryPending, 1, tRestart.Add(time.Second))
		if claimed, existing, err := st2.TryClaimTelegramOriginReceipt(ctx, oRetry, sRetry); err != nil || claimed || existing.State != TelegramSessionStateRestartInvalidated {
			t.Fatalf("restart_invalidated origin %s must NEVER auto-resurrect: claimed=%v existing=%+v err=%v", origKey, claimed, existing, err)
		}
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
