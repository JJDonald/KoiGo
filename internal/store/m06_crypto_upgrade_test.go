package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/task"
	_ "modernc.org/sqlite"
)

func mustRandomKeyB64(t *testing.T, n int) (string, []byte) {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b), b
}

func TestCryptoKeyRingValidationAndAES256GCM(t *testing.T) {
	dataB64, dataRaw := mustRandomKeyB64(t, 32)
	idxB64, idxRaw := mustRandomKeyB64(t, 32)
	otherB64, _ := mustRandomKeyB64(t, 32)
	shortB64, _ := mustRandomKeyB64(t, 16)
	zeroB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))

	t.Setenv("TEST_M06_DATA_KEY", dataB64)
	t.Setenv("TEST_M06_INDEX_KEY", idxB64)
	t.Setenv("TEST_M06_OTHER_KEY", otherB64)
	t.Setenv("TEST_M06_SAME_AS_DATA", dataB64)
	t.Setenv("TEST_M06_SHORT_KEY", shortB64)
	t.Setenv("TEST_M06_BAD_B64", "not-valid-base64!!!")
	t.Setenv("TEST_M06_ZERO_KEY", zeroB64)

	// Reject raw Base64 passed directly as env var name.
	if _, err := LoadCryptoKeyRingFromEnv(dataB64, "TEST_M06_INDEX_KEY"); !errors.Is(err, ErrKeyEnvInvalidName) {
		t.Fatalf("expected ErrKeyEnvInvalidName for raw key in env name, got %v", err)
	}
	// Reject duplicate env var names.
	if _, err := LoadCryptoKeyRingFromEnv("TEST_M06_DATA_KEY", "TEST_M06_DATA_KEY"); !errors.Is(err, ErrKeyEnvDuplicate) {
		t.Fatalf("expected ErrKeyEnvDuplicate, got %v", err)
	}
	// Reject missing env var.
	if _, err := LoadCryptoKeyRingFromEnv("TEST_M06_UNSET_999", "TEST_M06_INDEX_KEY"); !errors.Is(err, ErrKeyEnvMissing) {
		t.Fatalf("expected ErrKeyEnvMissing, got %v", err)
	}
	// Reject invalid Base64.
	if _, err := LoadCryptoKeyRingFromEnv("TEST_M06_BAD_B64", "TEST_M06_INDEX_KEY"); !errors.Is(err, ErrKeyInvalidBase64) {
		t.Fatalf("expected ErrKeyInvalidBase64, got %v", err)
	}
	// Reject wrong length.
	if _, err := LoadCryptoKeyRingFromEnv("TEST_M06_SHORT_KEY", "TEST_M06_INDEX_KEY"); !errors.Is(err, ErrKeyInvalidLength) {
		t.Fatalf("expected ErrKeyInvalidLength, got %v", err)
	}
	// Reject identical raw key bytes even under different env var names.
	if _, err := LoadCryptoKeyRingFromEnv("TEST_M06_DATA_KEY", "TEST_M06_SAME_AS_DATA"); !errors.Is(err, ErrKeyIdentical) {
		t.Fatalf("expected ErrKeyIdentical, got %v", err)
	}
	// Reject all-zero weak key.
	if _, err := LoadCryptoKeyRingFromEnv("TEST_M06_ZERO_KEY", "TEST_M06_INDEX_KEY"); !errors.Is(err, ErrKeyWeakAllZero) {
		t.Fatalf("expected ErrKeyWeakAllZero, got %v", err)
	}

	kr, err := LoadCryptoKeyRingFromEnv("TEST_M06_DATA_KEY", "TEST_M06_INDEX_KEY")
	if err != nil {
		t.Fatalf("LoadCryptoKeyRingFromEnv valid: %v", err)
	}
	krWrongData, err := LoadCryptoKeyRingFromEnv("TEST_M06_OTHER_KEY", "TEST_M06_INDEX_KEY")
	if err != nil {
		t.Fatalf("LoadCryptoKeyRingFromEnv wrong data: %v", err)
	}

	// Ensure String()/GoString() never leak key bytes or base64.
	for _, s := range []string{kr.String(), kr.GoString()} {
		if strings.Contains(s, dataB64) || strings.Contains(s, idxB64) || bytes.Contains([]byte(s), dataRaw) || bytes.Contains([]byte(s), idxRaw) {
			t.Fatalf("CryptoKeyRing string leaked key material: %q", s)
		}
	}

	// AES-256-GCM round-trip + distinct random nonces + AAD binding + tamper detection.
	aad := CipherAAD{ObjectKind: "private_rule", RecordID: "pr_1", OwnerID: "id_1", Field: "payload_enc"}
	plain := []byte(`{"name":"CanarySub","url":"https://sub.example.invalid/secret?tok=9911"}`)
	enc1, err := kr.Encrypt(plain, aad)
	if err != nil {
		t.Fatalf("Encrypt 1: %v", err)
	}
	enc2, err := kr.Encrypt(plain, aad)
	if err != nil {
		t.Fatalf("Encrypt 2: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("two encryptions of same plaintext produced identical ciphertext (nonce reuse!)")
	}

	var env1, env2 EncryptedEnvelope
	if err := json.Unmarshal([]byte(enc1), &env1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(enc2), &env2); err != nil {
		t.Fatal(err)
	}
	if env1.V != CryptoEnvelopeVersion || env1.Alg != CryptoAlgorithmAES256GCM || env1.KID != kr.DataKeyID() {
		t.Fatalf("unexpected envelope metadata: %+v", env1)
	}
	if env1.Nonce == env2.Nonce {
		t.Fatalf("nonce was not freshly randomized")
	}

	got, err := kr.Decrypt(enc1, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Decrypt failed: err=%v got=%q", err, string(got))
	}

	// Wrong data key -> ErrWrongKey.
	if _, err := krWrongData.Decrypt(enc1, aad); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("expected ErrWrongKey, got %v", err)
	}

	// Swapped AAD (any field changed) -> ErrDecryptFailed.
	for _, badAAD := range []CipherAAD{
		{ObjectKind: "identity", RecordID: "pr_1", OwnerID: "id_1", Field: "payload_enc"},
		{ObjectKind: "private_rule", RecordID: "pr_2", OwnerID: "id_1", Field: "payload_enc"},
		{ObjectKind: "private_rule", RecordID: "pr_1", OwnerID: "id_2", Field: "payload_enc"},
		{ObjectKind: "private_rule", RecordID: "pr_1", OwnerID: "id_1", Field: "other_field"},
	} {
		if _, err := kr.Decrypt(enc1, badAAD); !errors.Is(err, ErrDecryptFailed) {
			t.Fatalf("expected ErrDecryptFailed for mismatched AAD %+v, got %v", badAAD, err)
		}
	}

	// Tampered ciphertext bit flip -> ErrDecryptFailed.
	ctBytes, err := base64.StdEncoding.DecodeString(env1.CT)
	if err != nil {
		t.Fatal(err)
	}
	ctBytes[0] ^= 0x01
	tamperedEnv := env1
	tamperedEnv.CT = base64.StdEncoding.EncodeToString(ctBytes)
	tamperedJSON, _ := json.Marshal(tamperedEnv)
	if _, err := kr.Decrypt(string(tamperedJSON), aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for tampered ciphertext, got %v", err)
	}

	// Domain-separated IndexHMAC and length-prefixed PlanHMAC framing cannot alias across boundaries.
	if kr.IndexHMAC("identity:tg_uid", "1001") == kr.IndexHMAC("identity:tg_group", "1001") {
		t.Fatalf("IndexHMAC failed domain separation")
	}
	if kr.IndexHMAC("private_rule:name_exact", "Alpha") == kr.IndexHMAC("private_rule:name_exact", "alpha") {
		t.Fatalf("IndexHMAC folded case unexpectedly")
	}
	if kr.PlanHMAC("p", []byte("a\x00b"), []byte("c")) == kr.PlanHMAC("p", []byte("a"), []byte("b\x00c")) {
		t.Fatalf("PlanHMAC length-prefixed framing collided across boundary")
	}
}

func TestLegacyV2DBUpgradeToV3PreservesV02DataAndRejectsTrialApply(t *testing.T) {
	ctx := context.Background()
	privDir := filepath.Join(t.TempDir(), "legacy_v2")
	if err := os.Mkdir(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(privDir, 0o700)
	v2Path := filepath.Join(privDir, "koigo_v2.db")

	// Build a genuine synthetic v2 database (schemaMigrations[:2] ONLY) with v0.2 task/unit/slot/event/quota/idempotency data.
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(v2Path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;`); err != nil {
		t.Fatal(err)
	}
	if err := runMigrationSet(ctx, rawDB, schemaMigrations[:2]); err != nil {
		t.Fatalf("apply synthetic v1+v2: %v", err)
	}

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	utcDay := now.Format("2006-01-02")
	idemSecret := []byte("synthetic-v02-idem-secret")
	idemHash := HMACHash(idemSecret, "alice", "v02-idem-key-1")
	reqHash := HMACHash(idemSecret, "v02-req-hash-1")
	legacyIdemHash := HMACHashLegacyV1(idemSecret, "alice", "v02-legacy-key-1")
	legacyReqHash := HMACHashLegacyV1(idemSecret, "v02-legacy-req-1")

	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO quota_daily(owner_id, utc_day, nodes_reserved, nodes_used, work_reserved, work_used) VALUES('alice', ?, 0, 2, 0, 0)`,
		utcDay,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO tasks(id, owner_id, idem_hash, request_hash, mode, public_options_json, status, cancel_requested, seq, summary_json, created_at, started_at, finished_at, reason_code)
		 VALUES('t_v2_1', 'alice', ?, ?, 'ping', '{"backend_ids":["east"],"node_count":2,"source_kind":"inline"}', 'succeeded', 0, 2, '{"total":2,"completed":2,"usable":2,"missing":0,"failed":0}', ?, ?, ?, '')`,
		idemHash, reqHash, nowMs, nowMs, nowMs,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO tasks(id, owner_id, idem_hash, request_hash, mode, public_options_json, status, cancel_requested, seq, summary_json, created_at, started_at, finished_at, reason_code)
		 VALUES('t_v2_legacy', 'alice', ?, ?, 'ping', '{"backend_ids":["east"],"node_count":1,"source_kind":"inline"}', 'succeeded', 0, 1, '{"total":1,"completed":1,"usable":1,"missing":0,"failed":0}', ?, ?, ?, '')`,
		legacyIdemHash, legacyReqHash, nowMs, nowMs, nowMs,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO units(id, task_id, ordinal, backend_id, status, protocol_status, started_at, finished_at, final_frame_received, final_frame_incomplete, remote_cancel_confirmed, stats_json, reason_code)
		 VALUES('u_v2_1', 't_v2_1', 0, 'east', 'succeeded', 'succeeded', ?, ?, 1, 0, 0, '{"total_nodes":2,"completed_slots":2,"usable_slots":2}', '')`,
		nowMs, nowMs,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO units(id, task_id, ordinal, backend_id, status, protocol_status, started_at, finished_at, final_frame_received, final_frame_incomplete, remote_cancel_confirmed, stats_json, reason_code)
		 VALUES('u_v2_legacy', 't_v2_legacy', 0, 'east', 'succeeded', 'succeeded', ?, ?, 1, 0, 0, '{"total_nodes":1,"completed_slots":1,"usable_slots":1}', '')`,
		nowMs, nowMs,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO slots(unit_id, input_index, display_alias, status, usable, metrics_json, reason_code, updated_at)
		 VALUES('u_v2_1', 0, 'HK-01', 'completed', 1, '[]', '', ?), ('u_v2_1', 1, 'JP-02', 'completed', 1, '[]', '', ?)`,
		nowMs, nowMs,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO events(task_id, seq, kind, public_delta_json, created_at)
		 VALUES('t_v2_1', 1, 'task.created', '{}', ?), ('t_v2_1', 2, 'task.finished', '{}', ?)`,
		nowMs, nowMs,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.ExecContext(ctx,
		`INSERT INTO quota_units(unit_id, owner_id, utc_day, node_cost, work_cost, state)
		 VALUES('u_v2_1', 'alice', ?, 2, 0, 'used')`,
		utcDay,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(v2Path, 0o600)

	// 1. Before serve opens it, ApplyTrialMigration MUST reject the v2 DB WITHOUT upgrading it!
	_, dk := mustRandomKeyB64(t, 32)
	_, ik := mustRandomKeyB64(t, 32)
	kr, err := NewCryptoKeyRing(dk, ik)
	if err != nil {
		t.Fatal(err)
	}
	_, applyErr := ApplyTrialMigration(ctx, v2Path, "", kr, TrialMigrationBatch{
		PlanID:        "mp1_test_v2_reject",
		PolicyVersion: "m06-v2",
		SourceSHA256:  "00",
		CountsJSON:    "{}",
	})
	if !errors.Is(applyErr, ErrTargetExistingNonTrialDB) {
		t.Fatalf("expected ErrTargetExistingNonTrialDB on v2 DB, got %v", applyErr)
	}

	// Verify v2 DB schema version was NOT silently bumped by rejected ApplyTrialMigration.
	checkDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(v2Path)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var preVer int
	if err := checkDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&preVer); err != nil {
		t.Fatal(err)
	}
	_ = checkDB.Close()
	if preVer != 2 {
		t.Fatalf("rejected ApplyTrialMigration mutated v2 schema version to %d", preVer)
	}

	// 2. Normal serve store.Open MUST upgrade v2 -> v3 cleanly WITHOUT requiring any crypto keys,
	// preserving all tasks, units, slots, events, quotas, and idempotency records!
	st, err := Open(ctx, v2Path)
	if err != nil {
		t.Fatalf("Open upgrading v2 -> v3 failed: %v", err)
	}
	ver, err := st.SchemaVersion(ctx)
	if err != nil || ver != CurrentSchemaVersion {
		t.Fatalf("upgraded SchemaVersion = %d (err=%v), want %d", ver, err, CurrentSchemaVersion)
	}

	snap, err := st.GetTaskSnapshot(ctx, "alice", "t_v2_1")
	if err != nil {
		t.Fatalf("GetTaskSnapshot after v2->v3 upgrade: %v", err)
	}
	if snap.OwnerID != "alice" || snap.Status != TaskSucceeded || len(snap.Units) != 1 || len(snap.Units[0].Slots) != 2 {
		t.Fatalf("unexpected task snapshot after upgrade: %+v", snap)
	}
	evs, _, _, _, err := st.ListEventsAfter(ctx, "alice", "t_v2_1", 0, 10)
	if err != nil || len(evs) != 2 {
		t.Fatalf("events after upgrade = %d (err=%v), want 2", len(evs), err)
	}
	brief, found, err := st.LookupIdempotency(ctx, "alice", idemHash, reqHash, nil)
	if err != nil || !found || brief.ID != "t_v2_1" {
		t.Fatalf("v2 idempotency lookup failed after upgrade: brief=%+v found=%v err=%v", brief, found, err)
	}
	legBrief, legFound, err := st.LookupIdempotency(ctx, "alice", "new-v2-hash", "new-v2-req", &LegacyIdemCheck{
		IdemHash:    legacyIdemHash,
		RequestHash: legacyReqHash,
		Mode:        task.ModePing,
		BackendIDs:  []string{"east"},
		SourceKind:  "inline",
		NodeCount:   1,
	})
	if err != nil || !legFound || legBrief.ID != "t_v2_legacy" {
		t.Fatalf("legacy v1 idempotency lookup failed after v2->v3 upgrade: brief=%+v found=%v err=%v", legBrief, legFound, err)
	}
	var usedNodes int
	if err := st.db.QueryRowContext(ctx, `SELECT nodes_used FROM quota_daily WHERE owner_id='alice' AND utc_day=?`, utcDay).Scan(&usedNodes); err != nil || usedNodes != 2 {
		t.Fatalf("quota_daily after upgrade = %d (err=%v), want 2", usedNodes, err)
	}
	var quState string
	if err := st.db.QueryRowContext(ctx, `SELECT state FROM quota_units WHERE unit_id='u_v2_1'`).Scan(&quState); err != nil || quState != "used" {
		t.Fatalf("quota_units after upgrade = %q (err=%v), want used", quState, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// 3. Even AFTER upgrading to v3 via serve Open, ApplyTrialMigration MUST STILL reject it
	// because it is NOT a trial_migration DB!
	_, applyErr2 := ApplyTrialMigration(ctx, v2Path, "", kr, TrialMigrationBatch{
		PlanID:        "mp1_test_v3_serve_reject",
		PolicyVersion: "m06-v2",
		SourceSHA256:  "00",
		CountsJSON:    "{}",
	})
	if !errors.Is(applyErr2, ErrTargetExistingNonTrialDB) {
		t.Fatalf("expected ErrTargetExistingNonTrialDB on v3 serve DB, got %v", applyErr2)
	}
}
