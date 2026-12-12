package store

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var (
	ErrRevisionConflict       = errors.New("store: subject revision conflict")
	ErrUseRequiredForFullIP   = errors.New("store: active general use grant is required before enabling full_ip")
	ErrInvalidGrantPermission = errors.New("store: unsupported grant permission for management operation")
	ErrInvalidTelegramID      = errors.New("store: invalid telegram identity id")
	ErrInvalidGrantParameter  = errors.New("store: invalid grant change parameter")
	ErrDBNotInitialized       = errors.New("store: database is not initialized with encrypted identity key checks")
	ErrStoreClosed            = errors.New("store: database is closed")
)

func (s *Store) activeDB() (*sql.DB, error) {
	if s == nil {
		return nil, ErrStoreClosed
	}
	s.mu.Lock()
	db := s.db
	s.mu.Unlock()
	if db == nil {
		return nil, ErrStoreClosed
	}
	return db, nil
}

// GrantStatus represents the live persisted & UTC-evaluated status of a single permission grant.
type GrantStatus struct {
	Present   bool
	Enabled   bool
	Effective bool
	Source    string
	ExpiresAt *time.Time // UTC
	Revision  int64
}

// TelegramGrantState represents the live SQLite authorization state of a personal Telegram numeric UID.
type TelegramGrantState struct {
	Exists           bool
	IdentityID       string
	OwnerNamespaceID string
	Revision         int64
	EvaluatedAt      time.Time // UTC timestamp captured inside the transaction when grant status was evaluated
	Admin            GrantStatus
	Use              GrantStatus
	FullIP           GrantStatus
	EffectiveUse     bool
	EffectiveFullIP  bool
}

// GroupGrantState represents the live SQLite invite-group authorization state of a negative Telegram chat ID.
type GroupGrantState struct {
	Exists           bool
	IdentityID       string
	OwnerNamespaceID string
	Revision         int64
	InviteGroup      GrantStatus
}

// GrantChangeInput specifies an atomic single-subject portal grant mutation (use or full_ip only).
type GrantChangeInput struct {
	CallerID         string
	IdempotencyKey   string
	TelegramUID      int64
	Permission       string // PermissionUse ("use") or PermissionFullIP ("full_ip") ONLY
	Enabled          bool
	ExpiresAt        *time.Time // optional; stored normalized to UTC ms
	ExpectedRevision int64
	Now              time.Time        // optional fixed timestamp for deterministic tests; ignored when NowFunc != nil
	NowFunc          func() time.Time // optional clock callback invoked inside the write tx AFTER reading current grant rows

	// Internal test hook for simulating lost-response / commit_unknown (never exposed via HTTP/CLI).
	CommitHook func(tx *sql.Tx) error
}

// GrantOperationReceipt is the sanitized receipt persisted in grant_operations.receipt_json.
// Never contains raw Telegram UID, caller Bearer token, or raw Idempotency-Key.
type GrantOperationReceipt struct {
	OperationID string  `json:"operation_id"`
	Operation   string  `json:"operation_type"`
	Permission  string  `json:"permission"`
	Enabled     bool    `json:"enabled"`
	ExpiresAt   *string `json:"expires_at,omitempty"`
	Changed     bool    `json:"changed"`
	Revision    int64   `json:"revision"`
	ReasonCode  string  `json:"reason_code"`
	CreatedAt   string  `json:"created_at"`
	ReceiptNote string  `json:"receipt_note"`
}

// GrantChangeResult is returned after atomic commit or verified idempotent replay of ChangeTelegramGrant.
type GrantChangeResult struct {
	OperationID string
	Changed     bool
	Revision    int64
	Replayed    bool
	ReasonCode  string
	Receipt     GrantOperationReceipt
}

// OwnedPrivateRule pairs a decrypted active private rule payload with its sanitized metadata.
type OwnedPrivateRule struct {
	ID               string
	OwnerIdentityID  string
	Status           string
	QuarantineReason string
	Payload          PrivateRulePayload
}

func verifyCryptoKeyRingDB(ctx context.Context, db *sql.DB, keys *CryptoKeyRing) error {
	if db == nil {
		return ErrStoreClosed
	}
	meta := make(map[string]string, 8)
	rows, err := db.QueryContext(ctx, `SELECT key, value FROM db_metadata`)
	if err != nil {
		return fmt.Errorf("store: query db_metadata: %w", err)
	}
	for rows.Next() {
		var k, v string
		if sErr := rows.Scan(&k, &v); sErr != nil {
			_ = rows.Close()
			return sErr
		}
		meta[k] = v
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if meta["data_key_id"] == "" || meta["index_key_id"] == "" || meta["data_key_check"] == "" || meta["index_key_check"] == "" {
		return ErrDBNotInitialized
	}
	if !keys.MatchesKeyChecks(meta["data_key_id"], meta["index_key_id"], meta["data_key_check"], meta["index_key_check"]) {
		return ErrTargetKeyMismatch
	}
	return nil
}

// VerifyCryptoKeyRing checks that an opened database is initialized with encrypted identity metadata
// (`db_metadata` containing key checks) and matches keys in constant time.
func (s *Store) VerifyCryptoKeyRing(ctx context.Context, keys *CryptoKeyRing) error {
	if keys == nil {
		return ErrWrongKey
	}
	db, err := s.activeDB()
	if err != nil {
		return err
	}
	return verifyCryptoKeyRingDB(ctx, db, keys)
}

// PrecheckInitializedManagementDB verifies strictly read-only (before acquiring locks or creating/upgrading
// any files) that dbPath already exists as a regular schema-v3+ SQLite database initialized with matching
// data/index key checks in `db_metadata`.
func PrecheckInitializedManagementDB(ctx context.Context, dbPath string, keys *CryptoKeyRing) error {
	if keys == nil {
		return ErrWrongKey
	}
	if strings.TrimSpace(dbPath) == "" {
		return ErrDBNotInitialized
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return fmt.Errorf("store: resolve management db_path: %w", err)
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: database file does not exist", ErrDBNotInitialized)
		}
		return fmt.Errorf("store: stat management db_path: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return ErrTargetNotRegularFile
	}

	f, err := os.Open(absPath)
	if err != nil {
		return fmt.Errorf("store: open management db read-only: %w", err)
	}
	var hdr [16]byte
	n, readErr := io.ReadFull(f, hdr[:])
	_ = f.Close()
	if readErr != nil || n < len(sqliteHeaderMagic) || !bytes.Equal(hdr[:], sqliteHeaderMagic) {
		return fmt.Errorf("%w: target is not an initialized SQLite database", ErrDBNotInitialized)
	}

	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(2000)", sqliteURIPath(absPath))
	if _, walErr := os.Lstat(absPath + "-wal"); os.IsNotExist(walErr) {
		dsn = fmt.Sprintf("file:%s?mode=ro&immutable=1&_pragma=query_only(1)", sqliteURIPath(absPath))
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("store: open management db sqlite ro: %w", err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	var hasSchemaTbl int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`,
	).Scan(&hasSchemaTbl); err != nil || hasSchemaTbl == 0 {
		return ErrDBNotInitialized
	}
	var maxVer int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&maxVer); err != nil {
		return ErrDBNotInitialized
	}
	if maxVer > CurrentSchemaVersion {
		return fmt.Errorf("%w: db=%d supported=%d", ErrSchemaVersionTooNew, maxVer, CurrentSchemaVersion)
	}
	if maxVer < 3 {
		return fmt.Errorf("%w: database schema version %d has no encrypted identity tables", ErrDBNotInitialized, maxVer)
	}

	var hasMetaTbl int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='db_metadata'`,
	).Scan(&hasMetaTbl); err != nil || hasMetaTbl == 0 {
		return ErrDBNotInitialized
	}
	return verifyCryptoKeyRingDB(ctx, db, keys)
}

// EnsureIdentityKeyMetadata initializes `db_metadata` key checks on an empty newly created database
// for synthetic isolated tests (refusing if key checks already exist with different keys).
func (s *Store) EnsureIdentityKeyMetadata(ctx context.Context, keys *CryptoKeyRing, purpose string) error {
	if keys == nil {
		return ErrWrongKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	if err := verifyCryptoKeyRingDB(ctx, s.db, keys); err == nil {
		return nil
	} else if !errors.Is(err, ErrDBNotInitialized) {
		return err
	}

	nowMs := time.Now().UTC().UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if purpose == "" {
		purpose = DBPurposeTrialMigration
	}
	entries := []struct{ k, v string }{
		{"purpose", purpose},
		{"tool_version", MigrateToolVersion},
		{"data_key_id", keys.DataKeyID()},
		{"data_key_check", keys.DataKeyCheck()},
		{"index_key_id", keys.IndexKeyID()},
		{"index_key_check", keys.IndexKeyCheck()},
		{"created_at", strconv.FormatInt(nowMs, 10)},
	}
	for _, e := range entries {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO db_metadata(key, value, updated_at) VALUES(?, ?, ?)`,
			e.k, e.v, nowMs,
		); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return enforcePrivateAuxFiles(s.dbPath)
}

func evalGrantStatus(present bool, enabled bool, source string, expiresAtMs sql.NullInt64, rev int64, nowMs int64) GrantStatus {
	gs := GrantStatus{
		Present:  present,
		Enabled:  present && enabled,
		Source:   source,
		Revision: rev,
	}
	if !present {
		return gs
	}
	if expiresAtMs.Valid {
		t := time.UnixMilli(expiresAtMs.Int64).UTC()
		gs.ExpiresAt = &t
		// Spec: `now >= expires_at` is expired (UTC).
		gs.Effective = enabled && nowMs < expiresAtMs.Int64
	} else {
		gs.Effective = enabled
	}
	return gs
}

// LookupTelegramGrantState reads live subject revision and independent grants from SQLite in a single
// read-only transaction (never uses startup cache, never creates a subject row).
// When now is zero, the current UTC time is captured inside the transaction AFTER reading the grant rows.
func (s *Store) LookupTelegramGrantState(ctx context.Context, keys *CryptoKeyRing, telegramUID int64, now time.Time) (TelegramGrantState, error) {
	if now.IsZero() {
		return s.LookupTelegramGrantStateWithClock(ctx, keys, telegramUID, nil)
	}
	fixed := now.UTC()
	return s.LookupTelegramGrantStateWithClock(ctx, keys, telegramUID, func() time.Time { return fixed })
}

// LookupTelegramGrantStateWithClock reads live subject revision and independent grants from SQLite
// in a single read-only transaction, invoking nowFn (or time.Now().UTC() when nil) strictly AFTER
// reading current grant rows so waiting on SQLite never evaluates expiry against a stale timestamp.
func (s *Store) LookupTelegramGrantStateWithClock(ctx context.Context, keys *CryptoKeyRing, telegramUID int64, nowFn func() time.Time) (TelegramGrantState, error) {
	if keys == nil {
		return TelegramGrantState{}, ErrWrongKey
	}
	if telegramUID <= 0 {
		return TelegramGrantState{}, ErrInvalidTelegramID
	}
	evalClock := func() (time.Time, int64) {
		var t time.Time
		if nowFn != nil {
			t = nowFn()
		} else {
			t = time.Now()
		}
		t = t.UTC()
		return t, t.UnixMilli()
	}
	db, err := s.activeDB()
	if err != nil {
		return TelegramGrantState{}, err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TelegramGrantState{}, err
	}
	defer func() { _ = tx.Rollback() }()

	return lookupTelegramGrantStateTx(ctx, tx, keys, telegramUID, evalClock)
}

func lookupTelegramGrantStateTx(
	ctx context.Context,
	tx *sql.Tx,
	keys *CryptoKeyRing,
	telegramUID int64,
	evalClock func() (time.Time, int64),
) (TelegramGrantState, error) {
	if keys == nil {
		return TelegramGrantState{}, ErrWrongKey
	}
	if telegramUID <= 0 {
		return TelegramGrantState{}, ErrInvalidTelegramID
	}
	lookupHMAC := keys.IndexHMAC("identity:tg_uid", strconv.FormatInt(telegramUID, 10))

	var id, ownerNS string
	var rev int64
	err := tx.QueryRowContext(ctx,
		`SELECT id, owner_namespace_id, revision FROM identities WHERE kind = ? AND lookup_hmac = ?`,
		IdentityKindTelegramUID, lookupHMAC,
	).Scan(&id, &ownerNS, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		evalAt, _ := evalClock()
		return TelegramGrantState{Exists: false, Revision: 0, EvaluatedAt: evalAt}, nil
	}
	if err != nil {
		return TelegramGrantState{}, err
	}

	type rawGrantRow struct {
		perm string
		en   bool
		src  string
		exp  sql.NullInt64
		rev  int64
	}
	rawRows := make([]rawGrantRow, 0, 3)

	rows, err := tx.QueryContext(ctx,
		`SELECT permission, enabled, source, expires_at, revision FROM grants WHERE identity_id = ?`,
		id,
	)
	if err != nil {
		return TelegramGrantState{}, err
	}
	for rows.Next() {
		var perm, src string
		var en int
		var exp sql.NullInt64
		var gRev int64
		if sErr := rows.Scan(&perm, &en, &src, &exp, &gRev); sErr != nil {
			_ = rows.Close()
			return TelegramGrantState{}, sErr
		}
		rawRows = append(rawRows, rawGrantRow{
			perm: perm,
			en:   en == 1,
			src:  src,
			exp:  exp,
			rev:  gRev,
		})
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return TelegramGrantState{}, err
	}

	// Capture evaluation timestamp strictly AFTER reading current grant rows inside the transaction.
	evalAt, nowMs := evalClock()
	state := TelegramGrantState{
		Exists:           true,
		IdentityID:       id,
		OwnerNamespaceID: ownerNS,
		Revision:         rev,
		EvaluatedAt:      evalAt,
	}
	for _, r := range rawRows {
		gs := evalGrantStatus(true, r.en, r.src, r.exp, r.rev, nowMs)
		switch r.perm {
		case PermissionAdmin:
			state.Admin = gs
		case PermissionUse:
			state.Use = gs
		case PermissionFullIP:
			state.FullIP = gs
		}
	}

	state.EffectiveUse = state.Use.Effective
	state.EffectiveFullIP = state.EffectiveUse && state.FullIP.Effective
	return state, nil
}

// LookupGroupGrantState reads live invite-group grant state for a negative Telegram group chat ID
// without ever creating a row or exposing personal use/admin/full_ip permissions.
func (s *Store) LookupGroupGrantState(ctx context.Context, keys *CryptoKeyRing, chatID int64, now time.Time) (GroupGrantState, error) {
	if keys == nil {
		return GroupGrantState{}, ErrWrongKey
	}
	if chatID >= 0 {
		return GroupGrantState{}, ErrInvalidTelegramID
	}
	lookupHMAC := keys.IndexHMAC("identity:tg_group", strconv.FormatInt(chatID, 10))

	db, err := s.activeDB()
	if err != nil {
		return GroupGrantState{}, err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return GroupGrantState{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var id, ownerNS string
	var rev int64
	err = tx.QueryRowContext(ctx,
		`SELECT id, owner_namespace_id, revision FROM identities WHERE kind = ? AND lookup_hmac = ?`,
		IdentityKindTelegramGroup, lookupHMAC,
	).Scan(&id, &ownerNS, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return GroupGrantState{Exists: false, Revision: 0}, nil
	}
	if err != nil {
		return GroupGrantState{}, err
	}

	state := GroupGrantState{
		Exists:           true,
		IdentityID:       id,
		OwnerNamespaceID: ownerNS,
		Revision:         rev,
	}

	var en int
	var src string
	var exp sql.NullInt64
	var gRev int64
	err = tx.QueryRowContext(ctx,
		`SELECT enabled, source, expires_at, revision FROM grants WHERE identity_id = ? AND permission = ?`,
		id, PermissionInviteGroup,
	).Scan(&en, &src, &exp, &gRev)
	if err == nil {
		evalAt := now
		if evalAt.IsZero() {
			evalAt = time.Now()
		}
		state.InviteGroup = evalGrantStatus(true, en == 1, src, exp, gRev, evalAt.UTC().UnixMilli())
	} else if !errors.Is(err, sql.ErrNoRows) {
		return GroupGrantState{}, err
	}
	return state, nil
}

// ListActivePrivateRulesByOwner decrypts and returns ONLY status='active' private rules belonging
// strictly to ownerIdentityID. Quarantined/disabled rules and other users' rules are never returned.
// There is intentionally no bulk cross-user plaintext read method.
func (s *Store) ListActivePrivateRulesByOwner(ctx context.Context, keys *CryptoKeyRing, ownerIdentityID string) ([]OwnedPrivateRule, error) {
	if keys == nil {
		return nil, ErrWrongKey
	}
	if strings.TrimSpace(ownerIdentityID) == "" {
		return nil, ErrNotFound
	}
	db, err := s.activeDB()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id, owner_identity_id, name_hmac, name_fold_hmac, status, quarantine_reason, payload_enc, migration_run_id, created_at, updated_at
		 FROM private_rules WHERE owner_identity_id = ? AND status = 'active' ORDER BY created_at ASC, id ASC`,
		ownerIdentityID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []OwnedPrivateRule
	for rows.Next() {
		var rec StoredPrivateRule
		if err := rows.Scan(
			&rec.ID, &rec.OwnerIdentityID, &rec.NameHMAC, &rec.NameFoldHMAC,
			&rec.Status, &rec.QuarantineReason, &rec.PayloadEnc, &rec.MigrationRunID,
			&rec.CreatedAtMs, &rec.UpdatedAtMs,
		); err != nil {
			return nil, err
		}
		payload, err := DecryptPrivateRulePayload(keys, rec)
		if err != nil {
			return nil, err
		}
		out = append(out, OwnedPrivateRule{
			ID:               rec.ID,
			OwnerIdentityID:  rec.OwnerIdentityID,
			Status:           rec.Status,
			QuarantineReason: rec.QuarantineReason,
			Payload:          *payload,
		})
	}
	return out, rows.Err()
}

// ChangeTelegramGrant atomically applies a single-subject `use` or `full_ip` grant mutation inside one
// SQLite transaction following the strict M07/M08 order:
//  1. Existing `(caller_id, idem_hash)` lookup (same body -> replay old receipt without checking revision;
//     different body -> ErrIdempotencyConflict).
//  2. New request revision check (`expected_revision`) & eligibility check (`full_ip=true` requires effective `use`).
//  3. Disabling an unknown subject does NOT create an identity row.
//  4. Revoking `use` atomically disables any active `full_ip` in the same transaction without touching `admin`,
//     private rules, or quota/task history. Re-granting `use` after revocation OR natural expiry (`!useEffectiveNow`)
//     atomically disables any stale enabled `full_ip` row in the same transaction so `use` mutations can never
//     indirectly resurrect `full_ip` (or un-quarantine rules), whereas renewing a currently-effective `use`
//     (`useEffectiveNow && newUseEffectiveNow`) preserves active `full_ip` without extending its expiry.
//  5. Revision increments ONLY on real state change; audit & idempotent receipt commit in the same transaction.
func (s *Store) ChangeTelegramGrant(ctx context.Context, keys *CryptoKeyRing, in GrantChangeInput) (GrantChangeResult, error) {
	if keys == nil {
		return GrantChangeResult{}, ErrWrongKey
	}
	callerID := strings.TrimSpace(in.CallerID)
	idemKey := strings.TrimSpace(in.IdempotencyKey)
	if callerID == "" || idemKey == "" {
		return GrantChangeResult{}, fmt.Errorf("%w: caller_id and idempotency_key are required", ErrInvalidGrantParameter)
	}
	if in.TelegramUID <= 0 {
		return GrantChangeResult{}, ErrInvalidTelegramID
	}
	if in.Permission != PermissionUse && in.Permission != PermissionFullIP {
		return GrantChangeResult{}, ErrInvalidGrantPermission
	}
	if in.ExpectedRevision < 0 {
		return GrantChangeResult{}, fmt.Errorf("%w: expected_revision must be >= 0", ErrInvalidGrantParameter)
	}
	if !in.Enabled && in.ExpiresAt != nil {
		return GrantChangeResult{}, fmt.Errorf("%w: expires_at cannot be set when disabling a grant", ErrInvalidGrantParameter)
	}

	// Do NOT fix the evaluation timestamp before acquiring s.mu and reading current grant rows
	// inside the write transaction; resolveNow is called strictly inside the transaction below.
	resolveNow := func() (time.Time, int64) {
		var t time.Time
		switch {
		case in.NowFunc != nil:
			t = in.NowFunc()
		case !in.Now.IsZero():
			t = in.Now
		default:
			t = time.Now()
		}
		t = t.UTC()
		return t, t.UnixMilli()
	}

	var reqExpMs *int64
	var reqExpStr *string
	expCanon := ""
	if in.ExpiresAt != nil {
		utcExp := in.ExpiresAt.UTC().Truncate(time.Millisecond)
		ms := utcExp.UnixMilli()
		reqExpMs = &ms
		formatted := utcExp.Format(time.RFC3339Nano)
		reqExpStr = &formatted
		expCanon = strconv.FormatInt(ms, 10)
	}

	decimalUID := strconv.FormatInt(in.TelegramUID, 10)
	lookupHMAC := keys.IndexHMAC("identity:tg_uid", decimalUID)
	idemHash := keys.IndexHMAC("grant_op:portal", callerID, idemKey)
	reqHash := keys.IndexHMAC(
		"grant_op:req",
		decimalUID,
		in.Permission,
		strconv.FormatBool(in.Enabled),
		expCanon,
		strconv.FormatInt(in.ExpectedRevision, 10),
	)

	// Pre-generate random IDs and encrypted profile BEFORE entering SQLite write transaction.
	opID, err := NewRandomID("op")
	if err != nil {
		return GrantChangeResult{}, err
	}
	newIdentityID, err := NewRandomID("id")
	if err != nil {
		return GrantChangeResult{}, err
	}
	profileJSON, err := json.Marshal(IdentityProfile{
		Kind:        IdentityKindTelegramUID,
		TelegramUID: decimalUID,
	})
	if err != nil {
		return GrantChangeResult{}, err
	}
	newProfileEnc, err := keys.Encrypt(profileJSON, CipherAAD{
		ObjectKind: "identity",
		RecordID:   newIdentityID,
		OwnerID:    newIdentityID,
		Field:      "profile_enc",
	})
	if err != nil {
		return GrantChangeResult{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return GrantChangeResult{}, ErrStoreClosed
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Step 1: Check existing idempotency key for this caller BEFORE revision or business validation.
	var storedOpID, storedReqHash, storedReason, storedReceiptJSON string
	var storedChanged int
	var storedRev int64
	err = tx.QueryRowContext(ctx,
		`SELECT id, request_hash, changed, result_revision, reason_code, receipt_json
		 FROM grant_operations WHERE caller_id = ? AND idem_hash = ?`,
		callerID, idemHash,
	).Scan(&storedOpID, &storedReqHash, &storedChanged, &storedRev, &storedReason, &storedReceiptJSON)
	if err == nil {
		if subtle.ConstantTimeCompare([]byte(storedReqHash), []byte(reqHash)) != 1 {
			return GrantChangeResult{}, ErrIdempotencyConflict
		}
		var rc GrantOperationReceipt
		_ = json.Unmarshal([]byte(storedReceiptJSON), &rc)
		return GrantChangeResult{
			OperationID: storedOpID,
			Changed:     storedChanged == 1,
			Revision:    storedRev,
			Replayed:    true,
			ReasonCode:  storedReason,
			Receipt:     rc,
		}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
	}

	// Step 2: Lookup subject inside write transaction.
	var identityID string
	var currentRev int64
	subjectExists := true
	err = tx.QueryRowContext(ctx,
		`SELECT id, revision FROM identities WHERE kind = ? AND lookup_hmac = ?`,
		IdentityKindTelegramUID, lookupHMAC,
	).Scan(&identityID, &currentRev)
	if errors.Is(err, sql.ErrNoRows) {
		subjectExists = false
		currentRev = 0
	} else if err != nil {
		return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
	}

	if in.ExpectedRevision != currentRev {
		return GrantChangeResult{}, ErrRevisionConflict
	}

	changed := false
	resultRev := currentRev
	reasonCode := "noop_unchanged"
	opType := fmt.Sprintf("portal_grant_%s_%s", in.Permission, boolVerb(in.Enabled))
	var auditIdentityID sql.NullString
	var now time.Time
	var nowMs int64

	if !subjectExists {
		// Capture timestamp inside the write transaction after confirming subject absence.
		now, nowMs = resolveNow()
		if !in.Enabled {
			// Disabling an unknown subject MUST NOT create an identity row.
			changed = false
			resultRev = 0
			reasonCode = "noop_unknown_subject"
		} else if in.Permission == PermissionFullIP {
			// Cannot enable full_ip when subject has no active general use grant.
			return GrantChangeResult{}, ErrUseRequiredForFullIP
		} else {
			// PermissionUse + Enabled=true on unknown subject -> create numeric identity & grant use.
			identityID = newIdentityID
			auditIdentityID = sql.NullString{String: identityID, Valid: true}
			resultRev = 1
			changed = true
			reasonCode = "created_and_granted_use"
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO identities(id, kind, lookup_hmac, owner_namespace_id, revision, profile_enc, source, migration_run_id, created_at, updated_at)
				 VALUES(?, ?, ?, ?, 1, ?, 'portal', NULL, ?, ?)`,
				identityID, IdentityKindTelegramUID, lookupHMAC, "tg:"+identityID, newProfileEnc, nowMs, nowMs,
			); err != nil {
				return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO grants(identity_id, permission, enabled, source, expires_at, revision, migration_run_id, created_at, updated_at)
				 VALUES(?, ?, 1, 'portal', ?, 1, NULL, ?, ?)`,
				identityID, PermissionUse, nullInt64FromPtr(reqExpMs), nowMs, nowMs,
			); err != nil {
				return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
			}
		}
	} else {
		auditIdentityID = sql.NullString{String: identityID, Valid: true}
		// Load existing use and full_ip grants inside tx.
		type gRow struct {
			present bool
			enabled bool
			exp     *int64
		}
		var useRow, fullIPRow gRow
		rows, qErr := tx.QueryContext(ctx,
			`SELECT permission, enabled, expires_at FROM grants WHERE identity_id = ? AND permission IN (?, ?)`,
			identityID, PermissionUse, PermissionFullIP,
		)
		if qErr != nil {
			return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", qErr)
		}
		for rows.Next() {
			var perm string
			var en int
			var exp sql.NullInt64
			if sErr := rows.Scan(&perm, &en, &exp); sErr != nil {
				_ = rows.Close()
				return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", sErr)
			}
			var expPtr *int64
			if exp.Valid {
				v := exp.Int64
				expPtr = &v
			}
			if perm == PermissionUse {
				useRow = gRow{present: true, enabled: en == 1, exp: expPtr}
			} else if perm == PermissionFullIP {
				fullIPRow = gRow{present: true, enabled: en == 1, exp: expPtr}
			}
		}
		_ = rows.Close()
		if rErr := rows.Err(); rErr != nil {
			return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", rErr)
		}

		// Capture actual decision timestamp strictly AFTER acquiring the write lock and reading
		// the current grant rows inside this transaction, so requests queued across expiry evaluate
		// against post-wait live UTC time.
		now, nowMs = resolveNow()
		useEffectiveNow := useRow.present && useRow.enabled && (useRow.exp == nil || nowMs < *useRow.exp)

		switch in.Permission {
		case PermissionUse:
			if in.Enabled {
				// Distinguish active in-validity renewal (`useEffectiveNow && newUseEffectiveNow`) from
				// re-granting `use` after revocation or natural expiry (`!useEffectiveNow`):
				// re-granting an expired/inactive `use` MUST atomically disable any stale `full_ip` row
				// in the same transaction so enabling `use` can never indirectly resurrect `full_ip`.
				fullIPActiveFlag := fullIPRow.present && fullIPRow.enabled
				newUseEffectiveNow := reqExpMs == nil || nowMs < *reqExpMs
				clearStaleFullIP := fullIPActiveFlag && (!useEffectiveNow || !newUseEffectiveNow)
				if !useRow.present || !useRow.enabled || !optInt64Equal(useRow.exp, reqExpMs) || clearStaleFullIP {
					changed = true
					resultRev = currentRev + 1
					switch {
					case clearStaleFullIP && !useEffectiveNow:
						reasonCode = "regranted_use_and_cleared_stale_full_ip"
					case clearStaleFullIP:
						reasonCode = "granted_use_and_cleared_full_ip"
					case useEffectiveNow:
						reasonCode = "renewed_use"
					case useRow.present && useRow.enabled && !useEffectiveNow:
						reasonCode = "regranted_use_after_expiry"
					default:
						reasonCode = "granted_use"
					}
					if err := updateIdentityRevisionTx(ctx, tx, identityID, resultRev, nowMs); err != nil {
						return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
					}
					if err := upsertGrantTx(ctx, tx, identityID, PermissionUse, true, "portal", reqExpMs, resultRev, nowMs); err != nil {
						return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
					}
					if clearStaleFullIP {
						if err := upsertGrantTx(ctx, tx, identityID, PermissionFullIP, false, "portal_cascade_use_expired_regrant", nil, resultRev, nowMs); err != nil {
							return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
						}
					}
				} else {
					reasonCode = "noop_use_already_enabled"
				}
			} else {
				// Revoking use: atomically also disable active full_ip in the same transaction!
				// Never touch admin or invite_group grants, never delete private_rules or quota history.
				useActiveFlag := useRow.present && useRow.enabled
				fullIPActiveFlag := fullIPRow.present && fullIPRow.enabled
				if useActiveFlag || fullIPActiveFlag {
					changed = true
					resultRev = currentRev + 1
					reasonCode = "revoked_use"
					if fullIPActiveFlag {
						reasonCode = "revoked_use_and_cascaded_full_ip"
					}
					if err := updateIdentityRevisionTx(ctx, tx, identityID, resultRev, nowMs); err != nil {
						return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
					}
					if err := upsertGrantTx(ctx, tx, identityID, PermissionUse, false, "portal", nil, resultRev, nowMs); err != nil {
						return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
					}
					if fullIPActiveFlag {
						if err := upsertGrantTx(ctx, tx, identityID, PermissionFullIP, false, "portal_cascade_use_revoke", nil, resultRev, nowMs); err != nil {
							return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
						}
					}
				} else {
					reasonCode = "noop_use_already_disabled"
				}
			}
		case PermissionFullIP:
			if in.Enabled {
				if !useEffectiveNow {
					return GrantChangeResult{}, ErrUseRequiredForFullIP
				}
				if !fullIPRow.present || !fullIPRow.enabled || !optInt64Equal(fullIPRow.exp, reqExpMs) {
					changed = true
					resultRev = currentRev + 1
					reasonCode = "granted_full_ip"
					if err := updateIdentityRevisionTx(ctx, tx, identityID, resultRev, nowMs); err != nil {
						return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
					}
					if err := upsertGrantTx(ctx, tx, identityID, PermissionFullIP, true, "portal", reqExpMs, resultRev, nowMs); err != nil {
						return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
					}
				} else {
					reasonCode = "noop_full_ip_already_enabled"
				}
			} else {
				if fullIPRow.present && fullIPRow.enabled {
					changed = true
					resultRev = currentRev + 1
					reasonCode = "revoked_full_ip"
					if err := updateIdentityRevisionTx(ctx, tx, identityID, resultRev, nowMs); err != nil {
						return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
					}
					if err := upsertGrantTx(ctx, tx, identityID, PermissionFullIP, false, "portal", nil, resultRev, nowMs); err != nil {
						return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
					}
				} else {
					reasonCode = "noop_full_ip_already_disabled"
				}
			}
		}
	}

	receipt := GrantOperationReceipt{
		OperationID: opID,
		Operation:   opType,
		Permission:  in.Permission,
		Enabled:     in.Enabled,
		ExpiresAt:   reqExpStr,
		Changed:     changed,
		Revision:    resultRev,
		ReasonCode:  reasonCode,
		CreatedAt:   now.Format(time.RFC3339Nano),
		ReceiptNote: "收据仅反映该操作提交时的历史结果，不代表主体当前的实时授权状态",
	}
	receiptBytes, err := json.Marshal(receipt)
	if err != nil {
		return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
	}

	changedInt := 0
	if changed {
		changedInt = 1
	}
	enInt := int64(0)
	if in.Enabled {
		enInt = 1
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO grant_operations(id, caller_id, idem_hash, request_hash, operation_type, identity_id, permission, enabled, expires_at, changed, result_revision, reason_code, receipt_json, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		opID, callerID, idemHash, reqHash, opType, auditIdentityID,
		in.Permission, sql.NullInt64{Int64: enInt, Valid: true}, nullInt64FromPtr(reqExpMs),
		changedInt, resultRev, reasonCode, string(receiptBytes), nowMs,
	); err != nil {
		return GrantChangeResult{}, wrapTxErr(ctx, "change_telegram_grant", err)
	}

	var commitErr error
	if in.CommitHook != nil {
		commitErr = in.CommitHook(tx)
	} else {
		commitErr = tx.Commit()
	}
	if commitErr != nil {
		return GrantChangeResult{}, wrapCommitErr("change_telegram_grant", commitErr)
	}

	_ = enforcePrivateAuxFiles(s.dbPath)

	return GrantChangeResult{
		OperationID: opID,
		Changed:     changed,
		Revision:    resultRev,
		Replayed:    false,
		ReasonCode:  reasonCode,
		Receipt:     receipt,
	}, nil
}

// GetGrantOperationReceipt looks up a previously committed portal grant operation receipt
// strictly scoped to the same callerID and Idempotency-Key. Returns ErrNotFound if absent.
func (s *Store) GetGrantOperationReceipt(ctx context.Context, keys *CryptoKeyRing, callerID, idempotencyKey string) (GrantOperationReceipt, error) {
	if keys == nil {
		return GrantOperationReceipt{}, ErrWrongKey
	}
	callerID = strings.TrimSpace(callerID)
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if callerID == "" || idempotencyKey == "" {
		return GrantOperationReceipt{}, ErrNotFound
	}
	idemHash := keys.IndexHMAC("grant_op:portal", callerID, idempotencyKey)
	db, err := s.activeDB()
	if err != nil {
		return GrantOperationReceipt{}, err
	}
	var receiptJSON string
	err = db.QueryRowContext(ctx,
		`SELECT receipt_json FROM grant_operations WHERE caller_id = ? AND idem_hash = ?`,
		callerID, idemHash,
	).Scan(&receiptJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return GrantOperationReceipt{}, ErrNotFound
	}
	if err != nil {
		return GrantOperationReceipt{}, err
	}
	var rc GrantOperationReceipt
	if err := json.Unmarshal([]byte(receiptJSON), &rc); err != nil {
		return GrantOperationReceipt{}, err
	}
	return rc, nil
}

func updateIdentityRevisionTx(ctx context.Context, tx *sql.Tx, identityID string, newRev, nowMs int64) error {
	res, err := tx.ExecContext(ctx,
		`UPDATE identities SET revision = ?, updated_at = ? WHERE id = ?`,
		newRev, nowMs, identityID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrRevisionConflict
	}
	return nil
}

func upsertGrantTx(ctx context.Context, tx *sql.Tx, identityID, perm string, enabled bool, source string, expiresAtMs *int64, rev, nowMs int64) error {
	en := 0
	if enabled {
		en = 1
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO grants(identity_id, permission, enabled, source, expires_at, revision, migration_run_id, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, NULL, ?, ?)
		 ON CONFLICT(identity_id, permission) DO UPDATE SET
			enabled = excluded.enabled,
			source = excluded.source,
			expires_at = excluded.expires_at,
			revision = excluded.revision,
			updated_at = excluded.updated_at`,
		identityID, perm, en, source, nullInt64FromPtr(expiresAtMs), rev, nowMs, nowMs,
	)
	return err
}

func nullInt64FromPtr(p *int64) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{Valid: false}
	}
	return sql.NullInt64{Int64: *p, Valid: true}
}

func optInt64Equal(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func boolVerb(enabled bool) string {
	if enabled {
		return "enable"
	}
	return "disable"
}
