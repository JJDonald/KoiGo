package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	// Sanitized Telegram session receipt states (M12).
	TelegramSessionStateSelecting          = "selecting"
	TelegramSessionStateAwaitingConfirm    = "awaiting_confirm"
	TelegramSessionStateConfirming         = "confirming"
	TelegramSessionStateConfirmedPreview   = "confirmed_preview"
	TelegramSessionStateCancelled          = "cancelled"
	TelegramSessionStateExpired            = "expired"
	TelegramSessionStateSuperseded         = "superseded"
	TelegramSessionStateRestartInvalidated = "restart_invalidated"

	// Sanitized Telegram delivery statuses independent of task lifecycle (§3.4).
	TelegramDeliveryPending    = "pending"
	TelegramDeliverySent       = "sent"
	TelegramDeliveryFailed     = "failed"
	TelegramDeliveryUnknown    = "unknown"
	TelegramDeliverySuppressed = "suppressed"
)

var (
	ErrInvalidTelegramCursor  = errors.New("store: invalid telegram cursor parameters")
	ErrInvalidTelegramReceipt = errors.New("store: invalid telegram receipt parameters")
)

const maxTelegramTokenLen = 128

// TelegramBotCursor tracks the sanitized per-bot getUpdates polling cursor.
// BotKeyHash is a keyed hash of the bot identity, never a raw Bot token or raw Bot ID.
type TelegramBotCursor struct {
	BotKeyHash   string
	NextOffset   int64
	LastUpdateID int64
	UpdatedAt    time.Time
}

// TelegramUpdateReceipt records deduplication metadata for a single Telegram update_id
// without storing any raw Telegram Update JSON, raw UIDs, chat IDs, URLs, or payloads.
type TelegramUpdateReceipt struct {
	BotKeyHash string
	UpdateID   int64
	UpdateKind string
	Outcome    string
	CreatedAt  time.Time
}

// TelegramCallbackReceipt records deduplication metadata for a single callback_query.id
// independently of update_id.
type TelegramCallbackReceipt struct {
	BotKeyHash     string
	CallbackIDHash string
	SessionID      string
	Revision       int64
	Outcome        string
	CreatedAt      time.Time
}

// TelegramSessionReceipt records minimal sanitized interactive session state, revision,
// opaque logical key hash, and independent delivery status for restart-safe verification.
type TelegramSessionReceipt struct {
	BotKeyHash     string
	SessionID      string
	OwnerID        string
	ScopeHash      string
	Revision       int64
	State          string
	LogicalKeyHash string
	DeliveryStatus string
	ExpiresAt      time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

func isValidTelegramSessionState(state string) bool {
	switch state {
	case TelegramSessionStateSelecting,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramSessionStateConfirmedPreview,
		TelegramSessionStateCancelled,
		TelegramSessionStateExpired,
		TelegramSessionStateSuperseded,
		TelegramSessionStateRestartInvalidated:
		return true
	default:
		return false
	}
}

func isValidTelegramDeliveryStatus(status string) bool {
	switch status {
	case TelegramDeliveryPending,
		TelegramDeliverySent,
		TelegramDeliveryFailed,
		TelegramDeliveryUnknown,
		TelegramDeliverySuppressed:
		return true
	default:
		return false
	}
}

// isSafeSanitizedToken guards sanitized receipt/hash/code columns against accidentally persisting
// raw JSON updates, URLs, Bot API paths, whitespace text, control characters, or non-ASCII names.
func isSafeSanitizedToken(val string, maxLen int) bool {
	if len(val) == 0 || len(val) > maxLen {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '/', '\\', '?', '&', '=', '{', '}', '[', ']', '"', '\'', '<', '>', ';', ',':
			return false
		}
	}
	return true
}

func resolveUTCUnixMilli(t time.Time, fallback time.Time) int64 {
	if !t.IsZero() {
		return t.UTC().UnixMilli()
	}
	return fallback.UTC().UnixMilli()
}

func timeToUnixMilliOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().UnixMilli()
}

func unixMilliToTime(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

// GetTelegramBotCursor returns the persisted polling cursor for botKeyHash.
func (s *Store) GetTelegramBotCursor(ctx context.Context, botKeyHash string) (TelegramBotCursor, bool, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return TelegramBotCursor{}, false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramCursor)
	}
	db, err := s.activeDB()
	if err != nil {
		return TelegramBotCursor{}, false, err
	}

	var cur TelegramBotCursor
	var updatedAtMs int64
	err = db.QueryRowContext(ctx,
		`SELECT bot_key_hash, next_offset, last_update_id, updated_at
		 FROM telegram_bot_cursors
		 WHERE bot_key_hash = ?`,
		botKeyHash,
	).Scan(&cur.BotKeyHash, &cur.NextOffset, &cur.LastUpdateID, &updatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return TelegramBotCursor{}, false, nil
	}
	if err != nil {
		return TelegramBotCursor{}, false, err
	}
	cur.UpdatedAt = unixMilliToTime(updatedAtMs)
	return cur, true, nil
}

// SaveTelegramBotCursor persists or explicitly resets the polling cursor for a bot.
// Negative next_offset or last_update_id values are always rejected.
func (s *Store) SaveTelegramBotCursor(ctx context.Context, cur TelegramBotCursor) error {
	if !isSafeSanitizedToken(cur.BotKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramCursor)
	}
	if cur.NextOffset < 0 {
		return fmt.Errorf("%w: next_offset must be >= 0", ErrInvalidTelegramCursor)
	}
	if cur.LastUpdateID < 0 {
		return fmt.Errorf("%w: last_update_id must be >= 0", ErrInvalidTelegramCursor)
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	nowMs := resolveUTCUnixMilli(cur.UpdatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "save_telegram_bot_cursor", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO telegram_bot_cursors(bot_key_hash, next_offset, last_update_id, updated_at)
		 VALUES(?, ?, ?, ?)
		 ON CONFLICT(bot_key_hash) DO UPDATE SET
		     next_offset = excluded.next_offset,
		     last_update_id = excluded.last_update_id,
		     updated_at = excluded.updated_at`,
		cur.BotKeyHash, cur.NextOffset, cur.LastUpdateID, nowMs,
	); err != nil {
		return wrapTxErr(ctx, "save_telegram_bot_cursor", err)
	}

	if err := tx.Commit(); err != nil {
		return wrapCommitErr("save_telegram_bot_cursor", err)
	}
	return nil
}

// HasTelegramUpdateReceipt checks whether (botKeyHash, updateID) has already been recorded.
func (s *Store) HasTelegramUpdateReceipt(ctx context.Context, botKeyHash string, updateID int64) (bool, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if updateID < 0 {
		return false, fmt.Errorf("%w: update_id must be >= 0", ErrInvalidTelegramReceipt)
	}
	db, err := s.activeDB()
	if err != nil {
		return false, err
	}

	var exists int
	err = db.QueryRowContext(ctx,
		`SELECT 1 FROM telegram_update_receipts WHERE bot_key_hash = ? AND update_id = ?`,
		botKeyHash, updateID,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func validateUpdateReceipt(rec TelegramUpdateReceipt) error {
	if !isSafeSanitizedToken(rec.BotKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if rec.UpdateID < 0 {
		return fmt.Errorf("%w: update_id must be >= 0", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.UpdateKind, maxTelegramTokenLen) {
		return fmt.Errorf("%w: update_kind is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.Outcome, maxTelegramTokenLen) {
		return fmt.Errorf("%w: outcome is invalid", ErrInvalidTelegramReceipt)
	}
	return nil
}

// RecordTelegramUpdateReceipt atomically deduplicates and inserts a sanitized update receipt.
// Returns inserted=true only on the first recording of (bot_key_hash, update_id).
func (s *Store) RecordTelegramUpdateReceipt(ctx context.Context, rec TelegramUpdateReceipt) (inserted bool, err error) {
	if err := validateUpdateReceipt(rec); err != nil {
		return false, err
	}
	if s == nil {
		return false, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, ErrStoreClosed
	}

	createdAtMs := resolveUTCUnixMilli(rec.CreatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_update_receipt", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO telegram_update_receipts(bot_key_hash, update_id, update_kind, outcome, created_at)
		 VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(bot_key_hash, update_id) DO NOTHING`,
		rec.BotKeyHash, rec.UpdateID, rec.UpdateKind, rec.Outcome, createdAtMs,
	)
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_update_receipt", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_update_receipt", err)
	}

	if err := tx.Commit(); err != nil {
		return false, wrapCommitErr("record_telegram_update_receipt", err)
	}
	return affected == 1, nil
}

// RecordTelegramUpdateAndAdvanceCursor atomically records an update receipt and updates the
// bot polling cursor in a single SQLite write transaction.
// When allowReset is false, next_offset and last_update_id advance strictly monotonically.
// When allowReset is true and the update is newly recorded, next_offset and last_update_id may
// reset to accommodate Telegram post-idle update_id re-randomization; duplicate updates never
// regress an already-advanced cursor.
func (s *Store) RecordTelegramUpdateAndAdvanceCursor(ctx context.Context, rec TelegramUpdateReceipt, nextOffset int64, allowReset bool) (inserted bool, err error) {
	if err := validateUpdateReceipt(rec); err != nil {
		return false, err
	}
	if nextOffset < 0 {
		return false, fmt.Errorf("%w: next_offset must be >= 0", ErrInvalidTelegramCursor)
	}
	if s == nil {
		return false, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, ErrStoreClosed
	}

	nowMs := resolveUTCUnixMilli(rec.CreatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_update_and_cursor", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO telegram_update_receipts(bot_key_hash, update_id, update_kind, outcome, created_at)
		 VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(bot_key_hash, update_id) DO NOTHING`,
		rec.BotKeyHash, rec.UpdateID, rec.UpdateKind, rec.Outcome, nowMs,
	)
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_update_and_cursor", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_update_and_cursor", err)
	}
	inserted = affected == 1

	var curNextOffset, curLastUpdateID int64
	err = tx.QueryRowContext(ctx,
		`SELECT next_offset, last_update_id FROM telegram_bot_cursors WHERE bot_key_hash = ?`,
		rec.BotKeyHash,
	).Scan(&curNextOffset, &curLastUpdateID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_bot_cursors(bot_key_hash, next_offset, last_update_id, updated_at)
			 VALUES(?, ?, ?, ?)`,
			rec.BotKeyHash, nextOffset, rec.UpdateID, nowMs,
		); err != nil {
			return false, wrapTxErr(ctx, "record_telegram_update_and_cursor", err)
		}
	case err != nil:
		return false, wrapTxErr(ctx, "record_telegram_update_and_cursor", err)
	default:
		if allowReset && inserted {
			if _, err := tx.ExecContext(ctx,
				`UPDATE telegram_bot_cursors
				 SET next_offset = ?, last_update_id = ?, updated_at = ?
				 WHERE bot_key_hash = ?`,
				nextOffset, rec.UpdateID, nowMs, rec.BotKeyHash,
			); err != nil {
				return false, wrapTxErr(ctx, "record_telegram_update_and_cursor", err)
			}
		} else {
			newNextOffset := curNextOffset
			if nextOffset > newNextOffset {
				newNextOffset = nextOffset
			}
			newLastUpdateID := curLastUpdateID
			if rec.UpdateID > newLastUpdateID {
				newLastUpdateID = rec.UpdateID
			}
			if newNextOffset != curNextOffset || newLastUpdateID != curLastUpdateID {
				if _, err := tx.ExecContext(ctx,
					`UPDATE telegram_bot_cursors
					 SET next_offset = ?, last_update_id = ?, updated_at = ?
					 WHERE bot_key_hash = ?`,
					newNextOffset, newLastUpdateID, nowMs, rec.BotKeyHash,
				); err != nil {
					return false, wrapTxErr(ctx, "record_telegram_update_and_cursor", err)
				}
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return false, wrapCommitErr("record_telegram_update_and_cursor", err)
	}
	return inserted, nil
}

// RecordTelegramCallbackReceipt atomically deduplicates a callback_query.id hash for a bot,
// completely independent of update_id deduplication.
func (s *Store) RecordTelegramCallbackReceipt(ctx context.Context, rec TelegramCallbackReceipt) (inserted bool, err error) {
	if !isSafeSanitizedToken(rec.BotKeyHash, maxTelegramTokenLen) {
		return false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.CallbackIDHash, maxTelegramTokenLen) {
		return false, fmt.Errorf("%w: callback_id_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if rec.SessionID != "" && !isSafeSanitizedToken(rec.SessionID, maxTelegramTokenLen) {
		return false, fmt.Errorf("%w: session_id is invalid", ErrInvalidTelegramReceipt)
	}
	if rec.Revision < 0 {
		return false, fmt.Errorf("%w: revision must be >= 0", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.Outcome, maxTelegramTokenLen) {
		return false, fmt.Errorf("%w: outcome is invalid", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return false, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, ErrStoreClosed
	}

	createdAtMs := resolveUTCUnixMilli(rec.CreatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_callback_receipt", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO telegram_callback_receipts(bot_key_hash, callback_id_hash, session_id, revision, outcome, created_at)
		 VALUES(?, ?, ?, ?, ?, ?)
		 ON CONFLICT(bot_key_hash, callback_id_hash) DO NOTHING`,
		rec.BotKeyHash, rec.CallbackIDHash, rec.SessionID, rec.Revision, rec.Outcome, createdAtMs,
	)
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_callback_receipt", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, wrapTxErr(ctx, "record_telegram_callback_receipt", err)
	}

	if err := tx.Commit(); err != nil {
		return false, wrapCommitErr("record_telegram_callback_receipt", err)
	}
	return affected == 1, nil
}

// UpsertTelegramSessionReceipt inserts or updates a sanitized session receipt row.
// On update, the original created_at timestamp is preserved.
func (s *Store) UpsertTelegramSessionReceipt(ctx context.Context, rec TelegramSessionReceipt) error {
	if !isSafeSanitizedToken(rec.BotKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.SessionID, maxTelegramTokenLen) {
		return fmt.Errorf("%w: session_id is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.OwnerID, maxTelegramTokenLen) {
		return fmt.Errorf("%w: owner_id is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.ScopeHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: scope_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if rec.Revision < 1 {
		return fmt.Errorf("%w: revision must be >= 1", ErrInvalidTelegramReceipt)
	}
	if !isValidTelegramSessionState(rec.State) {
		return fmt.Errorf("%w: unsupported session state", ErrInvalidTelegramReceipt)
	}
	if rec.LogicalKeyHash != "" && !isSafeSanitizedToken(rec.LogicalKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: logical_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	deliveryStatus := rec.DeliveryStatus
	if deliveryStatus == "" {
		deliveryStatus = TelegramDeliveryPending
	}
	if !isValidTelegramDeliveryStatus(deliveryStatus) {
		return fmt.Errorf("%w: unsupported delivery_status", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	now := time.Now().UTC()
	updatedAtMs := resolveUTCUnixMilli(rec.UpdatedAt, now)
	createdAtMs := updatedAtMs
	if !rec.CreatedAt.IsZero() {
		createdAtMs = rec.CreatedAt.UTC().UnixMilli()
	}
	expiresAtMs := timeToUnixMilliOrZero(rec.ExpiresAt)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "upsert_telegram_session_receipt", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO telegram_session_receipts(
		     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
		     logical_key_hash, delivery_status, expires_at, created_at, updated_at
		 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(bot_key_hash, session_id) DO UPDATE SET
		     owner_id = excluded.owner_id,
		     scope_hash = excluded.scope_hash,
		     revision = excluded.revision,
		     state = excluded.state,
		     logical_key_hash = excluded.logical_key_hash,
		     delivery_status = excluded.delivery_status,
		     expires_at = excluded.expires_at,
		     updated_at = excluded.updated_at`,
		rec.BotKeyHash, rec.SessionID, rec.OwnerID, rec.ScopeHash, rec.Revision, rec.State,
		rec.LogicalKeyHash, deliveryStatus, expiresAtMs, createdAtMs, updatedAtMs,
	); err != nil {
		return wrapTxErr(ctx, "upsert_telegram_session_receipt", err)
	}

	if err := tx.Commit(); err != nil {
		return wrapCommitErr("upsert_telegram_session_receipt", err)
	}
	return nil
}

func scanSessionReceipt(q rowQuerier, ctx context.Context, botKeyHash, sessionID string) (TelegramSessionReceipt, bool, error) {
	var rec TelegramSessionReceipt
	var expiresAtMs, createdAtMs, updatedAtMs int64
	err := q.QueryRowContext(ctx,
		`SELECT bot_key_hash, session_id, owner_id, scope_hash, revision, state,
		        logical_key_hash, delivery_status, expires_at, created_at, updated_at
		 FROM telegram_session_receipts
		 WHERE bot_key_hash = ? AND session_id = ?`,
		botKeyHash, sessionID,
	).Scan(
		&rec.BotKeyHash, &rec.SessionID, &rec.OwnerID, &rec.ScopeHash,
		&rec.Revision, &rec.State, &rec.LogicalKeyHash, &rec.DeliveryStatus,
		&expiresAtMs, &createdAtMs, &updatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return TelegramSessionReceipt{}, false, nil
	}
	if err != nil {
		return TelegramSessionReceipt{}, false, err
	}
	rec.ExpiresAt = unixMilliToTime(expiresAtMs)
	rec.CreatedAt = unixMilliToTime(createdAtMs)
	rec.UpdatedAt = unixMilliToTime(updatedAtMs)
	return rec, true, nil
}

// GetTelegramSessionReceipt retrieves a persisted sanitized session receipt by (botKeyHash, sessionID).
func (s *Store) GetTelegramSessionReceipt(ctx context.Context, botKeyHash, sessionID string) (TelegramSessionReceipt, bool, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return TelegramSessionReceipt{}, false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(sessionID, maxTelegramTokenLen) {
		return TelegramSessionReceipt{}, false, fmt.Errorf("%w: session_id is invalid", ErrInvalidTelegramReceipt)
	}
	db, err := s.activeDB()
	if err != nil {
		return TelegramSessionReceipt{}, false, err
	}
	return scanSessionReceipt(db, ctx, botKeyHash, sessionID)
}

// CompareAndSwapTelegramSessionReceipt atomically transitions a session receipt when its stored
// revision matches expectedRev. If next.Revision is 0, it defaults to expectedRev+1; otherwise
// next.Revision must be strictly greater than expectedRev so concurrent callers cannot both win.
// OwnerID and ScopeHash are immutable session bindings; omitted optional fields (OwnerID,
// ScopeHash, LogicalKeyHash, DeliveryStatus, ExpiresAt) inherit the existing row's values.
func (s *Store) CompareAndSwapTelegramSessionReceipt(
	ctx context.Context,
	botKeyHash, sessionID string,
	expectedRev int64,
	next TelegramSessionReceipt,
) (swapped bool, current TelegramSessionReceipt, err error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(sessionID, maxTelegramTokenLen) {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: session_id is invalid", ErrInvalidTelegramReceipt)
	}
	if expectedRev < 1 {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: expected_revision must be >= 1", ErrInvalidTelegramReceipt)
	}
	if next.BotKeyHash != "" && next.BotKeyHash != botKeyHash {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: next.bot_key_hash mismatch", ErrInvalidTelegramReceipt)
	}
	if next.SessionID != "" && next.SessionID != sessionID {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: next.session_id mismatch", ErrInvalidTelegramReceipt)
	}
	nextRev := next.Revision
	if nextRev == 0 {
		nextRev = expectedRev + 1
	} else if nextRev <= expectedRev {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: next.revision must be > expected_revision", ErrInvalidTelegramReceipt)
	}
	if !isValidTelegramSessionState(next.State) {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: unsupported session state", ErrInvalidTelegramReceipt)
	}
	if next.OwnerID != "" && !isSafeSanitizedToken(next.OwnerID, maxTelegramTokenLen) {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: owner_id is invalid", ErrInvalidTelegramReceipt)
	}
	if next.ScopeHash != "" && !isSafeSanitizedToken(next.ScopeHash, maxTelegramTokenLen) {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: scope_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if next.LogicalKeyHash != "" && !isSafeSanitizedToken(next.LogicalKeyHash, maxTelegramTokenLen) {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: logical_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if next.DeliveryStatus != "" && !isValidTelegramDeliveryStatus(next.DeliveryStatus) {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: unsupported delivery_status", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return false, TelegramSessionReceipt{}, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, TelegramSessionReceipt{}, ErrStoreClosed
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, TelegramSessionReceipt{}, wrapTxErr(ctx, "cas_telegram_session_receipt", err)
	}
	defer func() { _ = tx.Rollback() }()

	existing, found, err := scanSessionReceipt(tx, ctx, botKeyHash, sessionID)
	if err != nil {
		return false, TelegramSessionReceipt{}, wrapTxErr(ctx, "cas_telegram_session_receipt", err)
	}
	if !found {
		return false, TelegramSessionReceipt{}, nil
	}
	if existing.Revision != expectedRev {
		return false, existing, nil
	}
	if next.OwnerID != "" && next.OwnerID != existing.OwnerID {
		return false, existing, fmt.Errorf("%w: cannot change session owner_id", ErrInvalidTelegramReceipt)
	}
	if next.ScopeHash != "" && next.ScopeHash != existing.ScopeHash {
		return false, existing, fmt.Errorf("%w: cannot change session scope_hash", ErrInvalidTelegramReceipt)
	}

	logicalKeyHash := existing.LogicalKeyHash
	if next.LogicalKeyHash != "" {
		logicalKeyHash = next.LogicalKeyHash
	}
	deliveryStatus := existing.DeliveryStatus
	if next.DeliveryStatus != "" {
		deliveryStatus = next.DeliveryStatus
	}
	expiresAtMs := timeToUnixMilliOrZero(existing.ExpiresAt)
	if !next.ExpiresAt.IsZero() {
		expiresAtMs = next.ExpiresAt.UTC().UnixMilli()
	}
	updatedAtMs := resolveUTCUnixMilli(next.UpdatedAt, time.Now().UTC())

	res, err := tx.ExecContext(ctx,
		`UPDATE telegram_session_receipts
		 SET revision = ?, state = ?, logical_key_hash = ?, delivery_status = ?, expires_at = ?, updated_at = ?
		 WHERE bot_key_hash = ? AND session_id = ? AND revision = ?`,
		nextRev, next.State, logicalKeyHash, deliveryStatus, expiresAtMs, updatedAtMs,
		botKeyHash, sessionID, expectedRev,
	)
	if err != nil {
		return false, TelegramSessionReceipt{}, wrapTxErr(ctx, "cas_telegram_session_receipt", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, TelegramSessionReceipt{}, wrapTxErr(ctx, "cas_telegram_session_receipt", err)
	}
	if affected != 1 {
		cur, _, rErr := scanSessionReceipt(tx, ctx, botKeyHash, sessionID)
		if rErr != nil {
			return false, TelegramSessionReceipt{}, wrapTxErr(ctx, "cas_telegram_session_receipt", rErr)
		}
		return false, cur, nil
	}

	if err := tx.Commit(); err != nil {
		return false, TelegramSessionReceipt{}, wrapCommitErr("cas_telegram_session_receipt", err)
	}

	updated := TelegramSessionReceipt{
		BotKeyHash:     existing.BotKeyHash,
		SessionID:      existing.SessionID,
		OwnerID:        existing.OwnerID,
		ScopeHash:      existing.ScopeHash,
		Revision:       nextRev,
		State:          next.State,
		LogicalKeyHash: logicalKeyHash,
		DeliveryStatus: deliveryStatus,
		ExpiresAt:      unixMilliToTime(expiresAtMs),
		CreatedAt:      existing.CreatedAt,
		UpdatedAt:      unixMilliToTime(updatedAtMs),
	}
	return true, updated, nil
}

// InvalidateActiveTelegramSessionsOnStartup marks non-terminal draft states
// (selecting, awaiting_confirm, confirming) for botKeyHash as restart_invalidated
// and increments their revision while preserving the receipt rows so post-restart
// callback clicks can produce an accurate restarted/expired response.
func (s *Store) InvalidateActiveTelegramSessionsOnStartup(ctx context.Context, botKeyHash string, now time.Time) (int64, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return 0, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return 0, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, ErrStoreClosed
	}

	nowMs := resolveUTCUnixMilli(now, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE telegram_session_receipts
		 SET state = ?, revision = revision + 1, updated_at = ?
		 WHERE bot_key_hash = ? AND state IN (?, ?, ?)`,
		TelegramSessionStateRestartInvalidated,
		nowMs,
		botKeyHash,
		TelegramSessionStateSelecting,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
	)
	if err != nil {
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, wrapCommitErr("invalidate_active_telegram_sessions", err)
	}
	return affected, nil
}

// PrecheckInitializedTelegramDB verifies strictly read-only (without acquiring locks or creating/
// modifying any database or WAL/SHM files) that dbPath already exists as a regular schema-v3+
// SQLite database initialized with matching M06 data/index key checks in db_metadata.
// Reuses PrecheckInitializedManagementDB semantics so Telegram can validate an isolated M06 DB
// independently even when M08 management is disabled.
func PrecheckInitializedTelegramDB(ctx context.Context, dbPath string, keys *CryptoKeyRing) error {
	return PrecheckInitializedManagementDB(ctx, dbPath, keys)
}
