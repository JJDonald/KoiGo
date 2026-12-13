package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// Sanitized Telegram session receipt states (M12/M13).
	TelegramSessionStateSelecting          = "selecting"
	TelegramSessionStatePreparing          = "preparing"
	TelegramSessionStateAwaitingConfirm    = "awaiting_confirm"
	TelegramSessionStateConfirming         = "confirming"
	TelegramSessionStateConfirmedPreview   = "confirmed_preview"
	TelegramSessionStateTaskActive         = "task_active"
	TelegramSessionStateTaskTerminal       = "task_terminal"
	TelegramSessionStateCancelled          = "cancelled"
	TelegramSessionStateExpired            = "expired"
	TelegramSessionStateSuperseded         = "superseded"
	TelegramSessionStateRestartInvalidated = "restart_invalidated"

	// Sanitized Telegram delivery statuses independent of task lifecycle (§3.4).
	TelegramDeliveryPending     = "pending"
	TelegramDeliveryRateLimited = "rate_limited"
	TelegramDeliverySent        = "sent"
	TelegramDeliveryFailed      = "failed"
	TelegramDeliveryUnknown     = "unknown"
	TelegramDeliverySuppressed  = "suppressed"

	// Sanitized Telegram update receipt outcomes (M12 R02).
	// Non-terminal outcomes remain re-doable across crash/restart.
	TelegramUpdateOutcomeInFlight = "in_flight"
	TelegramUpdateOutcomeAccepted = "accepted"
	// Terminal outcomes are permanently settled and deduplicated on re-delivery.
	TelegramUpdateOutcomeCompleted       = "completed"
	TelegramUpdateOutcomeIgnored         = "ignored"
	TelegramUpdateOutcomeRejected        = "rejected"
	TelegramUpdateOutcomeDeliveryUnknown = "delivery_unknown"
)

var (
	ErrInvalidTelegramCursor  = errors.New("store: invalid telegram cursor parameters")
	ErrInvalidTelegramReceipt = errors.New("store: invalid telegram receipt parameters")
)

const (
	maxTelegramTokenLen  = 128
	maxTelegramPruneRows = 500
)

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
// opaque logical key hash, optional committed task_id, and independent delivery status for restart-safe verification.
type TelegramSessionReceipt struct {
	BotKeyHash     string
	SessionID      string
	OwnerID        string
	ScopeHash      string
	Revision       int64
	State          string
	LogicalKeyHash string
	TaskID         string
	DeliveryStatus string
	ExpiresAt      time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// TelegramOriginReceipt records persistent cross-restart origin message deduplication
// metadata keyed by (bot_key_hash, origin_key_hash) without storing any raw Telegram
// chat IDs, user IDs, message IDs, URLs, or payloads (M12 R03/R06-A).
// RetryNotBefore stores an optional Unix-ms integer timestamp (zero -> 0) representing
// an explicit pre-delivery rate-limit deadline to honor across restart recovery.
type TelegramOriginReceipt struct {
	BotKeyHash     string
	OriginKeyHash  string
	OwnerID        string
	ScopeHash      string
	SessionID      string
	State          string
	LogicalKeyHash string
	TaskID         string
	DeliveryStatus string
	RetryNotBefore time.Time
	ExpiresAt      time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// TelegramResultDelivery records independent, deduplicated Telegram result delivery state
// keyed by (bot_key_hash, task_id, dest_hash, backend_id, page_index, render_version) (§3.4).
// It stores ZERO raw Telegram UIDs, chat IDs, message IDs, URLs, node names, or payloads.
type TelegramResultDelivery struct {
	BotKeyHash     string
	TaskID         string
	DestHash       string
	BackendID      string // "" for task-level summary; authorized backend alias for per-backend pages
	PageIndex      int    // 0 for summary; >= 1 for paginated backend text/media pages
	RenderVersion  string
	OwnerID        string
	DeliveryStatus string
	LastSeq        int64
	RetryNotBefore time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// IsTerminalTelegramUpdateOutcome reports whether outcome is a terminal, settled update
// receipt outcome that must be deduplicated on re-delivery rather than re-executed.
func IsTerminalTelegramUpdateOutcome(outcome string) bool {
	switch outcome {
	case TelegramUpdateOutcomeCompleted,
		TelegramUpdateOutcomeIgnored,
		TelegramUpdateOutcomeRejected,
		TelegramUpdateOutcomeDeliveryUnknown:
		return true
	default:
		return false
	}
}

func isActiveTelegramSessionState(state string) bool {
	switch state {
	case TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming:
		return true
	default:
		return false
	}
}

func isReclaimableTelegramOrigin(existing TelegramOriginReceipt) bool {
	return existing.DeliveryStatus == TelegramDeliveryFailed && isActiveTelegramSessionState(existing.State)
}

func isReclaimableTelegramOriginSession(sess TelegramSessionReceipt, sessFound bool) bool {
	if !sessFound {
		return true
	}
	return isReclaimableLegacySession(sess)
}

func isReclaimableLegacySession(sess TelegramSessionReceipt) bool {
	return sess.Revision == 1 && isActiveTelegramSessionState(sess.State) && sess.DeliveryStatus == TelegramDeliveryFailed
}

func isValidTelegramSessionState(state string) bool {
	switch state {
	case TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramSessionStateConfirmedPreview,
		TelegramSessionStateTaskActive,
		TelegramSessionStateTaskTerminal,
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
		TelegramDeliveryRateLimited,
		TelegramDeliverySent,
		TelegramDeliveryFailed,
		TelegramDeliveryUnknown,
		TelegramDeliverySuppressed:
		return true
	default:
		return false
	}
}

func isPreDeliveryOriginStatus(status string) bool {
	switch status {
	case TelegramDeliveryPending,
		TelegramDeliveryRateLimited,
		TelegramDeliveryFailed:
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

func validateNonNegativeUnixMilli(t time.Time, field string) (int64, error) {
	if t.IsZero() {
		return 0, nil
	}
	ms := t.UTC().UnixMilli()
	if ms < 0 {
		return 0, fmt.Errorf("%w: %s must be >= 0", ErrInvalidTelegramReceipt, field)
	}
	return ms, nil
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

// AdvanceTelegramBotCursor atomically advances or explicitly resets the persisted bot cursor.
// Negative lastUpdateID or nextOffset values are always rejected.
// When allowReset is false, next_offset and last_update_id advance monotonically (MAX), updating
// updated_at only when the cursor advances. When allowReset is true, next_offset, last_update_id,
// and updated_at are explicitly overwritten (e.g. for post-idle re-anchor).
func (s *Store) AdvanceTelegramBotCursor(
	ctx context.Context,
	botKeyHash string,
	lastUpdateID, nextOffset int64,
	allowReset bool,
	updatedAt time.Time,
) error {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramCursor)
	}
	if lastUpdateID < 0 {
		return fmt.Errorf("%w: last_update_id must be >= 0", ErrInvalidTelegramCursor)
	}
	if nextOffset < 0 {
		return fmt.Errorf("%w: next_offset must be >= 0", ErrInvalidTelegramCursor)
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	nowMs := resolveUTCUnixMilli(updatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "advance_telegram_bot_cursor", err)
	}
	defer func() { _ = tx.Rollback() }()

	var curNextOffset, curLastUpdateID int64
	err = tx.QueryRowContext(ctx,
		`SELECT next_offset, last_update_id FROM telegram_bot_cursors WHERE bot_key_hash = ?`,
		botKeyHash,
	).Scan(&curNextOffset, &curLastUpdateID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_bot_cursors(bot_key_hash, next_offset, last_update_id, updated_at)
			 VALUES(?, ?, ?, ?)`,
			botKeyHash, nextOffset, lastUpdateID, nowMs,
		); err != nil {
			return wrapTxErr(ctx, "advance_telegram_bot_cursor", err)
		}
	case err != nil:
		return wrapTxErr(ctx, "advance_telegram_bot_cursor", err)
	default:
		if allowReset {
			if _, err := tx.ExecContext(ctx,
				`UPDATE telegram_bot_cursors
				 SET next_offset = ?, last_update_id = ?, updated_at = ?
				 WHERE bot_key_hash = ?`,
				nextOffset, lastUpdateID, nowMs, botKeyHash,
			); err != nil {
				return wrapTxErr(ctx, "advance_telegram_bot_cursor", err)
			}
		} else {
			newNextOffset := curNextOffset
			if nextOffset > newNextOffset {
				newNextOffset = nextOffset
			}
			newLastUpdateID := curLastUpdateID
			if lastUpdateID > newLastUpdateID {
				newLastUpdateID = lastUpdateID
			}
			if newNextOffset != curNextOffset || newLastUpdateID != curLastUpdateID {
				if _, err := tx.ExecContext(ctx,
					`UPDATE telegram_bot_cursors
					 SET next_offset = ?, last_update_id = ?, updated_at = ?
					 WHERE bot_key_hash = ?`,
					newNextOffset, newLastUpdateID, nowMs, botKeyHash,
				); err != nil {
					return wrapTxErr(ctx, "advance_telegram_bot_cursor", err)
				}
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return wrapCommitErr("advance_telegram_bot_cursor", err)
	}
	return nil
}

func scanUpdateReceipt(q rowQuerier, ctx context.Context, botKeyHash string, updateID int64) (TelegramUpdateReceipt, bool, error) {
	var rec TelegramUpdateReceipt
	var createdAtMs int64
	err := q.QueryRowContext(ctx,
		`SELECT bot_key_hash, update_id, update_kind, outcome, created_at
		 FROM telegram_update_receipts
		 WHERE bot_key_hash = ? AND update_id = ?`,
		botKeyHash, updateID,
	).Scan(&rec.BotKeyHash, &rec.UpdateID, &rec.UpdateKind, &rec.Outcome, &createdAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return TelegramUpdateReceipt{}, false, nil
	}
	if err != nil {
		return TelegramUpdateReceipt{}, false, err
	}
	rec.CreatedAt = unixMilliToTime(createdAtMs)
	return rec, true, nil
}

// GetTelegramUpdateReceipt reads the full persisted update receipt row for (botKeyHash, updateID).
func (s *Store) GetTelegramUpdateReceipt(ctx context.Context, botKeyHash string, updateID int64) (TelegramUpdateReceipt, bool, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return TelegramUpdateReceipt{}, false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if updateID < 0 {
		return TelegramUpdateReceipt{}, false, fmt.Errorf("%w: update_id must be >= 0", ErrInvalidTelegramReceipt)
	}
	db, err := s.activeDB()
	if err != nil {
		return TelegramUpdateReceipt{}, false, err
	}
	return scanUpdateReceipt(db, ctx, botKeyHash, updateID)
}

// UpsertTelegramUpdateReceiptOutcome atomically inserts rec if absent, leaves any already-terminal
// receipt unchanged (returning alreadyTerminal=true), or upgrades an existing non-terminal
// receipt's outcome (preserving original created_at and returning alreadyTerminal=false).
func (s *Store) UpsertTelegramUpdateReceiptOutcome(ctx context.Context, rec TelegramUpdateReceipt) (alreadyTerminal bool, err error) {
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
		return false, wrapTxErr(ctx, "upsert_telegram_update_receipt_outcome", err)
	}
	defer func() { _ = tx.Rollback() }()

	existing, found, err := scanUpdateReceipt(tx, ctx, rec.BotKeyHash, rec.UpdateID)
	if err != nil {
		return false, wrapTxErr(ctx, "upsert_telegram_update_receipt_outcome", err)
	}
	if !found {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_update_receipts(bot_key_hash, update_id, update_kind, outcome, created_at)
			 VALUES(?, ?, ?, ?, ?)`,
			rec.BotKeyHash, rec.UpdateID, rec.UpdateKind, rec.Outcome, createdAtMs,
		); err != nil {
			return false, wrapTxErr(ctx, "upsert_telegram_update_receipt_outcome", err)
		}
		if err := tx.Commit(); err != nil {
			return false, wrapCommitErr("upsert_telegram_update_receipt_outcome", err)
		}
		return false, nil
	}

	if IsTerminalTelegramUpdateOutcome(existing.Outcome) {
		return true, nil
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_update_receipts
		 SET update_kind = ?, outcome = ?
		 WHERE bot_key_hash = ? AND update_id = ?`,
		rec.UpdateKind, rec.Outcome, rec.BotKeyHash, rec.UpdateID,
	); err != nil {
		return false, wrapTxErr(ctx, "upsert_telegram_update_receipt_outcome", err)
	}
	if err := tx.Commit(); err != nil {
		return false, wrapCommitErr("upsert_telegram_update_receipt_outcome", err)
	}
	return false, nil
}

// MinIncompleteTelegramUpdateID returns the smallest update_id in telegram_update_receipts for
// botKeyHash whose outcome is not terminal ('completed', 'ignored', 'rejected', 'delivery_unknown'),
// or (0, false, nil) if no non-terminal update receipts exist.
func (s *Store) MinIncompleteTelegramUpdateID(ctx context.Context, botKeyHash string) (int64, bool, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return 0, false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	db, err := s.activeDB()
	if err != nil {
		return 0, false, err
	}

	var minID sql.NullInt64
	err = db.QueryRowContext(ctx,
		`SELECT MIN(update_id)
		 FROM telegram_update_receipts
		 WHERE bot_key_hash = ?
		   AND outcome NOT IN (?, ?, ?, ?)`,
		botKeyHash,
		TelegramUpdateOutcomeCompleted,
		TelegramUpdateOutcomeIgnored,
		TelegramUpdateOutcomeRejected,
		TelegramUpdateOutcomeDeliveryUnknown,
	).Scan(&minID)
	if err != nil {
		return 0, false, err
	}
	if !minID.Valid {
		return 0, false, nil
	}
	return minID.Int64, true, nil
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
	if rec.TaskID != "" && !isSafeSanitizedToken(rec.TaskID, maxTelegramTokenLen) {
		return fmt.Errorf("%w: task_id is invalid", ErrInvalidTelegramReceipt)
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
		     logical_key_hash, task_id, delivery_status, expires_at, created_at, updated_at
		 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(bot_key_hash, session_id) DO UPDATE SET
		     owner_id = excluded.owner_id,
		     scope_hash = excluded.scope_hash,
		     revision = excluded.revision,
		     state = excluded.state,
		     logical_key_hash = excluded.logical_key_hash,
		     task_id = CASE WHEN excluded.task_id != '' THEN excluded.task_id ELSE telegram_session_receipts.task_id END,
		     delivery_status = excluded.delivery_status,
		     expires_at = excluded.expires_at,
		     updated_at = excluded.updated_at`,
		rec.BotKeyHash, rec.SessionID, rec.OwnerID, rec.ScopeHash, rec.Revision, rec.State,
		rec.LogicalKeyHash, rec.TaskID, deliveryStatus, expiresAtMs, createdAtMs, updatedAtMs,
	); err != nil {
		return wrapTxErr(ctx, "upsert_telegram_session_receipt", err)
	}

	keepRetryNotBefore := 0
	if rec.Revision == 1 && (deliveryStatus == TelegramDeliveryFailed || deliveryStatus == TelegramDeliveryRateLimited) && isActiveTelegramSessionState(rec.State) {
		keepRetryNotBefore = 1
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_origin_receipts
		 SET state = ?,
		     logical_key_hash = ?,
		     task_id = CASE WHEN ? != '' THEN ? ELSE task_id END,
		     delivery_status = ?,
		     retry_not_before = CASE WHEN ? = 1 THEN retry_not_before ELSE 0 END,
		     expires_at = ?,
		     updated_at = ?
		 WHERE bot_key_hash = ? AND session_id = ?`,
		rec.State, rec.LogicalKeyHash, rec.TaskID, rec.TaskID, deliveryStatus, keepRetryNotBefore, expiresAtMs, updatedAtMs,
		rec.BotKeyHash, rec.SessionID,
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
		        logical_key_hash, task_id, delivery_status, expires_at, created_at, updated_at
		 FROM telegram_session_receipts
		 WHERE bot_key_hash = ? AND session_id = ?`,
		botKeyHash, sessionID,
	).Scan(
		&rec.BotKeyHash, &rec.SessionID, &rec.OwnerID, &rec.ScopeHash,
		&rec.Revision, &rec.State, &rec.LogicalKeyHash, &rec.TaskID, &rec.DeliveryStatus,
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
	if next.TaskID != "" && !isSafeSanitizedToken(next.TaskID, maxTelegramTokenLen) {
		return false, TelegramSessionReceipt{}, fmt.Errorf("%w: task_id is invalid", ErrInvalidTelegramReceipt)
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
	taskID := existing.TaskID
	if next.TaskID != "" {
		if existing.TaskID != "" && next.TaskID != existing.TaskID {
			return false, existing, fmt.Errorf("%w: cannot reassign session task_id", ErrInvalidTelegramReceipt)
		}
		taskID = next.TaskID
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
		 SET revision = ?, state = ?, logical_key_hash = ?, task_id = ?, delivery_status = ?, expires_at = ?, updated_at = ?
		 WHERE bot_key_hash = ? AND session_id = ? AND revision = ?`,
		nextRev, next.State, logicalKeyHash, taskID, deliveryStatus, expiresAtMs, updatedAtMs,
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

	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_origin_receipts
		 SET state = ?, logical_key_hash = ?, task_id = ?, delivery_status = ?, retry_not_before = 0, expires_at = ?, updated_at = ?
		 WHERE bot_key_hash = ? AND session_id = ?`,
		next.State, logicalKeyHash, taskID, deliveryStatus, expiresAtMs, updatedAtMs,
		botKeyHash, sessionID,
	); err != nil {
		return false, TelegramSessionReceipt{}, wrapTxErr(ctx, "cas_telegram_session_receipt", err)
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM telegram_send_backoffs
		 WHERE bot_key_hash = ?
		   AND origin_key_hash IN (
		       SELECT origin_key_hash
		       FROM telegram_origin_receipts
		       WHERE bot_key_hash = ? AND session_id = ?
		   )`,
		botKeyHash, botKeyHash, sessionID,
	); err != nil {
		return false, TelegramSessionReceipt{}, wrapTxErr(ctx, "cas_telegram_session_receipt", err)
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
		TaskID:         taskID,
		DeliveryStatus: deliveryStatus,
		ExpiresAt:      unixMilliToTime(expiresAtMs),
		CreatedAt:      existing.CreatedAt,
		UpdatedAt:      unixMilliToTime(updatedAtMs),
	}
	return true, updated, nil
}

// RecordTelegramOriginPreDeliveryFailure atomically marks a revision-1 active draft session
// and its matching origin receipt as an explicit pre-delivery failure (delivery_status='failed')
// and persists retry_not_before (Unix-ms integer timestamp; zero stores 0) in a single write
// transaction. Post-delivery ('sent'), uncertain ('unknown'), 'suppressed', revision > 1, or
// already-confirmed/invalidated sessions can never be downgraded to pre-delivery 'failed'.
func (s *Store) RecordTelegramOriginPreDeliveryFailure(
	ctx context.Context,
	botKeyHash, originKeyHash, sessionID string,
	retryNotBefore, updatedAt time.Time,
) error {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(sessionID, maxTelegramTokenLen) {
		return fmt.Errorf("%w: session_id is invalid", ErrInvalidTelegramReceipt)
	}
	retryNotBeforeMs, err := validateNonNegativeUnixMilli(retryNotBefore, "retry_not_before")
	if err != nil {
		return err
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	updatedAtMs := resolveUTCUnixMilli(updatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_pre_delivery_failure", err)
	}
	defer func() { _ = tx.Rollback() }()

	sess, sessFound, err := scanSessionReceipt(tx, ctx, botKeyHash, sessionID)
	if err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_pre_delivery_failure", err)
	}
	orig, origFound, err := scanOriginReceipt(tx, ctx, botKeyHash, originKeyHash)
	if err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_pre_delivery_failure", err)
	}
	if !sessFound || !origFound || orig.SessionID != sessionID {
		return nil
	}
	if sess.Revision != 1 || !isActiveTelegramSessionState(sess.State) || !isActiveTelegramSessionState(orig.State) {
		return nil
	}
	if !isPreDeliveryOriginStatus(sess.DeliveryStatus) || !isPreDeliveryOriginStatus(orig.DeliveryStatus) {
		return nil
	}

	backoffMs, _, err := querySendBackoffMs(tx, ctx, botKeyHash, originKeyHash)
	if err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_pre_delivery_failure", err)
	}
	effectiveRetryMs := max(retryNotBeforeMs, backoffMs)

	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_session_receipts
		 SET delivery_status = ?, updated_at = ?
		 WHERE bot_key_hash = ?
		   AND session_id = ?
		   AND revision = 1
		   AND state IN (?, ?, ?, ?)
		   AND delivery_status IN (?, ?, ?)`,
		TelegramDeliveryFailed,
		updatedAtMs,
		botKeyHash,
		sessionID,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryPending,
		TelegramDeliveryRateLimited,
		TelegramDeliveryFailed,
	); err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_pre_delivery_failure", err)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_origin_receipts
		 SET delivery_status = ?,
		     retry_not_before = CASE
		         WHEN delivery_status IN (?, ?) THEN MAX(retry_not_before, ?)
		         ELSE ?
		     END,
		     updated_at = ?
		 WHERE bot_key_hash = ?
		   AND origin_key_hash = ?
		   AND session_id = ?
		   AND state IN (?, ?, ?, ?)
		   AND delivery_status IN (?, ?, ?)`,
		TelegramDeliveryFailed,
		TelegramDeliveryRateLimited,
		TelegramDeliveryFailed,
		effectiveRetryMs,
		effectiveRetryMs,
		updatedAtMs,
		botKeyHash,
		originKeyHash,
		sessionID,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryPending,
		TelegramDeliveryRateLimited,
		TelegramDeliveryFailed,
	); err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_pre_delivery_failure", err)
	}

	if err := tx.Commit(); err != nil {
		return wrapCommitErr("record_telegram_origin_pre_delivery_failure", err)
	}
	return nil
}

// RecordTelegramOriginRateLimited atomically transitions a revision-1 active draft session
// and its matching origin receipt from pre-delivery ('pending', 'rate_limited', or 'failed')
// into the exclusive pre-wait 'rate_limited' state and persists a strictly positive
// retry_not_before Unix-ms deadline on telegram_origin_receipts in a single write transaction.
//
// While in 'rate_limited', competing TryClaimTelegramOriginReceiptWithLegacyScopes calls are
// strictly rejected (claimed=false) so no concurrent delivery can steal or send early during
// the retry_after wait, while an abrupt crash preserves retry_not_before for startup recovery
// (M12 R06-A1). Post-delivery ('sent'), uncertain ('unknown'), 'suppressed', revision > 1,
// confirmed_preview, terminal/invalidated, or mismatched rows are never downgraded.
func (s *Store) RecordTelegramOriginRateLimited(
	ctx context.Context,
	botKeyHash, originKeyHash, sessionID string,
	retryNotBefore, updatedAt time.Time,
) error {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(sessionID, maxTelegramTokenLen) {
		return fmt.Errorf("%w: session_id is invalid", ErrInvalidTelegramReceipt)
	}
	if retryNotBefore.IsZero() || retryNotBefore.UTC().UnixMilli() <= 0 {
		return fmt.Errorf("%w: retry_not_before must be > 0", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	retryNotBeforeMs := retryNotBefore.UTC().UnixMilli()
	updatedAtMs := resolveUTCUnixMilli(updatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_rate_limited", err)
	}
	defer func() { _ = tx.Rollback() }()

	sess, sessFound, err := scanSessionReceipt(tx, ctx, botKeyHash, sessionID)
	if err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_rate_limited", err)
	}
	orig, origFound, err := scanOriginReceipt(tx, ctx, botKeyHash, originKeyHash)
	if err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_rate_limited", err)
	}
	if !sessFound || !origFound || orig.SessionID != sessionID {
		return nil
	}
	if sess.Revision != 1 || !isActiveTelegramSessionState(sess.State) || !isActiveTelegramSessionState(orig.State) {
		return nil
	}
	if !isPreDeliveryOriginStatus(sess.DeliveryStatus) || !isPreDeliveryOriginStatus(orig.DeliveryStatus) {
		return nil
	}

	backoffMs, _, err := querySendBackoffMs(tx, ctx, botKeyHash, originKeyHash)
	if err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_rate_limited", err)
	}
	effectiveRetryMs := max(retryNotBeforeMs, backoffMs)

	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_session_receipts
		 SET delivery_status = ?, updated_at = ?
		 WHERE bot_key_hash = ?
		   AND session_id = ?
		   AND revision = 1
		   AND state IN (?, ?, ?, ?)
		   AND delivery_status IN (?, ?, ?)`,
		TelegramDeliveryRateLimited,
		updatedAtMs,
		botKeyHash,
		sessionID,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryPending,
		TelegramDeliveryRateLimited,
		TelegramDeliveryFailed,
	); err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_rate_limited", err)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_origin_receipts
		 SET delivery_status = ?, retry_not_before = MAX(retry_not_before, ?), updated_at = ?
		 WHERE bot_key_hash = ?
		   AND origin_key_hash = ?
		   AND session_id = ?
		   AND state IN (?, ?, ?, ?)
		   AND delivery_status IN (?, ?, ?)`,
		TelegramDeliveryRateLimited,
		effectiveRetryMs,
		updatedAtMs,
		botKeyHash,
		originKeyHash,
		sessionID,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryPending,
		TelegramDeliveryRateLimited,
		TelegramDeliveryFailed,
	); err != nil {
		return wrapTxErr(ctx, "record_telegram_origin_rate_limited", err)
	}

	if err := tx.Commit(); err != nil {
		return wrapCommitErr("record_telegram_origin_rate_limited", err)
	}
	return nil
}

// TransitionTelegramOriginToInFlight atomically normalizes a revision-1 active draft session
// and its matching origin receipt from ('rate_limited', 'failed', 'pending') to in-flight
// ('pending') and clears retry_not_before to 0 right before executing an outbound HTTP
// SendMessage attempt (M12 R06-A1). Allowing idempotent 'pending' -> 'pending' for the exact
// owning (botKeyHash, originKeyHash, sessionID) eliminates any deadline-boundary race between
// TryClaimTelegramOriginReceiptWithLegacyScopes and the caller's pre-send wait check.
// If a process crashes during the subsequent HTTP attempt while delivery_status is 'pending',
// startup invalidation fails closed (restart_invalidated, zero blind resends).
// Returns transitioned=false, nil if the row is missing, owned by another session, rev > 1,
// non-active, or already 'sent'/'unknown'/'suppressed'.
func (s *Store) TransitionTelegramOriginToInFlight(
	ctx context.Context,
	botKeyHash, originKeyHash, sessionID string,
	updatedAt time.Time,
) (transitioned bool, err error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return false, fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(sessionID, maxTelegramTokenLen) {
		return false, fmt.Errorf("%w: session_id is invalid", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return false, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, ErrStoreClosed
	}

	updatedAtMs := resolveUTCUnixMilli(updatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, wrapTxErr(ctx, "transition_telegram_origin_to_in_flight", err)
	}
	defer func() { _ = tx.Rollback() }()

	sess, sessFound, err := scanSessionReceipt(tx, ctx, botKeyHash, sessionID)
	if err != nil {
		return false, wrapTxErr(ctx, "transition_telegram_origin_to_in_flight", err)
	}
	orig, origFound, err := scanOriginReceipt(tx, ctx, botKeyHash, originKeyHash)
	if err != nil {
		return false, wrapTxErr(ctx, "transition_telegram_origin_to_in_flight", err)
	}
	if !sessFound || !origFound || orig.SessionID != sessionID {
		return false, nil
	}
	if sess.Revision != 1 || !isActiveTelegramSessionState(sess.State) || !isActiveTelegramSessionState(orig.State) {
		return false, nil
	}
	if !isPreDeliveryOriginStatus(sess.DeliveryStatus) || !isPreDeliveryOriginStatus(orig.DeliveryStatus) {
		return false, nil
	}

	resSess, err := tx.ExecContext(ctx,
		`UPDATE telegram_session_receipts
		 SET delivery_status = ?, updated_at = ?
		 WHERE bot_key_hash = ?
		   AND session_id = ?
		   AND revision = 1
		   AND state IN (?, ?, ?, ?)
		   AND delivery_status IN (?, ?, ?)`,
		TelegramDeliveryPending,
		updatedAtMs,
		botKeyHash,
		sessionID,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryRateLimited,
		TelegramDeliveryFailed,
		TelegramDeliveryPending,
	)
	if err != nil {
		return false, wrapTxErr(ctx, "transition_telegram_origin_to_in_flight", err)
	}
	sessAffected, err := resSess.RowsAffected()
	if err != nil {
		return false, wrapTxErr(ctx, "transition_telegram_origin_to_in_flight", err)
	}

	resOrig, err := tx.ExecContext(ctx,
		`UPDATE telegram_origin_receipts
		 SET delivery_status = ?, retry_not_before = 0, updated_at = ?
		 WHERE bot_key_hash = ?
		   AND origin_key_hash = ?
		   AND session_id = ?
		   AND state IN (?, ?, ?, ?)
		   AND delivery_status IN (?, ?, ?)`,
		TelegramDeliveryPending,
		updatedAtMs,
		botKeyHash,
		originKeyHash,
		sessionID,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryRateLimited,
		TelegramDeliveryFailed,
		TelegramDeliveryPending,
	)
	if err != nil {
		return false, wrapTxErr(ctx, "transition_telegram_origin_to_in_flight", err)
	}
	origAffected, err := resOrig.RowsAffected()
	if err != nil {
		return false, wrapTxErr(ctx, "transition_telegram_origin_to_in_flight", err)
	}
	if sessAffected != 1 || origAffected != 1 {
		return false, nil
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM telegram_send_backoffs
		 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
		botKeyHash, originKeyHash,
	); err != nil {
		return false, wrapTxErr(ctx, "transition_telegram_origin_to_in_flight", err)
	}

	if err := tx.Commit(); err != nil {
		return false, wrapCommitErr("transition_telegram_origin_to_in_flight", err)
	}
	return true, nil
}

// InvalidateActiveTelegramSessionsOnStartup marks non-terminal draft states
// (selecting, awaiting_confirm, confirming) for botKeyHash as restart_invalidated
// and increments their revision while preserving the receipt rows so post-restart
// callback clicks can produce an accurate restarted/expired response.
//
// Because the exclusive DB file lock guarantees any previous process is dead with zero
// live waiters, startup recovery atomically performs:
//   - Step A: Convert rev-1 active 'rate_limited' rows (interrupted while waiting for
//     an explicit 429 retry_after deadline) to 'failed' in both telegram_origin_receipts
//     and telegram_session_receipts while keeping state active and preserving
//     retry_not_before intact (M12 R06-A1).
//   - Step B: Preserve any existing rev-1 active 'failed' rows (and their
//     retry_not_before) untouched so the origin remains reclaimable across restart.
//   - Step C: Mark all other active rows ('sent', in-flight 'pending' [mid-HTTP crash],
//     'unknown', 'suppressed', and revision > 1) as restart_invalidated with
//     retry_not_before = 0.
//
// Returns the count of invalidated session rows.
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

	// Step A: Convert ONLY exact matched rev-1 active rate_limited (origin, session) pairs
	// that carry explicit 429 proof (retry_not_before > 0) to reclaimable failed, keeping
	// active state and preserving retry_not_before intact in both tables. Any orphan session,
	// orphan origin, zero retry_not_before, mismatched pair, or rev > 1 row stays out of
	// Step A and automatically fails closed as restart_invalidated in Step C.
	type matchedRateLimitedPair struct {
		originKeyHash string
		sessionID     string
	}
	var matchedPairs []matchedRateLimitedPair
	rows, err := tx.QueryContext(ctx,
		`SELECT o.origin_key_hash, o.session_id
		 FROM telegram_origin_receipts o
		 INNER JOIN telegram_session_receipts s
		   ON s.bot_key_hash = o.bot_key_hash
		  AND s.session_id = o.session_id
		 WHERE o.bot_key_hash = ?
		   AND o.state IN (?, ?, ?, ?)
		   AND o.delivery_status = ?
		   AND o.retry_not_before > 0
		   AND s.revision = 1
		   AND s.state IN (?, ?, ?, ?)
		   AND s.delivery_status = ?`,
		botKeyHash,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryRateLimited,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryRateLimited,
	)
	if err != nil {
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}
	for rows.Next() {
		var p matchedRateLimitedPair
		if err := rows.Scan(&p.originKeyHash, &p.sessionID); err != nil {
			_ = rows.Close()
			return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
		}
		matchedPairs = append(matchedPairs, p)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}
	if err := rows.Close(); err != nil {
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}

	for _, p := range matchedPairs {
		if _, err := tx.ExecContext(ctx,
			`UPDATE telegram_origin_receipts
			 SET delivery_status = ?, updated_at = ?
			 WHERE bot_key_hash = ?
			   AND origin_key_hash = ?
			   AND session_id = ?
			   AND state IN (?, ?, ?, ?)
			   AND delivery_status = ?
			   AND retry_not_before > 0`,
			TelegramDeliveryFailed,
			nowMs,
			botKeyHash,
			p.originKeyHash,
			p.sessionID,
			TelegramSessionStateSelecting,
			TelegramSessionStatePreparing,
			TelegramSessionStateAwaitingConfirm,
			TelegramSessionStateConfirming,
			TelegramDeliveryRateLimited,
		); err != nil {
			return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE telegram_session_receipts
			 SET delivery_status = ?, updated_at = ?
			 WHERE bot_key_hash = ?
			   AND session_id = ?
			   AND revision = 1
			   AND state IN (?, ?, ?, ?)
			   AND delivery_status = ?`,
			TelegramDeliveryFailed,
			nowMs,
			botKeyHash,
			p.sessionID,
			TelegramSessionStateSelecting,
			TelegramSessionStatePreparing,
			TelegramSessionStateAwaitingConfirm,
			TelegramSessionStateConfirming,
			TelegramDeliveryRateLimited,
		); err != nil {
			return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
		}
	}

	// Steps B & C: Preserve rev-1 active failed rows (including newly converted rate_limited
	// rows) and mark all other active drafts as restart_invalidated.
	// Committed task_active and task_terminal sessions are NEVER invalidated on startup.
	res, err := tx.ExecContext(ctx,
		`UPDATE telegram_session_receipts
		 SET state = ?, revision = revision + 1, updated_at = ?
		 WHERE bot_key_hash = ?
		   AND state IN (?, ?, ?, ?)
		   AND NOT (revision = 1 AND delivery_status = ?)`,
		TelegramSessionStateRestartInvalidated,
		nowMs,
		botKeyHash,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryFailed,
	)
	if err != nil {
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_origin_receipts
		 SET state = ?, retry_not_before = 0, updated_at = ?
		 WHERE bot_key_hash = ?
		   AND state IN (?, ?, ?, ?)
		   AND NOT (
		       delivery_status = ?
		       AND EXISTS (
		           SELECT 1
		           FROM telegram_session_receipts s
		           WHERE s.bot_key_hash = telegram_origin_receipts.bot_key_hash
		             AND s.session_id = telegram_origin_receipts.session_id
		             AND s.revision = 1
		             AND s.delivery_status = ?
		             AND s.state IN (?, ?, ?, ?)
		       )
		   )`,
		TelegramSessionStateRestartInvalidated,
		nowMs,
		botKeyHash,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryFailed,
		TelegramDeliveryFailed,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
	); err != nil {
		return 0, wrapTxErr(ctx, "invalidate_active_telegram_sessions", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, wrapCommitErr("invalidate_active_telegram_sessions", err)
	}
	return affected, nil
}

func scanOriginReceipt(q rowQuerier, ctx context.Context, botKeyHash, originKeyHash string) (TelegramOriginReceipt, bool, error) {
	var rec TelegramOriginReceipt
	var retryNotBeforeMs, expiresAtMs, createdAtMs, updatedAtMs int64
	err := q.QueryRowContext(ctx,
		`SELECT bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
		        logical_key_hash, task_id, delivery_status, retry_not_before, expires_at, created_at, updated_at
		 FROM telegram_origin_receipts
		 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
		botKeyHash, originKeyHash,
	).Scan(
		&rec.BotKeyHash, &rec.OriginKeyHash, &rec.OwnerID, &rec.ScopeHash,
		&rec.SessionID, &rec.State, &rec.LogicalKeyHash, &rec.TaskID, &rec.DeliveryStatus,
		&retryNotBeforeMs, &expiresAtMs, &createdAtMs, &updatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return TelegramOriginReceipt{}, false, nil
	}
	if err != nil {
		return TelegramOriginReceipt{}, false, err
	}
	rec.RetryNotBefore = unixMilliToTime(retryNotBeforeMs)
	rec.ExpiresAt = unixMilliToTime(expiresAtMs)
	rec.CreatedAt = unixMilliToTime(createdAtMs)
	rec.UpdatedAt = unixMilliToTime(updatedAtMs)
	return rec, true, nil
}

// GetTelegramOriginReceipt retrieves a persisted origin message receipt by (botKeyHash, originKeyHash).
func (s *Store) GetTelegramOriginReceipt(ctx context.Context, botKeyHash, originKeyHash string) (TelegramOriginReceipt, bool, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return TelegramOriginReceipt{}, false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return TelegramOriginReceipt{}, false, fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	db, err := s.activeDB()
	if err != nil {
		return TelegramOriginReceipt{}, false, err
	}
	return scanOriginReceipt(db, ctx, botKeyHash, originKeyHash)
}

func buildCandidateScopeHashes(primaryScopeHash string, legacyScopeHashes []string) ([]string, error) {
	scopes := make([]string, 0, 1+len(legacyScopeHashes))
	seen := make(map[string]struct{}, 1+len(legacyScopeHashes))
	scopes = append(scopes, primaryScopeHash)
	seen[primaryScopeHash] = struct{}{}
	for _, h := range legacyScopeHashes {
		if h == "" {
			continue
		}
		if !isSafeSanitizedToken(h, maxTelegramTokenLen) {
			return nil, fmt.Errorf("%w: legacy_scope_hash is invalid", ErrInvalidTelegramReceipt)
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		scopes = append(scopes, h)
	}
	return scopes, nil
}

func findLegacyOrphanSessionReceipt(
	q rowQuerier,
	ctx context.Context,
	botKeyHash, ownerID string,
	scopeHashes []string,
) (TelegramSessionReceipt, bool, error) {
	if len(scopeHashes) == 0 {
		return TelegramSessionReceipt{}, false, nil
	}

	placeholders := make([]string, len(scopeHashes))
	args := make([]any, 0, 2+len(scopeHashes)+21)
	args = append(args, botKeyHash, ownerID)
	for i, sc := range scopeHashes {
		placeholders[i] = "?"
		args = append(args, sc)
	}
	args = append(args,
		TelegramSessionStateConfirmedPreview,
		TelegramSessionStateTaskActive,
		TelegramSessionStateTaskTerminal,
		TelegramDeliveryUnknown,
		TelegramSessionStateRestartInvalidated,
		TelegramSessionStateExpired,
		TelegramSessionStateCancelled,
		TelegramSessionStateSuperseded,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliverySent,
		TelegramDeliveryPending,
		TelegramDeliveryRateLimited,
		TelegramDeliverySuppressed,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryFailed,
	)

	query := `SELECT s.bot_key_hash, s.session_id, s.owner_id, s.scope_hash, s.revision, s.state,
	                 s.logical_key_hash, s.task_id, s.delivery_status, s.expires_at, s.created_at, s.updated_at
	          FROM telegram_session_receipts s
	          WHERE s.bot_key_hash = ?
	            AND s.owner_id = ?
	            AND s.scope_hash IN (` + strings.Join(placeholders, ", ") + `)
	            AND NOT EXISTS (
	                SELECT 1
	                FROM telegram_origin_receipts o
	                WHERE o.bot_key_hash = s.bot_key_hash
	                  AND o.session_id = s.session_id
	            )
	          ORDER BY
	              CASE
	                  WHEN s.state IN (?, ?, ?) THEN 1
	                  WHEN s.delivery_status = ? THEN 2
	                  WHEN s.state IN (?, ?, ?, ?) THEN 3
	                  WHEN s.state IN (?, ?, ?, ?) AND s.delivery_status IN (?, ?, ?, ?) THEN 4
	                  WHEN s.revision = 1 AND s.state IN (?, ?, ?, ?) AND s.delivery_status = ? THEN 6
	                  ELSE 5
	              END ASC,
	              s.updated_at DESC,
	              s.revision DESC,
	              s.session_id DESC
	          LIMIT 1`

	var rec TelegramSessionReceipt
	var expiresAtMs, createdAtMs, updatedAtMs int64
	err := q.QueryRowContext(ctx, query, args...).Scan(
		&rec.BotKeyHash, &rec.SessionID, &rec.OwnerID, &rec.ScopeHash,
		&rec.Revision, &rec.State, &rec.LogicalKeyHash, &rec.TaskID, &rec.DeliveryStatus,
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

// TryClaimTelegramOriginReceipt atomically claims (bot_key_hash, origin_key_hash) and inserts
// both the origin receipt and its companion session receipt in a single SQLite write transaction.
// It is equivalent to TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, origin, session, nil).
func (s *Store) TryClaimTelegramOriginReceipt(
	ctx context.Context,
	origin TelegramOriginReceipt,
	session TelegramSessionReceipt,
) (claimed bool, existing TelegramOriginReceipt, err error) {
	return s.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, origin, session, nil)
}

// TryClaimTelegramOriginReceiptWithLegacyScopes atomically claims (bot_key_hash, origin_key_hash)
// and inserts both the origin receipt and its companion session receipt in a single SQLite write
// transaction.
//
// When no telegram_origin_receipts row exists for (origin.BotKeyHash, origin.OriginKeyHash), it
// also checks pre-v5 legacy orphan rows in telegram_session_receipts matching
// (bot_key_hash, owner_id, scope_hash IN {origin.ScopeHash} U legacyScopeHashes) that have no
// corresponding telegram_origin_receipts row by (bot_key_hash, session_id). If a non-reclaimable
// legacy session row is found, a protective row is atomically backfilled into
// telegram_origin_receipts under (origin.BotKeyHash, origin.OriginKeyHash) and returned in
// existing with claimed=false without inserting a new session receipt. Legacy orphan rows are
// reclaimable ONLY when every matching legacy row is an explicit revision-1 pre-delivery failure
// (revision == 1, active draft state, delivery_status == 'failed').
//
// If an origin receipt already exists, atomic reclaim is permitted ONLY when the prior attempt
// recorded an explicit revision-1 pre-delivery failure (delivery_status='failed') while still
// in an active draft state (selecting/awaiting_confirm/confirming), and either no companion
// session row exists or the referenced session row is also a revision-1 active pre-delivery
// failure. Both brand-new claims and reclaims also inspect telegram_send_backoffs for
// (origin.BotKeyHash, origin.OriginKeyHash) in the same write transaction (M12 R06-A3):
//   - On brand-new claim: if a positive telegram_send_backoffs deadline exists, it is atomically
//     migrated (using MAX(origin.RetryNotBefore, backoff)) into the newly claimed origin/session
//     rows (written as 'rate_limited' when still in the future) and deleted from
//     telegram_send_backoffs, returning claimed=true with existing.RetryNotBefore set to that
//     effective deadline. Brand-new claims with no prior backoff row continue returning
//     claimed=true with a zero existing receipt.
//   - On reclaim: effective RetryNotBefore is computed monotonically as
//     MAX(cur.RetryNotBefore, origin.RetryNotBefore, backoff); when still > time.Now().UTC(),
//     the newly claimed origin and session rows are atomically written with
//     delivery_status='rate_limited' and retry_not_before=effectiveMs so the remaining wait
//     window stays strictly exclusive and double-crash safe (M12 R06-A1/A3), any backoff row is
//     deleted in the same transaction, and cur (with RetryNotBefore=effectiveMs) is returned in
//     existing alongside claimed=true.
//   - On !claimed: telegram_send_backoffs is never deleted or modified.
//
// Confirmed, invalidated, expired, cancelled, superseded, delivery_unknown, pending,
// rate_limited, sent, suppressed, and revision > 1 rows are never reclaimed and are returned in
// existing with claimed=false.
func (s *Store) TryClaimTelegramOriginReceiptWithLegacyScopes(
	ctx context.Context,
	origin TelegramOriginReceipt,
	session TelegramSessionReceipt,
	legacyScopeHashes []string,
) (claimed bool, existing TelegramOriginReceipt, err error) {
	if !isSafeSanitizedToken(origin.BotKeyHash, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: origin.bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(origin.OriginKeyHash, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: origin.origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(origin.OwnerID, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: origin.owner_id is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(origin.ScopeHash, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: origin.scope_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(origin.SessionID, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: origin.session_id is invalid", ErrInvalidTelegramReceipt)
	}
	if !isValidTelegramSessionState(origin.State) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: unsupported origin state", ErrInvalidTelegramReceipt)
	}
	if origin.LogicalKeyHash != "" && !isSafeSanitizedToken(origin.LogicalKeyHash, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: origin.logical_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if origin.TaskID != "" && !isSafeSanitizedToken(origin.TaskID, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: origin.task_id is invalid", ErrInvalidTelegramReceipt)
	}
	originDelivery := origin.DeliveryStatus
	if originDelivery == "" {
		originDelivery = TelegramDeliveryPending
	}
	if !isValidTelegramDeliveryStatus(originDelivery) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: unsupported origin delivery_status", ErrInvalidTelegramReceipt)
	}
	originRetryNotBeforeMs, err := validateNonNegativeUnixMilli(origin.RetryNotBefore, "origin.retry_not_before")
	if err != nil {
		return false, TelegramOriginReceipt{}, err
	}

	if session.BotKeyHash != origin.BotKeyHash {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: session.bot_key_hash mismatch", ErrInvalidTelegramReceipt)
	}
	if session.OwnerID != origin.OwnerID {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: session.owner_id mismatch", ErrInvalidTelegramReceipt)
	}
	if session.ScopeHash != origin.ScopeHash {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: session.scope_hash mismatch", ErrInvalidTelegramReceipt)
	}
	if session.SessionID != origin.SessionID {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: session.session_id mismatch", ErrInvalidTelegramReceipt)
	}
	if session.Revision < 1 {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: session.revision must be >= 1", ErrInvalidTelegramReceipt)
	}
	if !isValidTelegramSessionState(session.State) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: unsupported session state", ErrInvalidTelegramReceipt)
	}
	if session.LogicalKeyHash != "" && !isSafeSanitizedToken(session.LogicalKeyHash, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: session.logical_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if session.TaskID != "" && !isSafeSanitizedToken(session.TaskID, maxTelegramTokenLen) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: session.task_id is invalid", ErrInvalidTelegramReceipt)
	}
	if origin.TaskID != session.TaskID {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: session.task_id mismatch", ErrInvalidTelegramReceipt)
	}
	sessionDelivery := session.DeliveryStatus
	if sessionDelivery == "" {
		sessionDelivery = TelegramDeliveryPending
	}
	if !isValidTelegramDeliveryStatus(sessionDelivery) {
		return false, TelegramOriginReceipt{}, fmt.Errorf("%w: unsupported session delivery_status", ErrInvalidTelegramReceipt)
	}

	candidateScopes, err := buildCandidateScopeHashes(origin.ScopeHash, legacyScopeHashes)
	if err != nil {
		return false, TelegramOriginReceipt{}, err
	}

	if s == nil {
		return false, TelegramOriginReceipt{}, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, TelegramOriginReceipt{}, ErrStoreClosed
	}

	now := time.Now().UTC()
	originUpdatedAtMs := resolveUTCUnixMilli(origin.UpdatedAt, now)
	originCreatedAtMs := originUpdatedAtMs
	if !origin.CreatedAt.IsZero() {
		originCreatedAtMs = origin.CreatedAt.UTC().UnixMilli()
	}
	originExpiresAtMs := timeToUnixMilliOrZero(origin.ExpiresAt)

	sessionUpdatedAtMs := resolveUTCUnixMilli(session.UpdatedAt, now)
	sessionCreatedAtMs := sessionUpdatedAtMs
	if !session.CreatedAt.IsZero() {
		sessionCreatedAtMs = session.CreatedAt.UTC().UnixMilli()
	}
	sessionExpiresAtMs := timeToUnixMilliOrZero(session.ExpiresAt)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
	}
	defer func() { _ = tx.Rollback() }()

	cur, found, err := scanOriginReceipt(tx, ctx, origin.BotKeyHash, origin.OriginKeyHash)
	if err != nil {
		return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
	}
	backoffMs, backoffFound, err := querySendBackoffMs(tx, ctx, origin.BotKeyHash, origin.OriginKeyHash)
	if err != nil {
		return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
	}

	if !found {
		legacy, legacyFound, err := findLegacyOrphanSessionReceipt(tx, ctx, origin.BotKeyHash, origin.OwnerID, candidateScopes)
		if err != nil {
			return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
		}
		if legacyFound {
			if !isReclaimableLegacySession(legacy) {
				backfilled := TelegramOriginReceipt{
					BotKeyHash:     origin.BotKeyHash,
					OriginKeyHash:  origin.OriginKeyHash,
					OwnerID:        legacy.OwnerID,
					ScopeHash:      legacy.ScopeHash,
					SessionID:      legacy.SessionID,
					State:          legacy.State,
					LogicalKeyHash: legacy.LogicalKeyHash,
					TaskID:         legacy.TaskID,
					DeliveryStatus: legacy.DeliveryStatus,
					ExpiresAt:      legacy.ExpiresAt,
					CreatedAt:      legacy.CreatedAt,
					UpdatedAt:      legacy.UpdatedAt,
				}
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO telegram_origin_receipts(
					     bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
					     logical_key_hash, task_id, delivery_status, retry_not_before, expires_at, created_at, updated_at
					 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					backfilled.BotKeyHash, backfilled.OriginKeyHash, backfilled.OwnerID, backfilled.ScopeHash,
					backfilled.SessionID, backfilled.State, backfilled.LogicalKeyHash, backfilled.TaskID, backfilled.DeliveryStatus,
					timeToUnixMilliOrZero(backfilled.RetryNotBefore),
					timeToUnixMilliOrZero(backfilled.ExpiresAt),
					timeToUnixMilliOrZero(backfilled.CreatedAt),
					timeToUnixMilliOrZero(backfilled.UpdatedAt),
				); err != nil {
					return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
				}
				if err := tx.Commit(); err != nil {
					return false, TelegramOriginReceipt{}, wrapCommitErr("try_claim_telegram_origin_receipt", err)
				}
				return false, backfilled, nil
			}
			// Reclaiming explicit rev-1 pre-delivery failed pre-v5 legacy orphan row(s):
			// clean up the replaced undelivered legacy rows in this scope so they never
			// become stale orphans on subsequent startup invalidation or audit counts.
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM telegram_session_receipts
				 WHERE bot_key_hash = ?
				   AND owner_id = ?
				   AND scope_hash = ?
				   AND revision = 1
				   AND delivery_status = ?
				   AND state IN (?, ?, ?, ?)
				   AND NOT EXISTS (
				       SELECT 1
				       FROM telegram_origin_receipts o
				       WHERE o.bot_key_hash = telegram_session_receipts.bot_key_hash
				         AND o.session_id = telegram_session_receipts.session_id
				   )`,
				legacy.BotKeyHash,
				legacy.OwnerID,
				legacy.ScopeHash,
				TelegramDeliveryFailed,
				TelegramSessionStateSelecting,
				TelegramSessionStatePreparing,
				TelegramSessionStateAwaitingConfirm,
				TelegramSessionStateConfirming,
			); err != nil {
				return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
			}
		}

		writeOriginDelivery := originDelivery
		writeSessionDelivery := sessionDelivery
		writeRetryNotBeforeMs := originRetryNotBeforeMs
		var migratedEffectiveMs int64
		if backoffFound && backoffMs > 0 {
			migratedEffectiveMs = max(originRetryNotBeforeMs, backoffMs)
			if migratedEffectiveMs > time.Now().UTC().UnixMilli() {
				writeOriginDelivery = TelegramDeliveryRateLimited
				writeSessionDelivery = TelegramDeliveryRateLimited
				writeRetryNotBeforeMs = migratedEffectiveMs
			}
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_origin_receipts(
			     bot_key_hash, origin_key_hash, owner_id, scope_hash, session_id, state,
			     logical_key_hash, task_id, delivery_status, retry_not_before, expires_at, created_at, updated_at
			 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			origin.BotKeyHash, origin.OriginKeyHash, origin.OwnerID, origin.ScopeHash, origin.SessionID, origin.State,
			origin.LogicalKeyHash, origin.TaskID, writeOriginDelivery, writeRetryNotBeforeMs, originExpiresAtMs, originCreatedAtMs, originUpdatedAtMs,
		); err != nil {
			return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_session_receipts(
			     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
			     logical_key_hash, task_id, delivery_status, expires_at, created_at, updated_at
			 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			session.BotKeyHash, session.SessionID, session.OwnerID, session.ScopeHash, session.Revision, session.State,
			session.LogicalKeyHash, session.TaskID, writeSessionDelivery, sessionExpiresAtMs, sessionCreatedAtMs, sessionUpdatedAtMs,
		); err != nil {
			return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
		}
		if backoffFound {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM telegram_send_backoffs
				 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
				origin.BotKeyHash, origin.OriginKeyHash,
			); err != nil {
				return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return false, TelegramOriginReceipt{}, wrapCommitErr("try_claim_telegram_origin_receipt", err)
		}
		if migratedEffectiveMs > 0 {
			return true, TelegramOriginReceipt{RetryNotBefore: unixMilliToTime(migratedEffectiveMs)}, nil
		}
		return true, TelegramOriginReceipt{}, nil
	}

	if !isReclaimableTelegramOrigin(cur) {
		return false, cur, nil
	}
	priorSess, priorSessFound, err := scanSessionReceipt(tx, ctx, cur.BotKeyHash, cur.SessionID)
	if err != nil {
		return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
	}
	if !isReclaimableTelegramOriginSession(priorSess, priorSessFound) {
		return false, cur, nil
	}

	effectiveMs := max(timeToUnixMilliOrZero(cur.RetryNotBefore), originRetryNotBeforeMs, backoffMs)
	writeOriginDelivery := originDelivery
	writeSessionDelivery := sessionDelivery
	writeRetryNotBeforeMs := originRetryNotBeforeMs
	if effectiveMs > time.Now().UTC().UnixMilli() {
		writeOriginDelivery = TelegramDeliveryRateLimited
		writeSessionDelivery = TelegramDeliveryRateLimited
		writeRetryNotBeforeMs = effectiveMs
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_origin_receipts
		 SET owner_id = ?, scope_hash = ?, session_id = ?, state = ?,
		     logical_key_hash = ?, task_id = ?, delivery_status = ?, retry_not_before = ?, expires_at = ?,
		     created_at = ?, updated_at = ?
		 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
		origin.OwnerID, origin.ScopeHash, origin.SessionID, origin.State,
		origin.LogicalKeyHash, origin.TaskID, writeOriginDelivery, writeRetryNotBeforeMs, originExpiresAtMs,
		originCreatedAtMs, originUpdatedAtMs,
		origin.BotKeyHash, origin.OriginKeyHash,
	); err != nil {
		return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
	}

	if cur.SessionID == session.SessionID {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_session_receipts(
			     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
			     logical_key_hash, task_id, delivery_status, expires_at, created_at, updated_at
			 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(bot_key_hash, session_id) DO UPDATE SET
			     owner_id = excluded.owner_id,
			     scope_hash = excluded.scope_hash,
			     revision = excluded.revision,
			     state = excluded.state,
			     logical_key_hash = excluded.logical_key_hash,
			     task_id = excluded.task_id,
			     delivery_status = excluded.delivery_status,
			     expires_at = excluded.expires_at,
			     updated_at = excluded.updated_at`,
			session.BotKeyHash, session.SessionID, session.OwnerID, session.ScopeHash, session.Revision, session.State,
			session.LogicalKeyHash, session.TaskID, writeSessionDelivery, sessionExpiresAtMs, sessionCreatedAtMs, sessionUpdatedAtMs,
		); err != nil {
			return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
		}
	} else {
		// Clean up the replaced undelivered v5 pre-delivery failed session row so it
		// never becomes an unreferenced orphan in telegram_session_receipts.
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM telegram_session_receipts
			 WHERE bot_key_hash = ?
			   AND session_id = ?
			   AND NOT EXISTS (
			       SELECT 1
			       FROM telegram_origin_receipts o
			       WHERE o.bot_key_hash = telegram_session_receipts.bot_key_hash
			         AND o.session_id = telegram_session_receipts.session_id
			   )`,
			cur.BotKeyHash, cur.SessionID,
		); err != nil {
			return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_session_receipts(
			     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
			     logical_key_hash, task_id, delivery_status, expires_at, created_at, updated_at
			 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			session.BotKeyHash, session.SessionID, session.OwnerID, session.ScopeHash, session.Revision, session.State,
			session.LogicalKeyHash, session.TaskID, writeSessionDelivery, sessionExpiresAtMs, sessionCreatedAtMs, sessionUpdatedAtMs,
		); err != nil {
			return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
		}
	}

	if backoffFound {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM telegram_send_backoffs
			 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
			origin.BotKeyHash, origin.OriginKeyHash,
		); err != nil {
			return false, TelegramOriginReceipt{}, wrapTxErr(ctx, "try_claim_telegram_origin_receipt", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return false, TelegramOriginReceipt{}, wrapCommitErr("try_claim_telegram_origin_receipt", err)
	}
	cur.RetryNotBefore = unixMilliToTime(effectiveMs)
	return true, cur, nil
}

func querySendBackoffMs(q rowQuerier, ctx context.Context, botKeyHash, originKeyHash string) (int64, bool, error) {
	var retryNotBeforeMs int64
	err := q.QueryRowContext(ctx,
		`SELECT retry_not_before
		 FROM telegram_send_backoffs
		 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
		botKeyHash, originKeyHash,
	).Scan(&retryNotBeforeMs)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if retryNotBeforeMs < 0 {
		return 0, true, nil
	}
	return retryNotBeforeMs, true, nil
}

func queryActiveOriginRetryNotBeforeMs(q rowQuerier, ctx context.Context, botKeyHash, originKeyHash string) (int64, error) {
	var retryNotBeforeMs int64
	err := q.QueryRowContext(ctx,
		`SELECT o.retry_not_before
		 FROM telegram_origin_receipts o
		 INNER JOIN telegram_session_receipts s
		   ON s.bot_key_hash = o.bot_key_hash
		  AND s.session_id = o.session_id
		 WHERE o.bot_key_hash = ?
		   AND o.origin_key_hash = ?
		   AND o.state IN (?, ?, ?, ?)
		   AND o.delivery_status IN (?, ?)
		   AND o.retry_not_before > 0
		   AND s.revision = 1
		   AND s.state IN (?, ?, ?, ?)
		   AND s.delivery_status = o.delivery_status`,
		botKeyHash,
		originKeyHash,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryFailed,
		TelegramDeliveryRateLimited,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
	).Scan(&retryNotBeforeMs)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if retryNotBeforeMs < 0 {
		return 0, nil
	}
	return retryNotBeforeMs, nil
}

// GetTelegramSendBackoff retrieves the persisted cross-restart outbound reply retry_not_before
// deadline for (botKeyHash, originKeyHash) (M12 R06-A2).
func (s *Store) GetTelegramSendBackoff(ctx context.Context, botKeyHash, originKeyHash string) (retryNotBefore time.Time, found bool, err error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return time.Time{}, false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return time.Time{}, false, fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	db, err := s.activeDB()
	if err != nil {
		return time.Time{}, false, err
	}

	var retryNotBeforeMs int64
	err = db.QueryRowContext(ctx,
		`SELECT retry_not_before
		 FROM telegram_send_backoffs
		 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
		botKeyHash, originKeyHash,
	).Scan(&retryNotBeforeMs)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return unixMilliToTime(retryNotBeforeMs), true, nil
}

// GetEffectiveTelegramSendBackoff returns the monotonic maximum positive retry_not_before deadline
// across BOTH telegram_send_backoffs and active rev-1 pre-delivery ('failed' or 'rate_limited')
// telegram_origin_receipts paired with their matching rev-1 active telegram_session_receipts row
// for (botKeyHash, originKeyHash) (M12 R06-A3).
//
// It performs a single read-only query with zero write locks and never creates or mutates rows.
func (s *Store) GetEffectiveTelegramSendBackoff(ctx context.Context, botKeyHash, originKeyHash string) (retryNotBefore time.Time, found bool, err error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return time.Time{}, false, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return time.Time{}, false, fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	db, err := s.activeDB()
	if err != nil {
		return time.Time{}, false, err
	}

	var maxMs int64
	err = db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(val), 0) FROM (
		     SELECT retry_not_before AS val
		     FROM telegram_send_backoffs
		     WHERE bot_key_hash = ?
		       AND origin_key_hash = ?
		       AND retry_not_before > 0
		     UNION ALL
		     SELECT o.retry_not_before AS val
		     FROM telegram_origin_receipts o
		     INNER JOIN telegram_session_receipts s
		       ON s.bot_key_hash = o.bot_key_hash
		      AND s.session_id = o.session_id
		     WHERE o.bot_key_hash = ?
		       AND o.origin_key_hash = ?
		       AND o.state IN (?, ?, ?, ?)
		       AND o.delivery_status IN (?, ?)
		       AND o.retry_not_before > 0
		       AND s.revision = 1
		       AND s.state IN (?, ?, ?, ?)
		       AND s.delivery_status = o.delivery_status
		 )`,
		botKeyHash,
		originKeyHash,
		botKeyHash,
		originKeyHash,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
		TelegramDeliveryFailed,
		TelegramDeliveryRateLimited,
		TelegramSessionStateSelecting,
		TelegramSessionStatePreparing,
		TelegramSessionStateAwaitingConfirm,
		TelegramSessionStateConfirming,
	).Scan(&maxMs)
	if err != nil {
		return time.Time{}, false, err
	}
	if maxMs <= 0 {
		return time.Time{}, false, nil
	}
	return unixMilliToTime(maxMs), true, nil
}

// UpsertTelegramSendBackoff atomically persists an explicit outbound reply 429 retry_not_before
// deadline for (botKeyHash, originKeyHash) without storing any raw Telegram text, UIDs, or chat
// IDs (M12 R06-A2/R06-A3). On conflict (and across active rev-1 pre-delivery origin receipts),
// retry_not_before monotonically retains MAX(existing_backoff, active_origin_retry_not_before,
// new_retry_not_before) so an active backoff window is never shortened.
func (s *Store) UpsertTelegramSendBackoff(ctx context.Context, botKeyHash, originKeyHash string, retryNotBefore, updatedAt time.Time) error {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if retryNotBefore.IsZero() || retryNotBefore.UTC().UnixMilli() <= 0 {
		return fmt.Errorf("%w: retry_not_before must be > 0", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	retryNotBeforeMs := retryNotBefore.UTC().UnixMilli()
	updatedAtMs := resolveUTCUnixMilli(updatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "upsert_telegram_send_backoff", err)
	}
	defer func() { _ = tx.Rollback() }()

	activeOriginMs, err := queryActiveOriginRetryNotBeforeMs(tx, ctx, botKeyHash, originKeyHash)
	if err != nil {
		return wrapTxErr(ctx, "upsert_telegram_send_backoff", err)
	}
	effectiveMs := max(retryNotBeforeMs, activeOriginMs)

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO telegram_send_backoffs(bot_key_hash, origin_key_hash, retry_not_before, updated_at)
		 VALUES(?, ?, ?, ?)
		 ON CONFLICT(bot_key_hash, origin_key_hash) DO UPDATE SET
		     retry_not_before = MAX(telegram_send_backoffs.retry_not_before, excluded.retry_not_before),
		     updated_at = MAX(telegram_send_backoffs.updated_at, excluded.updated_at)`,
		botKeyHash, originKeyHash, effectiveMs, updatedAtMs,
	); err != nil {
		return wrapTxErr(ctx, "upsert_telegram_send_backoff", err)
	}

	if err := tx.Commit(); err != nil {
		return wrapCommitErr("upsert_telegram_send_backoff", err)
	}
	return nil
}

// ClearTelegramOriginSendBackoff atomically removes any telegram_send_backoffs row for
// (botKeyHash, originKeyHash) and, ONLY if an abandoned pre-delivery rev-1 active 'failed'
// (telegram_origin_receipts, telegram_session_receipts) pair exists for that same origin,
// retires both rows to terminal non-reclaimable state (revision=2, state='expired',
// delivery_status='suppressed', retry_not_before=0) in a single write transaction (M12 R06-A3).
//
// When no matching abandoned rev-1 active 'failed' pair exists (for example, ordinary plain replies
// with zero origin rows, or sent/pending/rate_limited/unknown/terminal/rev>1 origins), neither
// telegram_origin_receipts nor telegram_session_receipts is created or modified.
func (s *Store) ClearTelegramOriginSendBackoff(ctx context.Context, botKeyHash, originKeyHash string, updatedAt time.Time) error {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	updatedAtMs := resolveUTCUnixMilli(updatedAt, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "clear_telegram_origin_send_backoff", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM telegram_send_backoffs
		 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
		botKeyHash, originKeyHash,
	); err != nil {
		return wrapTxErr(ctx, "clear_telegram_origin_send_backoff", err)
	}

	orig, origFound, err := scanOriginReceipt(tx, ctx, botKeyHash, originKeyHash)
	if err != nil {
		return wrapTxErr(ctx, "clear_telegram_origin_send_backoff", err)
	}
	if origFound && isActiveTelegramSessionState(orig.State) && orig.DeliveryStatus == TelegramDeliveryFailed {
		sess, sessFound, err := scanSessionReceipt(tx, ctx, botKeyHash, orig.SessionID)
		if err != nil {
			return wrapTxErr(ctx, "clear_telegram_origin_send_backoff", err)
		}
		if sessFound && sess.Revision == 1 && isActiveTelegramSessionState(sess.State) && sess.DeliveryStatus == TelegramDeliveryFailed {
			resSess, err := tx.ExecContext(ctx,
				`UPDATE telegram_session_receipts
				 SET revision = 2, state = ?, delivery_status = ?, updated_at = ?
				 WHERE bot_key_hash = ?
				   AND session_id = ?
				   AND revision = 1
				   AND state IN (?, ?, ?, ?)
				   AND delivery_status = ?`,
				TelegramSessionStateExpired,
				TelegramDeliverySuppressed,
				updatedAtMs,
				botKeyHash,
				orig.SessionID,
				TelegramSessionStateSelecting,
				TelegramSessionStatePreparing,
				TelegramSessionStateAwaitingConfirm,
				TelegramSessionStateConfirming,
				TelegramDeliveryFailed,
			)
			if err != nil {
				return wrapTxErr(ctx, "clear_telegram_origin_send_backoff", err)
			}
			sessAffected, err := resSess.RowsAffected()
			if err != nil {
				return wrapTxErr(ctx, "clear_telegram_origin_send_backoff", err)
			}
			if sessAffected == 1 {
				if _, err := tx.ExecContext(ctx,
					`UPDATE telegram_origin_receipts
					 SET state = ?, delivery_status = ?, retry_not_before = 0, updated_at = ?
					 WHERE bot_key_hash = ?
					   AND origin_key_hash = ?
					   AND session_id = ?
					   AND state IN (?, ?, ?, ?)
					   AND delivery_status = ?`,
					TelegramSessionStateExpired,
					TelegramDeliverySuppressed,
					updatedAtMs,
					botKeyHash,
					originKeyHash,
					orig.SessionID,
					TelegramSessionStateSelecting,
					TelegramSessionStatePreparing,
					TelegramSessionStateAwaitingConfirm,
					TelegramSessionStateConfirming,
					TelegramDeliveryFailed,
				); err != nil {
					return wrapTxErr(ctx, "clear_telegram_origin_send_backoff", err)
				}
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return wrapCommitErr("clear_telegram_origin_send_backoff", err)
	}
	return nil
}

// DeleteTelegramSendBackoff removes any persisted outbound reply rate-limit backoff row for
// (botKeyHash, originKeyHash) (M12 R06-A2). Deleting a non-existent row is a clean no-op.
func (s *Store) DeleteTelegramSendBackoff(ctx context.Context, botKeyHash, originKeyHash string) error {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(originKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: origin_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "delete_telegram_send_backoff", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM telegram_send_backoffs
		 WHERE bot_key_hash = ? AND origin_key_hash = ?`,
		botKeyHash, originKeyHash,
	); err != nil {
		return wrapTxErr(ctx, "delete_telegram_send_backoff", err)
	}

	if err := tx.Commit(); err != nil {
		return wrapCommitErr("delete_telegram_send_backoff", err)
	}
	return nil
}

// PruneExpiredTelegramReceipts performs bounded cleanup of old terminal update receipts
// (created_at < cutoff and terminal outcome), old callback receipts (created_at < cutoff),
// and expired outbound reply send backoffs (retry_not_before < cutoff) for botKeyHash.
// Non-terminal update receipts, origin receipts, and session receipts are never deleted.
// maxRows <= 0 defaults to maxTelegramPruneRows (500); values > 500 are capped.
func (s *Store) PruneExpiredTelegramReceipts(ctx context.Context, botKeyHash string, cutoff time.Time, maxRows int) (int64, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return 0, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if cutoff.IsZero() {
		return 0, fmt.Errorf("%w: cutoff is required", ErrInvalidTelegramReceipt)
	}
	if maxRows <= 0 || maxRows > maxTelegramPruneRows {
		maxRows = maxTelegramPruneRows
	}
	if s == nil {
		return 0, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, ErrStoreClosed
	}

	cutoffMs := cutoff.UTC().UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, wrapTxErr(ctx, "prune_expired_telegram_receipts", err)
	}
	defer func() { _ = tx.Rollback() }()

	remaining := maxRows
	var totalDeleted int64

	resUpd, err := tx.ExecContext(ctx,
		`DELETE FROM telegram_update_receipts
		 WHERE bot_key_hash = ?
		   AND update_id IN (
		       SELECT update_id
		       FROM telegram_update_receipts
		       WHERE bot_key_hash = ?
		         AND created_at < ?
		         AND outcome IN (?, ?, ?, ?)
		       ORDER BY created_at ASC, update_id ASC
		       LIMIT ?
		   )`,
		botKeyHash,
		botKeyHash,
		cutoffMs,
		TelegramUpdateOutcomeCompleted,
		TelegramUpdateOutcomeIgnored,
		TelegramUpdateOutcomeRejected,
		TelegramUpdateOutcomeDeliveryUnknown,
		remaining,
	)
	if err != nil {
		return 0, wrapTxErr(ctx, "prune_expired_telegram_receipts", err)
	}
	delUpdates, err := resUpd.RowsAffected()
	if err != nil {
		return 0, wrapTxErr(ctx, "prune_expired_telegram_receipts", err)
	}
	totalDeleted += delUpdates
	remaining -= int(delUpdates)

	if remaining > 0 {
		resCB, err := tx.ExecContext(ctx,
			`DELETE FROM telegram_callback_receipts
			 WHERE bot_key_hash = ?
			   AND callback_id_hash IN (
			       SELECT callback_id_hash
			       FROM telegram_callback_receipts
			       WHERE bot_key_hash = ?
			         AND created_at < ?
			       ORDER BY created_at ASC, callback_id_hash ASC
			       LIMIT ?
			   )`,
			botKeyHash,
			botKeyHash,
			cutoffMs,
			remaining,
		)
		if err != nil {
			return 0, wrapTxErr(ctx, "prune_expired_telegram_receipts", err)
		}
		delCBs, err := resCB.RowsAffected()
		if err != nil {
			return 0, wrapTxErr(ctx, "prune_expired_telegram_receipts", err)
		}
		totalDeleted += delCBs
		remaining -= int(delCBs)
	}

	if remaining > 0 {
		resBackoffs, err := tx.ExecContext(ctx,
			`DELETE FROM telegram_send_backoffs
			 WHERE bot_key_hash = ?
			   AND origin_key_hash IN (
			       SELECT origin_key_hash
			       FROM telegram_send_backoffs
			       WHERE bot_key_hash = ?
			         AND retry_not_before < ?
			       ORDER BY retry_not_before ASC, origin_key_hash ASC
			       LIMIT ?
			   )`,
			botKeyHash,
			botKeyHash,
			cutoffMs,
			remaining,
		)
		if err != nil {
			return 0, wrapTxErr(ctx, "prune_expired_telegram_receipts", err)
		}
		delBackoffs, err := resBackoffs.RowsAffected()
		if err != nil {
			return 0, wrapTxErr(ctx, "prune_expired_telegram_receipts", err)
		}
		totalDeleted += delBackoffs
	}

	if err := tx.Commit(); err != nil {
		return 0, wrapCommitErr("prune_expired_telegram_receipts", err)
	}
	return totalDeleted, nil
}

// CountTelegramSessionsByScope returns deterministic session audit counts for (botKeyHash, scopeHash):
// total session receipts, count in confirmed_preview state, and distinct non-empty logical_key_hash values.
func (s *Store) CountTelegramSessionsByScope(ctx context.Context, botKeyHash, scopeHash string) (total int, confirmed int, distinctLogicalKeys int, err error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) {
		return 0, 0, 0, fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(scopeHash, maxTelegramTokenLen) {
		return 0, 0, 0, fmt.Errorf("%w: scope_hash is invalid", ErrInvalidTelegramReceipt)
	}
	db, err := s.activeDB()
	if err != nil {
		return 0, 0, 0, err
	}

	err = db.QueryRowContext(ctx,
		`SELECT
		     COUNT(*),
		     COALESCE(SUM(CASE WHEN state = ? THEN 1 ELSE 0 END), 0),
		     COUNT(DISTINCT NULLIF(logical_key_hash, ''))
		 FROM telegram_session_receipts
		 WHERE bot_key_hash = ? AND scope_hash = ?`,
		TelegramSessionStateConfirmedPreview,
		botKeyHash,
		scopeHash,
	).Scan(&total, &confirmed, &distinctLogicalKeys)
	if err != nil {
		return 0, 0, 0, err
	}
	return total, confirmed, distinctLogicalKeys, nil
}

// PrecheckInitializedTelegramDB verifies strictly read-only (without acquiring locks or creating/
// modifying any database or WAL/SHM files) that dbPath already exists as a regular schema-v3+
// SQLite database initialized with matching M06 data/index key checks in db_metadata.
// Reuses PrecheckInitializedManagementDB semantics so Telegram can validate an isolated M06 DB
// independently even when M08 management is disabled.
func PrecheckInitializedTelegramDB(ctx context.Context, dbPath string, keys *CryptoKeyRing) error {
	return PrecheckInitializedManagementDB(ctx, dbPath, keys)
}

func validateResultDelivery(rec TelegramResultDelivery) error {
	if !isSafeSanitizedToken(rec.BotKeyHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: bot_key_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.TaskID, maxTelegramTokenLen) {
		return fmt.Errorf("%w: task_id is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.DestHash, maxTelegramTokenLen) {
		return fmt.Errorf("%w: dest_hash is invalid", ErrInvalidTelegramReceipt)
	}
	if rec.BackendID != "" && !isSafeSanitizedToken(rec.BackendID, maxTelegramTokenLen) {
		return fmt.Errorf("%w: backend_id is invalid", ErrInvalidTelegramReceipt)
	}
	if rec.PageIndex < 0 {
		return fmt.Errorf("%w: page_index must be >= 0", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.RenderVersion, maxTelegramTokenLen) {
		return fmt.Errorf("%w: render_version is invalid", ErrInvalidTelegramReceipt)
	}
	if !isSafeSanitizedToken(rec.OwnerID, maxTelegramTokenLen) {
		return fmt.Errorf("%w: owner_id is invalid", ErrInvalidTelegramReceipt)
	}
	status := rec.DeliveryStatus
	if status == "" {
		status = TelegramDeliveryPending
	}
	if !isValidTelegramDeliveryStatus(status) {
		return fmt.Errorf("%w: unsupported delivery_status", ErrInvalidTelegramReceipt)
	}
	if rec.LastSeq < 0 {
		return fmt.Errorf("%w: last_seq must be >= 0", ErrInvalidTelegramReceipt)
	}
	if _, err := validateNonNegativeUnixMilli(rec.RetryNotBefore, "retry_not_before"); err != nil {
		return err
	}
	return nil
}

func scanResultDelivery(q rowQuerier, ctx context.Context, botKeyHash, taskID, destHash, backendID string, pageIndex int, renderVersion string) (TelegramResultDelivery, bool, error) {
	var rec TelegramResultDelivery
	var retryNotBeforeMs, createdAtMs, updatedAtMs int64
	err := q.QueryRowContext(ctx,
		`SELECT bot_key_hash, task_id, dest_hash, backend_id, page_index, render_version,
		        owner_id, delivery_status, last_seq, retry_not_before, created_at, updated_at
		 FROM telegram_result_deliveries
		 WHERE bot_key_hash = ? AND task_id = ? AND dest_hash = ? AND backend_id = ? AND page_index = ? AND render_version = ?`,
		botKeyHash, taskID, destHash, backendID, pageIndex, renderVersion,
	).Scan(
		&rec.BotKeyHash, &rec.TaskID, &rec.DestHash, &rec.BackendID, &rec.PageIndex, &rec.RenderVersion,
		&rec.OwnerID, &rec.DeliveryStatus, &rec.LastSeq, &retryNotBeforeMs, &createdAtMs, &updatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return TelegramResultDelivery{}, false, nil
	}
	if err != nil {
		return TelegramResultDelivery{}, false, err
	}
	rec.RetryNotBefore = unixMilliToTime(retryNotBeforeMs)
	rec.CreatedAt = unixMilliToTime(createdAtMs)
	rec.UpdatedAt = unixMilliToTime(updatedAtMs)
	return rec, true, nil
}

// GetTelegramResultDelivery reads one independent result delivery record by its full dedup key.
func (s *Store) GetTelegramResultDelivery(
	ctx context.Context,
	botKeyHash, taskID, destHash, backendID string,
	pageIndex int,
	renderVersion string,
) (TelegramResultDelivery, bool, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) ||
		!isSafeSanitizedToken(taskID, maxTelegramTokenLen) ||
		!isSafeSanitizedToken(destHash, maxTelegramTokenLen) ||
		(backendID != "" && !isSafeSanitizedToken(backendID, maxTelegramTokenLen)) ||
		pageIndex < 0 ||
		!isSafeSanitizedToken(renderVersion, maxTelegramTokenLen) {
		return TelegramResultDelivery{}, false, ErrInvalidTelegramReceipt
	}
	db, err := s.activeDB()
	if err != nil {
		return TelegramResultDelivery{}, false, err
	}
	return scanResultDelivery(db, ctx, botKeyHash, taskID, destHash, backendID, pageIndex, renderVersion)
}

// TryClaimTelegramResultDelivery atomically claims a result delivery slot keyed by
// (bot_key_hash, task_id, dest_hash, backend_id, page_index, render_version) (§3.4).
// Already-sent, unknown, suppressed, or currently in-flight pending rows are NEVER reclaimed.
// Rate-limited rows can only be reclaimed once now >= retry_not_before.
// Explicit failed rows are only reclaimed when allowRetryFailed is true.
func (s *Store) TryClaimTelegramResultDelivery(
	ctx context.Context,
	rec TelegramResultDelivery,
	allowRetryFailed bool,
) (claimed bool, current TelegramResultDelivery, err error) {
	if err := validateResultDelivery(rec); err != nil {
		return false, TelegramResultDelivery{}, err
	}
	if s == nil {
		return false, TelegramResultDelivery{}, ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, TelegramResultDelivery{}, ErrStoreClosed
	}

	now := time.Now().UTC()
	updatedAtMs := resolveUTCUnixMilli(rec.UpdatedAt, now)
	createdAtMs := updatedAtMs
	if !rec.CreatedAt.IsZero() {
		createdAtMs = rec.CreatedAt.UTC().UnixMilli()
	}
	status := rec.DeliveryStatus
	if status == "" {
		status = TelegramDeliveryPending
	}
	retryMs := timeToUnixMilliOrZero(rec.RetryNotBefore)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, TelegramResultDelivery{}, wrapTxErr(ctx, "try_claim_telegram_result_delivery", err)
	}
	defer func() { _ = tx.Rollback() }()

	existing, found, err := scanResultDelivery(tx, ctx, rec.BotKeyHash, rec.TaskID, rec.DestHash, rec.BackendID, rec.PageIndex, rec.RenderVersion)
	if err != nil {
		return false, TelegramResultDelivery{}, wrapTxErr(ctx, "try_claim_telegram_result_delivery", err)
	}
	if !found {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_result_deliveries(
			     bot_key_hash, task_id, dest_hash, backend_id, page_index, render_version,
			     owner_id, delivery_status, last_seq, retry_not_before, created_at, updated_at
			 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.BotKeyHash, rec.TaskID, rec.DestHash, rec.BackendID, rec.PageIndex, rec.RenderVersion,
			rec.OwnerID, status, rec.LastSeq, retryMs, createdAtMs, updatedAtMs,
		); err != nil {
			return false, TelegramResultDelivery{}, wrapTxErr(ctx, "try_claim_telegram_result_delivery", err)
		}
		if err := tx.Commit(); err != nil {
			return false, TelegramResultDelivery{}, wrapCommitErr("try_claim_telegram_result_delivery", err)
		}
		inserted := rec
		inserted.DeliveryStatus = status
		inserted.CreatedAt = unixMilliToTime(createdAtMs)
		inserted.UpdatedAt = unixMilliToTime(updatedAtMs)
		return true, inserted, nil
	}

	canReclaim := false
	switch existing.DeliveryStatus {
	case TelegramDeliveryRateLimited:
		if existing.RetryNotBefore.IsZero() || updatedAtMs >= existing.RetryNotBefore.UTC().UnixMilli() {
			canReclaim = true
		}
	case TelegramDeliveryFailed:
		canReclaim = allowRetryFailed
	}
	if !canReclaim || existing.OwnerID != rec.OwnerID {
		return false, existing, nil
	}

	nextSeq := max(existing.LastSeq, rec.LastSeq)
	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_result_deliveries
		 SET delivery_status = ?, last_seq = ?, retry_not_before = 0, updated_at = ?
		 WHERE bot_key_hash = ? AND task_id = ? AND dest_hash = ? AND backend_id = ? AND page_index = ? AND render_version = ?`,
		TelegramDeliveryPending, nextSeq, updatedAtMs,
		rec.BotKeyHash, rec.TaskID, rec.DestHash, rec.BackendID, rec.PageIndex, rec.RenderVersion,
	); err != nil {
		return false, TelegramResultDelivery{}, wrapTxErr(ctx, "try_claim_telegram_result_delivery", err)
	}
	if err := tx.Commit(); err != nil {
		return false, TelegramResultDelivery{}, wrapCommitErr("try_claim_telegram_result_delivery", err)
	}
	existing.DeliveryStatus = TelegramDeliveryPending
	existing.LastSeq = nextSeq
	existing.RetryNotBefore = time.Time{}
	existing.UpdatedAt = unixMilliToTime(updatedAtMs)
	return true, existing, nil
}

// UpdateTelegramResultDelivery persists a delivery status transition without altering task status.
// Terminal 'sent' and 'suppressed' records are never downgraded back to 'pending'/'failed'/'rate_limited'.
func (s *Store) UpdateTelegramResultDelivery(ctx context.Context, rec TelegramResultDelivery) error {
	if err := validateResultDelivery(rec); err != nil {
		return err
	}
	if s == nil {
		return ErrStoreClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrStoreClosed
	}

	updatedAtMs := resolveUTCUnixMilli(rec.UpdatedAt, time.Now().UTC())
	retryMs := timeToUnixMilliOrZero(rec.RetryNotBefore)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrapTxErr(ctx, "update_telegram_result_delivery", err)
	}
	defer func() { _ = tx.Rollback() }()

	existing, found, err := scanResultDelivery(tx, ctx, rec.BotKeyHash, rec.TaskID, rec.DestHash, rec.BackendID, rec.PageIndex, rec.RenderVersion)
	if err != nil {
		return wrapTxErr(ctx, "update_telegram_result_delivery", err)
	}
	if !found {
		createdAtMs := updatedAtMs
		if !rec.CreatedAt.IsZero() {
			createdAtMs = rec.CreatedAt.UTC().UnixMilli()
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO telegram_result_deliveries(
			     bot_key_hash, task_id, dest_hash, backend_id, page_index, render_version,
			     owner_id, delivery_status, last_seq, retry_not_before, created_at, updated_at
			 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.BotKeyHash, rec.TaskID, rec.DestHash, rec.BackendID, rec.PageIndex, rec.RenderVersion,
			rec.OwnerID, rec.DeliveryStatus, rec.LastSeq, retryMs, createdAtMs, updatedAtMs,
		); err != nil {
			return wrapTxErr(ctx, "update_telegram_result_delivery", err)
		}
		if err := tx.Commit(); err != nil {
			return wrapCommitErr("update_telegram_result_delivery", err)
		}
		return nil
	}

	if existing.OwnerID != rec.OwnerID {
		return fmt.Errorf("%w: result delivery owner mismatch", ErrInvalidTelegramReceipt)
	}
	if (existing.DeliveryStatus == TelegramDeliverySent || existing.DeliveryStatus == TelegramDeliverySuppressed) &&
		rec.DeliveryStatus != existing.DeliveryStatus {
		return nil
	}
	nextSeq := max(existing.LastSeq, rec.LastSeq)
	if _, err := tx.ExecContext(ctx,
		`UPDATE telegram_result_deliveries
		 SET delivery_status = ?, last_seq = ?, retry_not_before = ?, updated_at = ?
		 WHERE bot_key_hash = ? AND task_id = ? AND dest_hash = ? AND backend_id = ? AND page_index = ? AND render_version = ?`,
		rec.DeliveryStatus, nextSeq, retryMs, updatedAtMs,
		rec.BotKeyHash, rec.TaskID, rec.DestHash, rec.BackendID, rec.PageIndex, rec.RenderVersion,
	); err != nil {
		return wrapTxErr(ctx, "update_telegram_result_delivery", err)
	}
	if err := tx.Commit(); err != nil {
		return wrapCommitErr("update_telegram_result_delivery", err)
	}
	return nil
}

// ListTelegramResultDeliveriesForTask lists all independent delivery records for an owner's task.
func (s *Store) ListTelegramResultDeliveriesForTask(ctx context.Context, botKeyHash, ownerID, taskID string) ([]TelegramResultDelivery, error) {
	if !isSafeSanitizedToken(botKeyHash, maxTelegramTokenLen) ||
		!isSafeSanitizedToken(ownerID, maxTelegramTokenLen) ||
		!isSafeSanitizedToken(taskID, maxTelegramTokenLen) {
		return nil, ErrInvalidTelegramReceipt
	}
	db, err := s.activeDB()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT bot_key_hash, task_id, dest_hash, backend_id, page_index, render_version,
		        owner_id, delivery_status, last_seq, retry_not_before, created_at, updated_at
		 FROM telegram_result_deliveries
		 WHERE bot_key_hash = ? AND owner_id = ? AND task_id = ?
		 ORDER BY backend_id ASC, page_index ASC, render_version ASC, dest_hash ASC`,
		botKeyHash, ownerID, taskID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TelegramResultDelivery
	for rows.Next() {
		var rec TelegramResultDelivery
		var retryMs, createdMs, updatedMs int64
		if err := rows.Scan(
			&rec.BotKeyHash, &rec.TaskID, &rec.DestHash, &rec.BackendID, &rec.PageIndex, &rec.RenderVersion,
			&rec.OwnerID, &rec.DeliveryStatus, &rec.LastSeq, &retryMs, &createdMs, &updatedMs,
		); err != nil {
			return nil, err
		}
		rec.RetryNotBefore = unixMilliToTime(retryMs)
		rec.CreatedAt = unixMilliToTime(createdMs)
		rec.UpdatedAt = unixMilliToTime(updatedMs)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
