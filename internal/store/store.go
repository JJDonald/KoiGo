package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/task"
	_ "modernc.org/sqlite"
)

// ctxMutex is a non-reentrant 1-slot semaphore lock that supports context-aware acquisition
// (LockContext) while keeping standard Lock/Unlock semantics for write serialization.
type ctxMutex struct {
	ch chan struct{}
}

func newCtxMutex() ctxMutex {
	return ctxMutex{ch: make(chan struct{}, 1)}
}

func (m *ctxMutex) Lock() {
	m.ch <- struct{}{}
}

func (m *ctxMutex) Unlock() {
	<-m.ch
}

func (m *ctxMutex) LockContext(ctx context.Context) error {
	if ctx == nil {
		m.ch <- struct{}{}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.ch <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-m.ch
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Store manages the dedicated single-instance v0.2 SQLite database.
type Store struct {
	db     *sql.DB
	dbPath string
	lock   *fileLock
	mu     ctxMutex // serializes write transactions in-process on top of MaxOpenConns(1)
	closed atomic.Bool
}

// Open initializes a dedicated SQLite database at dbPath with 0700 data dir, exclusive process lock,
// foreign keys, WAL mode, busy_timeout, and atomic versioned migrations.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("store: db_path is required")
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("store: resolve db_path: %w", err)
	}
	dir := filepath.Dir(absPath)
	if err := preparePrivateDataDir(dir); err != nil {
		return nil, err
	}

	lock, err := acquireFileLock(absPath + ".lock")
	if err != nil {
		return nil, err
	}

	if err := preparePrivateDBFile(absPath); err != nil {
		_ = lock.Release()
		return nil, err
	}

	dsn := fmt.Sprintf("file:%s?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", filepath.ToSlash(absPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	// Single connection serializes writes cleanly without SQLITE_BUSY flakiness; transactions are kept short.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA synchronous = FULL;`,
		`PRAGMA busy_timeout = 5000;`,
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			_ = lock.Release()
			return nil, fmt.Errorf("store: apply pragma %q: %w", p, err)
		}
	}

	if err := runMigrations(ctx, db); err != nil {
		_ = db.Close()
		_ = lock.Release()
		return nil, err
	}
	if err := enforcePrivateAuxFiles(absPath); err != nil {
		_ = db.Close()
		_ = lock.Release()
		return nil, err
	}

	return &Store{
		db:     db,
		dbPath: absPath,
		lock:   lock,
		mu:     newCtxMutex(),
	}, nil
}

// Close cleanly checkpoints/closes SQLite and releases the exclusive process lock.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed.Store(true)
	var firstErr error
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			firstErr = err
		}
		s.db = nil
	}
	if s.lock != nil {
		if err := s.lock.Release(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.lock = nil
	}
	return firstErr
}

// SchemaVersion returns the highest applied migration version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// NewRandomID generates an opaque random hex identifier with an optional short prefix.
func NewRandomID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate random id: %w", err)
	}
	if prefix == "" {
		return hex.EncodeToString(b[:]), nil
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}

// HMACHash computes an unambiguous keyed HMAC-SHA256 hex digest over parts using versioned
// length-prefixed binary framing so arbitrary embedded delimiters (NUL, commas, newlines)
// can never alias distinct field boundaries (R10).
func HMACHash(secret []byte, parts ...string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("koigo-hmac-v2\x00"))
	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(parts)))
	_, _ = mac.Write(countBuf[:])
	var lenBuf [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(p)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write([]byte(p))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// HMACHashLegacyV1 reproduces the pre-R10 (commit 937d122) NUL-separated HMAC-SHA256 digest
// strictly for read-only backward-compatible idempotency lookup on upgraded databases (R10).
// New writes MUST always use HMACHash (koigo-hmac-v2 length-prefixed framing).
func HMACHashLegacyV1(secret []byte, parts ...string) string {
	mac := hmac.New(sha256.New, secret)
	for i, p := range parts {
		if i > 0 {
			_, _ = mac.Write([]byte{0})
		}
		_, _ = mac.Write([]byte(p))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func lookupIdempotencyRow(ctx context.Context, q rowQuerier, ownerID, idemHash, requestHash string, legacy *LegacyIdemCheck) (TaskBrief, bool, error) {
	var id, reqHash, status string
	var seq int64
	err := q.QueryRowContext(ctx,
		`SELECT id, request_hash, status, seq FROM tasks WHERE owner_id = ? AND idem_hash = ?`,
		ownerID, idemHash,
	).Scan(&id, &reqHash, &status, &seq)
	if err == nil {
		if reqHash != requestHash {
			return TaskBrief{}, false, ErrIdempotencyConflict
		}
		return TaskBrief{ID: id, Status: TaskStatus(status), Seq: seq}, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return TaskBrief{}, false, err
	}

	// Backward-compatible lookup for rows written by pre-R10 versions (937d122) using legacy v1 idem_hash:
	// In addition to matching legacy request_hash, we MUST structurally verify stored mode,
	// public_options_json (exact ordered backend_ids array, source_kind, download params, and inline
	// node_count) AND units ordered by ordinal so a legacy single backend ["east,west"] can NEVER
	// alias a new multi-backend ["east","west"] request (R10).
	if legacy != nil && legacy.IdemHash != "" && legacy.IdemHash != idemHash {
		var storedMode, storedOptsJSON string
		err = q.QueryRowContext(ctx,
			`SELECT id, request_hash, status, seq, mode, public_options_json FROM tasks WHERE owner_id = ? AND idem_hash = ?`,
			ownerID, legacy.IdemHash,
		).Scan(&id, &reqHash, &status, &seq, &storedMode, &storedOptsJSON)
		if err == nil {
			if legacy.RequestHash == "" || reqHash != legacy.RequestHash {
				return TaskBrief{}, false, ErrIdempotencyConflict
			}
			var storedOpts PublicTaskOptions
			if uErr := json.Unmarshal([]byte(storedOptsJSON), &storedOpts); uErr != nil {
				return TaskBrief{}, false, ErrIdempotencyConflict
			}
			if storedMode != legacy.Mode ||
				storedOpts.SourceKind != legacy.SourceKind ||
				storedOpts.DownloadDuration != legacy.DownloadDuration ||
				storedOpts.DownloadThreads != legacy.DownloadThreads ||
				!stringSlicesEqual(storedOpts.BackendIDs, legacy.BackendIDs) {
				return TaskBrief{}, false, ErrIdempotencyConflict
			}
			if legacy.SourceKind == "inline" && legacy.NodeCount > 0 && storedOpts.NodeCount != legacy.NodeCount {
				return TaskBrief{}, false, ErrIdempotencyConflict
			}
			// Cross-check exact ordered backend_ids against persisted units rows as well.
			uRows, qErr := q.QueryContext(ctx, `SELECT backend_id FROM units WHERE task_id = ? ORDER BY ordinal ASC`, id)
			if qErr != nil {
				return TaskBrief{}, false, qErr
			}
			var unitBackends []string
			for uRows.Next() {
				var bid string
				if sErr := uRows.Scan(&bid); sErr != nil {
					_ = uRows.Close()
					return TaskBrief{}, false, sErr
				}
				unitBackends = append(unitBackends, bid)
			}
			_ = uRows.Close()
			if rErr := uRows.Err(); rErr != nil {
				return TaskBrief{}, false, rErr
			}
			if !stringSlicesEqual(unitBackends, legacy.BackendIDs) {
				return TaskBrief{}, false, ErrIdempotencyConflict
			}
			return TaskBrief{ID: id, Status: TaskStatus(status), Seq: seq}, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return TaskBrief{}, false, err
		}
	}
	return TaskBrief{}, false, nil
}

// LookupIdempotency checks (owner_id, idem_hash) — including structurally verified backward-compatible
// legacy v1 hashes — BEFORE network import. Returns (brief, true, nil) on verified match,
// ErrIdempotencyConflict on mismatch or unprovable legacy equivalence, or (zero, false, nil) if not found (R10).
func (s *Store) LookupIdempotency(ctx context.Context, ownerID, idemHash, requestHash string, legacy *LegacyIdemCheck) (TaskBrief, bool, error) {
	return lookupIdempotencyRow(ctx, s.db, ownerID, idemHash, requestHash, legacy)
}

// FindTaskByIdemHash looks up an owner-scoped committed task strictly by (owner_id, idem_hash)
// for crash/commit-unknown reconciliation when a caller holds the exact logical idempotency hash.
func (s *Store) FindTaskByIdemHash(ctx context.Context, ownerID, idemHash string) (TaskBrief, bool, error) {
	db, err := s.activeDB()
	if err != nil {
		return TaskBrief{}, false, err
	}
	var id, status string
	var seq int64
	err = db.QueryRowContext(ctx,
		`SELECT id, status, seq FROM tasks WHERE owner_id = ? AND idem_hash = ?`,
		ownerID, idemHash,
	).Scan(&id, &status, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskBrief{}, false, nil
	}
	if err != nil {
		return TaskBrief{}, false, err
	}
	return TaskBrief{ID: id, Status: TaskStatus(status), Seq: seq}, true, nil
}

// AdmitTask atomically checks idempotency, principal queue depth, and UTC daily quota,
// creates task/units/initial pending slots, reserves quota, and inserts seq=1 task.created.
// When in.TelegramAuth is provided (M11), live Telegram subject authorization and revision are
// verified strictly inside the same SQLite write transaction AFTER acquiring the write lock.
func (s *Store) AdmitTask(ctx context.Context, in AdmitInput) (AdmitResult, error) {
	nodeCount := len(in.DisplayAliases)
	unitCount := len(in.BackendIDs)
	if nodeCount == 0 || unitCount == 0 {
		return AdmitResult{}, errors.New("store: backends and nodes must be non-empty")
	}

	unitNodeCosts := make([]int, unitCount)
	unitWorkCosts := make([]int, unitCount)
	totalNodeCost := 0
	totalWorkCost := 0

	if len(in.UnitSpecs) > 0 {
		if len(in.UnitSpecs) != unitCount {
			return AdmitResult{}, errors.New("store: unit_specs length must match backend_ids length")
		}
		for i, us := range in.UnitSpecs {
			if us.NodeCost <= 0 || us.WorkCost < 0 {
				return AdmitResult{}, errors.New("store: invalid per-unit quota cost")
			}
			unitNodeCosts[i] = us.NodeCost
			unitWorkCosts[i] = us.WorkCost
			totalNodeCost += us.NodeCost
			totalWorkCost += us.WorkCost
		}
	} else {
		perUnitNodeCost := nodeCount
		perUnitWorkCost := 0
		if in.Mode == task.ModeSpeed {
			perUnitWorkCost = nodeCount * int(in.DownloadDuration) * int(in.DownloadThreads)
		}
		for i := 0; i < unitCount; i++ {
			unitNodeCosts[i] = perUnitNodeCost
			unitWorkCosts[i] = perUnitWorkCost
		}
		totalNodeCost = perUnitNodeCost * unitCount
		totalWorkCost = perUnitWorkCost * unitCount
	}

	taskID, err := NewRandomID("t")
	if err != nil {
		return AdmitResult{}, err
	}
	unitIDs := make([]string, unitCount)
	for i := range unitIDs {
		uid, err := NewRandomID("u")
		if err != nil {
			return AdmitResult{}, err
		}
		unitIDs[i] = uid
	}

	pubOptJSON, err := json.Marshal(in.PublicOptions)
	if err != nil {
		return AdmitResult{}, fmt.Errorf("marshal public options: %w", err)
	}
	initSummary := TaskSummary{Total: unitCount * nodeCount}
	summaryJSON, err := json.Marshal(initSummary)
	if err != nil {
		return AdmitResult{}, err
	}
	initUnitStatsJSON, err := json.Marshal(UnitPublicStats{TotalNodes: nodeCount})
	if err != nil {
		return AdmitResult{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Capture evaluation clock STRICTLY inside the write transaction after acquiring the DB lock.
	evalClock := func() (time.Time, int64) {
		if in.TelegramAuth != nil && in.TelegramAuth.NowFunc != nil {
			t := in.TelegramAuth.NowFunc().UTC()
			return t, t.UnixMilli()
		}
		if !in.Now.IsZero() {
			t := in.Now.UTC()
			return t, t.UnixMilli()
		}
		t := time.Now().UTC()
		return t, t.UnixMilli()
	}

	// 0. Live in-transaction Telegram authorization check (if M11 Telegram caller) BEFORE any
	//    idempotency replay or quota write so waiting for the write lock across expiry NEVER succeeds!
	var tgState TelegramGrantState
	if in.TelegramAuth != nil {
		if in.TelegramAuth.Keys == nil || in.TelegramAuth.TelegramUID <= 0 {
			return AdmitResult{}, ErrAuthDenied
		}
		st, err := lookupTelegramGrantStateTx(ctx, tx, in.TelegramAuth.Keys, in.TelegramAuth.TelegramUID, evalClock)
		if err != nil {
			return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
		}
		if !st.Exists || (in.TelegramAuth.ExpectedOwnerID != "" && st.OwnerNamespaceID != in.TelegramAuth.ExpectedOwnerID) {
			return AdmitResult{}, ErrAuthDenied
		}
		if !st.EffectiveUse {
			if st.Use.Enabled && st.Use.ExpiresAt != nil {
				return AdmitResult{}, ErrAuthExpired
			}
			return AdmitResult{}, ErrAuthDenied
		}
		tgState = st
	}

	evalNow, nowMs := evalClock()
	if in.TelegramAuth != nil && !tgState.EvaluatedAt.IsZero() {
		evalNow = tgState.EvaluatedAt
		nowMs = evalNow.UTC().UnixMilli()
	}
	utcDay := evalNow.UTC().Format("2006-01-02")

	// 1. Re-check idempotency (both v2 and structurally verified legacy v1 keys) atomically inside write transaction (R10).
	if brief, found, err := lookupIdempotencyRow(ctx, tx, in.OwnerID, in.IdemHash, in.RequestHash, in.LegacyIdem); err != nil {
		if errors.Is(err, ErrIdempotencyConflict) {
			return AdmitResult{}, ErrIdempotencyConflict
		}
		return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
	} else if found {
		return AdmitResult{
			Replayed: true,
			Task:     brief,
		}, nil
	}

	// For a NEW task creation, verify subject authorization revision has not drifted since Prepare.
	if in.TelegramAuth != nil && in.TelegramAuth.RequireRevision && in.TelegramAuth.ExpectedRevision > 0 {
		if tgState.Revision != in.TelegramAuth.ExpectedRevision {
			return AdmitResult{}, ErrPlanStale
		}
	}

	// 2. Enforce principal active queue depth (queued + running tasks).
	if in.Limits.MaxQueueDepth > 0 {
		var activeTasks int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM tasks WHERE owner_id = ? AND status IN ('queued','running')`,
			in.OwnerID,
		).Scan(&activeTasks); err != nil {
			return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
		}
		if activeTasks >= in.Limits.MaxQueueDepth {
			return AdmitResult{}, ErrQueueFull
		}
	}

	// 3. Enforce UTC daily node_cost and work_cost quotas atomically.
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO quota_daily(owner_id, utc_day, nodes_reserved, nodes_used, work_reserved, work_used) VALUES(?, ?, 0, 0, 0, 0)`,
		in.OwnerID, utcDay,
	); err != nil {
		return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
	}
	var q QuotaDaily
	if err := tx.QueryRowContext(ctx,
		`SELECT nodes_reserved, nodes_used, work_reserved, work_used FROM quota_daily WHERE owner_id = ? AND utc_day = ?`,
		in.OwnerID, utcDay,
	).Scan(&q.NodesReserved, &q.NodesUsed, &q.WorkReserved, &q.WorkUsed); err != nil {
		return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
	}
	if in.Limits.DailyNodeUnitLimit > 0 && q.NodesUsed+q.NodesReserved+totalNodeCost > in.Limits.DailyNodeUnitLimit {
		return AdmitResult{}, ErrQuotaExceeded
	}
	if in.Limits.DailyWorkLimit > 0 && totalWorkCost > 0 && q.WorkUsed+q.WorkReserved+totalWorkCost > in.Limits.DailyWorkLimit {
		return AdmitResult{}, ErrQuotaExceeded
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE quota_daily SET nodes_reserved = nodes_reserved + ?, work_reserved = work_reserved + ? WHERE owner_id = ? AND utc_day = ?`,
		totalNodeCost, totalWorkCost, in.OwnerID, utcDay,
	); err != nil {
		return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
	}

	// 4. Insert task row with seq=1.
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO tasks(id, owner_id, idem_hash, request_hash, mode, public_options_json, status, cancel_requested, seq, summary_json, created_at, reason_code)
		 VALUES(?, ?, ?, ?, ?, ?, 'queued', 0, 1, ?, ?, '')`,
		taskID, in.OwnerID, in.IdemHash, in.RequestHash, in.Mode, string(pubOptJSON), string(summaryJSON), nowMs,
	); err != nil {
		return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
	}

	// 5. Insert units, deduplicated task/unit script manifests (schema v9), initial pending slots, and quota_units rows.
	insertedTaskScripts := make(map[string]struct{})
	taskScriptOrdinal := 0
	for ord, backendID := range in.BackendIDs {
		uid := unitIDs[ord]
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO units(id, task_id, ordinal, backend_id, status, final_frame_received, final_frame_incomplete, remote_cancel_confirmed, stats_json, reason_code)
			 VALUES(?, ?, ?, ?, 'queued', 0, 0, 0, ?, '')`,
			uid, taskID, ord, backendID, string(initUnitStatsJSON),
		); err != nil {
			return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO quota_units(unit_id, owner_id, utc_day, node_cost, work_cost, state) VALUES(?, ?, ?, ?, ?, 'reserved')`,
			uid, in.OwnerID, utcDay, unitNodeCosts[ord], unitWorkCosts[ord],
		); err != nil {
			return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
		}
		if ord < len(in.UnitSpecs) && len(in.UnitSpecs[ord].Scripts) > 0 {
			seenUnitScripts := make(map[string]struct{}, len(in.UnitSpecs[ord].Scripts))
			unitScriptOrd := 0
			for _, sc := range in.UnitSpecs[ord].Scripts {
				sid := strings.TrimSpace(sc.ScriptID)
				if sid == "" {
					return AdmitResult{}, wrapRollbackErr("admit_task", errors.New("store: script_id must be non-empty"))
				}
				if sc.ScriptType != "media" && sc.ScriptType != "ip" {
					return AdmitResult{}, wrapRollbackErr("admit_task", fmt.Errorf("store: invalid script_type %q", sc.ScriptType))
				}
				if sc.SourceKind != "inline" && sc.SourceKind != "file" {
					return AdmitResult{}, wrapRollbackErr("admit_task", fmt.Errorf("store: invalid script source_kind %q", sc.SourceKind))
				}
				if sc.ContentBytes <= 0 || strings.TrimSpace(sc.ContentSHA256) == "" {
					return AdmitResult{}, wrapRollbackErr("admit_task", errors.New("store: script manifest requires positive content_bytes and content_sha256"))
				}
				disp := miaospeed.SanitizeMatrixText(sc.DisplayName, 48)
				if disp == "" {
					disp = sid
				}
				if _, exists := insertedTaskScripts[sid]; !exists {
					if _, err := tx.ExecContext(ctx,
						`INSERT INTO task_scripts(task_id, script_id, script_type, display_name, source_kind, content_sha256, content_bytes, timeout_ms, rank, ordinal)
						 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
						taskID, sid, sc.ScriptType, disp, sc.SourceKind, strings.TrimSpace(sc.ContentSHA256), sc.ContentBytes, int64(sc.TimeoutMs), sc.Rank, taskScriptOrdinal,
					); err != nil {
						return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
					}
					insertedTaskScripts[sid] = struct{}{}
					taskScriptOrdinal++
				}
				if _, dupUnit := seenUnitScripts[sid]; !dupUnit {
					if _, err := tx.ExecContext(ctx,
						`INSERT INTO unit_scripts(unit_id, task_id, script_id, ordinal) VALUES(?, ?, ?, ?)`,
						uid, taskID, sid, unitScriptOrd,
					); err != nil {
						return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
					}
					seenUnitScripts[sid] = struct{}{}
					unitScriptOrd++
				}
			}
		}
		for idx, alias := range in.DisplayAliases {
			safeAlias := SanitizeDisplayAlias(alias, idx)
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO slots(unit_id, input_index, display_alias, status, usable, metrics_json, reason_code, updated_at)
				 VALUES(?, ?, ?, 'pending', 0, '[]', '', ?)`,
				uid, idx, safeAlias, nowMs,
			); err != nil {
				return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
			}
		}
	}

	// 6. Insert seq=1 task.created event.
	deltaBytes, _ := json.Marshal(map[string]any{
		"task_id": taskID,
		"seq":     1,
		"status":  TaskQueued,
		"mode":    in.Mode,
		"summary": initSummary,
	})
	ev := EventRecord{
		TaskID:          taskID,
		Seq:             1,
		Kind:            "task.created",
		PublicDeltaJSON: string(deltaBytes),
		CreatedAtMs:     nowMs,
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO events(task_id, seq, kind, public_delta_json, created_at) VALUES(?, ?, ?, ?, ?)`,
		ev.TaskID, ev.Seq, ev.Kind, ev.PublicDeltaJSON, ev.CreatedAtMs,
	); err != nil {
		return AdmitResult{}, wrapTxErr(ctx, "admit_task", err)
	}

	if err := tx.Commit(); err != nil {
		return AdmitResult{}, wrapCommitErr("admit_task", err)
	}

	return AdmitResult{
		Replayed: false,
		Task:     TaskBrief{ID: taskID, Status: TaskQueued, Seq: 1},
		UnitIDs:  unitIDs,
		Events:   []EventRecord{ev},
	}, nil
}

// ClaimUnit conditionally transitions one queued unit to running if its task is neither cancelled nor terminal,
// atomically converting its quota from reserved to used and emitting unit.started.
func (s *Store) ClaimUnit(ctx context.Context, unitID string, now time.Time) (ClaimResult, error) {
	return s.ClaimUnitIf(ctx, unitID, now, nil)
}

// ClaimUnitIf performs ClaimUnit with an additional eligibility check evaluated atomically inside
// the SQLite write transaction BEFORE transitioning the unit to running or converting quota to used (R07).
// Storage failures are wrapped in *WriteError distinguishing explicit rollbacks from commit-unknown (R06).
func (s *Store) ClaimUnitIf(ctx context.Context, unitID string, now time.Time, eligible func(backendID string) bool) (ClaimResult, error) {
	return s.ClaimUnitWithAuth(ctx, unitID, now, nil, eligible)
}

// ClaimUnitWithAuth atomically verifies live Telegram authorization (on the SAME SQLite write
// transaction without re-locking Store.mu) and backend eligibility BEFORE transitioning a queued
// unit to running or converting its reserved quota to used (M11 Spec §5.2.3).
//
// Error classification (A1 / OPUS-006):
//   - Waiting for Store.mu or the single SQLite connection in BeginTx hitting ctx.DeadlineExceeded
//     strictly BEFORE any transaction begins returns ErrClaimWaitTimeout (IsWriteError == false).
//   - Waiting hitting ctx.Canceled strictly BEFORE any transaction begins returns context.Canceled.
//   - Any non-context error in BeginTx, or ANY error AFTER BeginTx succeeds (including in-tx
//     DeadlineExceeded), returns *WriteError{CommitUnknown: false}.
//   - Any error from tx.Commit() returns *WriteError{CommitUnknown: true}.
func (s *Store) ClaimUnitWithAuth(ctx context.Context, unitID string, now time.Time, authCheck *TelegramAuthCheck, eligible func(backendID string) bool) (ClaimResult, error) {
	if s == nil || s.closed.Load() {
		return ClaimResult{}, wrapRollbackErr("claim_unit", ErrStoreClosed)
	}
	if err := s.mu.LockContext(ctx); err != nil {
		if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) && errors.Is(err, context.DeadlineExceeded) {
			return ClaimResult{}, wrapClaimWaitTimeout(err)
		}
		if ctx != nil && errors.Is(ctx.Err(), context.Canceled) && errors.Is(err, context.Canceled) {
			return ClaimResult{}, err
		}
		return ClaimResult{}, wrapRollbackErr("claim_unit", err)
	}
	defer s.mu.Unlock()

	if s.db == nil || s.closed.Load() {
		return ClaimResult{}, wrapRollbackErr("claim_unit", ErrStoreClosed)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) && errors.Is(err, context.DeadlineExceeded) {
			return ClaimResult{}, wrapClaimWaitTimeout(err)
		}
		if ctx != nil && errors.Is(ctx.Err(), context.Canceled) && errors.Is(err, context.Canceled) {
			return ClaimResult{}, err
		}
		return ClaimResult{}, wrapRollbackErr("claim_unit", err)
	}
	defer func() { _ = tx.Rollback() }()

	evalClock := func() (time.Time, int64) {
		if authCheck != nil && authCheck.NowFunc != nil {
			t := authCheck.NowFunc().UTC()
			return t, t.UnixMilli()
		}
		if !now.IsZero() {
			t := now.UTC()
			return t, t.UnixMilli()
		}
		t := time.Now().UTC()
		return t, t.UnixMilli()
	}

	var taskID, backendID, unitStatus, taskStatus string
	var cancelReq int
	err = tx.QueryRowContext(ctx,
		`SELECT u.task_id, u.backend_id, u.status, t.status, t.cancel_requested
		 FROM units u JOIN tasks t ON u.task_id = t.id
		 WHERE u.id = ?`,
		unitID,
	).Scan(&taskID, &backendID, &unitStatus, &taskStatus, &cancelReq)
	if errors.Is(err, sql.ErrNoRows) {
		return ClaimResult{Claimed: false}, nil
	}
	if err != nil {
		return ClaimResult{}, wrapRollbackErr("claim_unit", err)
	}
	if cancelReq != 0 || TaskStatus(taskStatus).IsTerminal() || TaskStatus(unitStatus) != TaskQueued {
		return ClaimResult{Claimed: false, TaskID: taskID, UnitID: unitID}, nil
	}

	// Live in-tx Telegram grant/expiry/revision verification BEFORE any quota conversion or dialing!
	var nowMs int64
	if authCheck != nil {
		if authCheck.Keys == nil || authCheck.TelegramUID <= 0 {
			return ClaimResult{Claimed: false, RejectedAuth: true, AuthReason: "actor_not_authorized", TaskID: taskID, UnitID: unitID}, nil
		}
		st, err := lookupTelegramGrantStateTx(ctx, tx, authCheck.Keys, authCheck.TelegramUID, evalClock)
		if err != nil {
			return ClaimResult{}, wrapRollbackErr("claim_unit", err)
		}
		if !st.Exists || (authCheck.ExpectedOwnerID != "" && st.OwnerNamespaceID != authCheck.ExpectedOwnerID) {
			return ClaimResult{Claimed: false, RejectedAuth: true, AuthReason: "actor_not_authorized", TaskID: taskID, UnitID: unitID}, nil
		}
		if !st.EffectiveUse {
			reason := "actor_use_revoked"
			if st.Use.Enabled && st.Use.ExpiresAt != nil {
				reason = "actor_use_expired"
			}
			return ClaimResult{Claimed: false, RejectedAuth: true, AuthReason: reason, TaskID: taskID, UnitID: unitID}, nil
		}
		if authCheck.RequireRevision && authCheck.ExpectedRevision > 0 && st.Revision != authCheck.ExpectedRevision {
			return ClaimResult{Claimed: false, RejectedAuth: true, AuthReason: "auth_revision_changed", TaskID: taskID, UnitID: unitID}, nil
		}
		nowMs = st.EvaluatedAt.UTC().UnixMilli()
	} else {
		_, nowMs = evalClock()
	}

	if eligible != nil && !eligible(backendID) {
		return ClaimResult{Claimed: false, RejectedUnavailable: true, TaskID: taskID, UnitID: unitID}, nil
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE units SET status = 'running', started_at = ? WHERE id = ? AND status = 'queued'`,
		nowMs, unitID,
	)
	if err != nil {
		return ClaimResult{}, wrapRollbackErr("claim_unit", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ClaimResult{}, wrapRollbackErr("claim_unit", err)
	}
	if affected != 1 {
		return ClaimResult{Claimed: false, TaskID: taskID, UnitID: unitID}, nil
	}

	// Atomically transition reserved -> used for this unit's quota.
	if err := transitionUnitQuotaLocked(ctx, tx, unitID, "used"); err != nil {
		return ClaimResult{}, wrapRollbackErr("claim_unit", err)
	}

	if TaskStatus(taskStatus) == TaskQueued {
		if _, err := tx.ExecContext(ctx,
			`UPDATE tasks SET status = 'running', started_at = COALESCE(started_at, ?) WHERE id = ? AND status = 'queued'`,
			nowMs, taskID,
		); err != nil {
			return ClaimResult{}, wrapRollbackErr("claim_unit", err)
		}
	}

	ev, err := appendEventTx(ctx, tx, taskID, "unit.started", nowMs, func(seq int64) map[string]any {
		return map[string]any{
			"task_id":    taskID,
			"seq":        seq,
			"unit_id":    unitID,
			"backend_id": backendID,
			"status":     TaskRunning,
		}
	})
	if err != nil {
		return ClaimResult{}, wrapRollbackErr("claim_unit", err)
	}

	if err := tx.Commit(); err != nil {
		return ClaimResult{}, wrapCommitErr("claim_unit", err)
	}
	return ClaimResult{
		Claimed: true,
		TaskID:  taskID,
		UnitID:  unitID,
		Events:  []EventRecord{ev},
	}, nil
}

// AbortQueuedUnitsForAuth atomically transitions ALL still-queued units of taskID to failed with
// reasonCode (e.g. actor_use_revoked / actor_use_expired), releases each unit's reserved quota ONCE,
// preserves any already-completed or running units untouched, and finalizes the task if no running
// units remain (M11 Spec §5.2.2–5.2.3).
func (s *Store) AbortQueuedUnitsForAuth(ctx context.Context, taskID, reasonCode string, now time.Time) ([]EventRecord, bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UTC().UnixMilli()
	if strings.TrimSpace(reasonCode) == "" {
		reasonCode = "actor_use_revoked"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
	}
	defer func() { _ = tx.Rollback() }()

	var curTaskStatus string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM tasks WHERE id = ?`, taskID).Scan(&curTaskStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, true, nil
		}
		return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
	}
	if TaskStatus(curTaskStatus).IsTerminal() {
		return nil, true, nil
	}

	queuedIDs, err := queryUnitIDsByStatusTx(ctx, tx, taskID, TaskQueued)
	if err != nil {
		return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
	}

	var emitted []EventRecord
	for _, uid := range queuedIDs {
		missingEvs, err := markPendingSlotsMissingTx(ctx, tx, taskID, uid, nowMs)
		if err != nil {
			return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
		}
		emitted = append(emitted, missingEvs...)

		if err := releaseReservedUnitQuotaIfNeededTx(ctx, tx, uid); err != nil {
			return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
		}
		unitStats, err := recomputeUnitStatsTx(ctx, tx, uid, nil)
		if err != nil {
			return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE units SET status = 'failed', finished_at = ?, remote_cancel_confirmed = 0, stats_json = ?, reason_code = ?
			 WHERE id = ? AND status = 'queued'`,
			nowMs, mustMarshalJSON(unitStats), reasonCode, uid,
		); err != nil {
			return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
		}
		summary, err := recomputeTaskSummaryTx(ctx, tx, taskID)
		if err != nil {
			return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
		}
		evUnit, err := appendEventTx(ctx, tx, taskID, "unit.finished", nowMs, func(seq int64) map[string]any {
			return map[string]any{
				"task_id":                 taskID,
				"seq":                     seq,
				"unit_id":                 uid,
				"status":                  TaskFailed,
				"final_frame_received":    false,
				"final_frame_incomplete":  false,
				"remote_cancel_confirmed": false,
				"reason_code":             reasonCode,
				"stats":                   unitStats,
				"summary":                 summary,
			}
		})
		if err != nil {
			return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
		}
		emitted = append(emitted, evUnit)
	}

	summary, err := recomputeTaskSummaryTx(ctx, tx, taskID)
	if err != nil {
		return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
	}
	taskTerminal, evTask, err := maybeFinalizeTaskTx(ctx, tx, taskID, nowMs, summary)
	if err != nil {
		return nil, false, wrapRollbackErr("abort_queued_for_auth", err)
	}
	if evTask != nil {
		emitted = append(emitted, *evTask)
	}

	if err := tx.Commit(); err != nil {
		return nil, false, wrapCommitErr("abort_queued_for_auth", err)
	}
	return emitted, taskTerminal, nil
}

// isAllowedSlotProgressTransition reports whether a running unit may transition a slot row
// from curStatus to nextStatus via RecordSlotUpdate (A2 / OPUS-008).
// Notably, running nodes may legitimately transition from completed/node_failed/conflict -> conflict
// (internal/task/merger.go:266-300), while missing or invalid target states are never permitted.
func isAllowedSlotProgressTransition(curStatus string, nextStatus task.SlotStatus) bool {
	switch nextStatus {
	case task.SlotCompleted, task.SlotNodeFailed:
		return curStatus == string(task.SlotPending)
	case task.SlotConflict:
		return curStatus == string(task.SlotPending) ||
			curStatus == string(task.SlotCompleted) ||
			curStatus == string(task.SlotNodeFailed) ||
			curStatus == string(task.SlotConflict)
	default:
		return false
	}
}

// RecordQueueUpdate persists a sanitized unit.queue event strictly when unitID belongs to taskID,
// the task is non-terminal, and the unit is currently running. Late or mismatched updates make
// zero database mutations and return (EventRecord{}, nil) with ev.Committed() == false (A2 / OPUS-008).
func (s *Store) RecordQueueUpdate(ctx context.Context, taskID, unitID string, queuing int, now time.Time) (EventRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UTC().UnixMilli()

	if s == nil || s.closed.Load() {
		return EventRecord{}, wrapRollbackErr("record_queue_update", ErrStoreClosed)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil || s.closed.Load() {
		return EventRecord{}, wrapRollbackErr("record_queue_update", ErrStoreClosed)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_queue_update", err)
	}
	defer func() { _ = tx.Rollback() }()

	var dbTaskID, unitStatus, taskStatus string
	err = tx.QueryRowContext(ctx,
		`SELECT u.task_id, u.status, t.status
		 FROM units u JOIN tasks t ON u.task_id = t.id
		 WHERE u.id = ?`,
		unitID,
	).Scan(&dbTaskID, &unitStatus, &taskStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return EventRecord{}, nil
	}
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_queue_update", err)
	}
	if dbTaskID != taskID || TaskStatus(taskStatus).IsTerminal() || TaskStatus(unitStatus) != TaskRunning {
		return EventRecord{}, nil
	}

	ev, err := appendEventTx(ctx, tx, taskID, "unit.queue", nowMs, func(seq int64) map[string]any {
		return map[string]any{
			"task_id": taskID,
			"seq":     seq,
			"unit_id": unitID,
			"queuing": queuing,
		}
	})
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_queue_update", err)
	}
	if err := tx.Commit(); err != nil {
		return EventRecord{}, wrapCommitErr("record_queue_update", err)
	}
	return ev, nil
}

// RecordSlotUpdate atomically updates one slot row, unit stats, task summary, seq, and appends
// slot.updated strictly when unitID belongs to taskID, the task is non-terminal, the unit is
// running, and the slot transition is permitted (including running completed/node_failed -> conflict).
// Late or invalid updates perform zero mutations and return (EventRecord{}, nil) with
// ev.Committed() == false (A2 / OPUS-008).
func (s *Store) RecordSlotUpdate(ctx context.Context, taskID, unitID string, slot task.SlotResult, stats task.Stats, now time.Time) (EventRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UTC().UnixMilli()

	metrics := SanitizeSlotMetrics(slot)
	metricsJSON, err := json.Marshal(metrics)
	if err != nil {
		return EventRecord{}, err
	}
	usableInt := 0
	if slot.Usable {
		usableInt = 1
	}

	if s == nil || s.closed.Load() {
		return EventRecord{}, wrapRollbackErr("record_slot_update", ErrStoreClosed)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil || s.closed.Load() {
		return EventRecord{}, wrapRollbackErr("record_slot_update", ErrStoreClosed)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}
	defer func() { _ = tx.Rollback() }()

	var dbTaskID, unitStatus, taskStatus string
	err = tx.QueryRowContext(ctx,
		`SELECT u.task_id, u.status, t.status
		 FROM units u JOIN tasks t ON u.task_id = t.id
		 WHERE u.id = ?`,
		unitID,
	).Scan(&dbTaskID, &unitStatus, &taskStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return EventRecord{}, nil
	}
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}
	if dbTaskID != taskID || TaskStatus(taskStatus).IsTerminal() || TaskStatus(unitStatus) != TaskRunning {
		return EventRecord{}, nil
	}

	var curSlotStatus string
	err = tx.QueryRowContext(ctx,
		`SELECT status FROM slots WHERE unit_id = ? AND input_index = ?`,
		unitID, slot.InputIndex,
	).Scan(&curSlotStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return EventRecord{}, nil
	}
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}
	if !isAllowedSlotProgressTransition(curSlotStatus, slot.Status) {
		return EventRecord{}, nil
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE slots SET status = ?, usable = ?, metrics_json = ?, reason_code = ?, updated_at = ?
		 WHERE unit_id = ? AND input_index = ? AND status = ?`,
		string(slot.Status), usableInt, string(metricsJSON), slot.ReasonCode, nowMs, unitID, slot.InputIndex, curSlotStatus,
	)
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}
	if affected != 1 {
		return EventRecord{}, nil
	}

	baseStats := StatsToPublic(stats)
	unitStats, err := recomputeUnitStatsTx(ctx, tx, unitID, &baseStats)
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE units SET stats_json = ? WHERE id = ?`, mustMarshalJSON(unitStats), unitID); err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}

	summary, err := recomputeTaskSummaryTx(ctx, tx, taskID)
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}

	ev, err := appendEventTx(ctx, tx, taskID, "slot.updated", nowMs, func(seq int64) map[string]any {
		delta := map[string]any{
			"task_id":     taskID,
			"seq":         seq,
			"unit_id":     unitID,
			"input_index": slot.InputIndex,
			"status":      string(slot.Status),
			"usable":      slot.Usable,
			"metrics":     metrics,
			"summary":     summary,
		}
		if slot.ReasonCode != "" {
			delta["reason_code"] = slot.ReasonCode
		}
		return delta
	})
	if err != nil {
		return EventRecord{}, wrapRollbackErr("record_slot_update", err)
	}

	if err := tx.Commit(); err != nil {
		return EventRecord{}, wrapCommitErr("record_slot_update", err)
	}
	return ev, nil
}

// FinishUnit atomically finalizes one unit, fills any still-pending slots as missing, releases quota
// only if still reserved (unclaimed), recomputes task summary, emits unit.finished, and if all units
// are now terminal, finalizes the task and emits task.finished in the same transaction.
func (s *Store) FinishUnit(ctx context.Context, in FinishUnitInput) ([]EventRecord, bool, error) {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	nowMs := in.Now.UTC().UnixMilli()

	if s == nil || s.closed.Load() {
		return nil, false, wrapRollbackErr("finish_unit", ErrStoreClosed)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil || s.closed.Load() {
		return nil, false, wrapRollbackErr("finish_unit", ErrStoreClosed)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}
	defer func() { _ = tx.Rollback() }()

	var dbTaskID, curUnitStatus, curTaskStatus string
	var cancelReq int
	if err := tx.QueryRowContext(ctx,
		`SELECT u.task_id, u.status, t.status, t.cancel_requested FROM units u JOIN tasks t ON u.task_id = t.id WHERE u.id = ?`,
		in.UnitID,
	).Scan(&dbTaskID, &curUnitStatus, &curTaskStatus, &cancelReq); err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}
	if in.TaskID != "" && dbTaskID != in.TaskID {
		return nil, false, nil
	}
	if TaskStatus(curUnitStatus).IsTerminal() || TaskStatus(curTaskStatus).IsTerminal() {
		return nil, TaskStatus(curTaskStatus).IsTerminal(), nil
	}

	// Persist any final reconciled slots (e.g., single-residual backfill) before marking leftovers missing.
	var emitted []EventRecord
	for _, slot := range in.FinalSlots {
		if slot.Status == task.SlotPending {
			continue
		}
		metrics := SanitizeSlotMetrics(slot)
		metricsJSON, err := json.Marshal(metrics)
		if err != nil {
			return nil, false, wrapRollbackErr("finish_unit", err)
		}
		usableInt := 0
		if slot.Usable {
			usableInt = 1
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE slots SET status = ?, usable = ?, metrics_json = ?, reason_code = ?, updated_at = ?
			 WHERE unit_id = ? AND input_index = ? AND status = 'pending'`,
			string(slot.Status), usableInt, string(metricsJSON), slot.ReasonCode, nowMs, in.UnitID, slot.InputIndex,
		)
		if err != nil {
			return nil, false, wrapRollbackErr("finish_unit", err)
		}
		if affected, affErr := res.RowsAffected(); affErr != nil {
			return nil, false, wrapRollbackErr("finish_unit", affErr)
		} else if affected == 1 {
			curSum, err := recomputeTaskSummaryTx(ctx, tx, in.TaskID)
			if err != nil {
				return nil, false, wrapRollbackErr("finish_unit", err)
			}
			evSlot, err := appendEventTx(ctx, tx, in.TaskID, "slot.updated", nowMs, func(seq int64) map[string]any {
				delta := map[string]any{
					"task_id":     in.TaskID,
					"seq":         seq,
					"unit_id":     in.UnitID,
					"input_index": slot.InputIndex,
					"status":      string(slot.Status),
					"usable":      slot.Usable,
					"metrics":     metrics,
					"summary":     curSum,
				}
				if slot.ReasonCode != "" {
					delta["reason_code"] = slot.ReasonCode
				}
				return delta
			})
			if err != nil {
				return nil, false, wrapRollbackErr("finish_unit", err)
			}
			emitted = append(emitted, evSlot)
		}
	}

	// Any remaining pending slots become missing and emit slot.updated for SSE consistency (R02).
	missingEvs, err := markPendingSlotsMissingTx(ctx, tx, in.TaskID, in.UnitID, nowMs)
	if err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}
	emitted = append(emitted, missingEvs...)

	// If cancel was committed before finish, honour cancelled status for this unit.
	unitStatus := in.Status
	reasonCode := in.ReasonCode
	if cancelReq != 0 && unitStatus != TaskCancelled {
		unitStatus = TaskCancelled
		reasonCode = "cancelled"
	}

	// Release quota ONLY if unit was never claimed (still reserved). Used quota is never refunded.
	if err := releaseReservedUnitQuotaIfNeededTx(ctx, tx, in.UnitID); err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}

	// Recompute unit stats directly from the final committed slots in the same transaction (R02).
	unitStats, err := recomputeUnitStatsTx(ctx, tx, in.UnitID, &in.Stats)
	if err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}
	unitStatsJSON, err := json.Marshal(unitStats)
	if err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}
	ffRecv := boolToInt(in.FinalFrameReceived)
	ffInc := boolToInt(in.FinalFrameIncomplete)
	remCancel := boolToInt(in.RemoteCancelConfirmed)

	var protoVal any
	if in.ProtocolStatus != nil {
		protoVal = *in.ProtocolStatus
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE units
		 SET status = ?, protocol_status = ?, finished_at = ?, final_frame_received = ?, final_frame_incomplete = ?,
		     remote_cancel_confirmed = ?, stats_json = ?, reason_code = ?
		 WHERE id = ?`,
		string(unitStatus), protoVal, nowMs, ffRecv, ffInc, remCancel, string(unitStatsJSON), reasonCode, in.UnitID,
	); err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}

	summary, err := recomputeTaskSummaryTx(ctx, tx, in.TaskID)
	if err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}

	evUnit, err := appendEventTx(ctx, tx, in.TaskID, "unit.finished", nowMs, func(seq int64) map[string]any {
		d := map[string]any{
			"task_id":                 in.TaskID,
			"seq":                     seq,
			"unit_id":                 in.UnitID,
			"status":                  unitStatus,
			"final_frame_received":    in.FinalFrameReceived,
			"final_frame_incomplete":  in.FinalFrameIncomplete,
			"remote_cancel_confirmed": in.RemoteCancelConfirmed,
			"stats":                   unitStats,
			"summary":                 summary,
		}
		if in.ProtocolStatus != nil {
			d["protocol_status"] = *in.ProtocolStatus
		}
		if reasonCode != "" {
			d["reason_code"] = reasonCode
		}
		return d
	})
	if err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}
	emitted = append(emitted, evUnit)

	taskTerminal, evTask, err := maybeFinalizeTaskTx(ctx, tx, in.TaskID, nowMs, summary)
	if err != nil {
		return nil, false, wrapRollbackErr("finish_unit", err)
	}
	if evTask != nil {
		emitted = append(emitted, *evTask)
	}

	if err := tx.Commit(); err != nil {
		return nil, false, wrapCommitErr("finish_unit", err)
	}
	return emitted, taskTerminal, nil
}

// RequestCancel atomically marks cancel_requested=1 (idempotently), cancels all still-queued units
// with reserved quota release, and immediately finalizes the task as cancelled if no running units remain.
func (s *Store) RequestCancel(ctx context.Context, ownerID, taskID string, now time.Time) (CancelResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UTC().UnixMilli()

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}
	defer func() { _ = tx.Rollback() }()

	var statusStr string
	var cancelReq int
	var seq int64
	err = tx.QueryRowContext(ctx,
		`SELECT status, cancel_requested, seq FROM tasks WHERE id = ? AND owner_id = ?`,
		taskID, ownerID,
	).Scan(&statusStr, &cancelReq, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return CancelResult{}, ErrNotFound
	}
	if err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}

	st := TaskStatus(statusStr)
	if st.IsTerminal() {
		return CancelResult{
			AlreadyTerminal: true,
			Task:            TaskBrief{ID: taskID, Status: st, Seq: seq},
			TaskNowTerminal: true,
		}, nil
	}

	// Collect running unit IDs so the scheduler can cancel their active contexts even on idempotent retry.
	runningIDs, err := queryUnitIDsByStatusTx(ctx, tx, taskID, TaskRunning)
	if err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}

	if cancelReq == 1 {
		return CancelResult{
			AlreadyTerminal: false,
			Task:            TaskBrief{ID: taskID, Status: st, Seq: seq},
			RunningUnitIDs:  runningIDs,
		}, nil
	}

	if _, err := tx.ExecContext(ctx, `UPDATE tasks SET cancel_requested = 1 WHERE id = ?`, taskID); err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}

	var emitted []EventRecord
	evReq, err := appendEventTx(ctx, tx, taskID, "task.cancel_requested", nowMs, func(s int64) map[string]any {
		return map[string]any{
			"task_id":                 taskID,
			"seq":                     s,
			"cancel_requested":        true,
			"remote_cancel_confirmed": false,
		}
	})
	if err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}
	emitted = append(emitted, evReq)

	// Immediately cancel all still-queued units and release their reserved quotas.
	queuedIDs, err := queryUnitIDsByStatusTx(ctx, tx, taskID, TaskQueued)
	if err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}
	for _, uid := range queuedIDs {
		missingEvs, err := markPendingSlotsMissingTx(ctx, tx, taskID, uid, nowMs)
		if err != nil {
			return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
		}
		emitted = append(emitted, missingEvs...)

		if err := releaseReservedUnitQuotaIfNeededTx(ctx, tx, uid); err != nil {
			return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
		}
		unitStats, err := recomputeUnitStatsTx(ctx, tx, uid, nil)
		if err != nil {
			return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE units SET status = 'cancelled', finished_at = ?, remote_cancel_confirmed = 0, stats_json = ?, reason_code = 'cancelled_while_queued'
			 WHERE id = ? AND status = 'queued'`,
			nowMs, mustMarshalJSON(unitStats), uid,
		); err != nil {
			return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
		}
		summary, err := recomputeTaskSummaryTx(ctx, tx, taskID)
		if err != nil {
			return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
		}
		evUnit, err := appendEventTx(ctx, tx, taskID, "unit.finished", nowMs, func(s int64) map[string]any {
			return map[string]any{
				"task_id":                 taskID,
				"seq":                     s,
				"unit_id":                 uid,
				"status":                  TaskCancelled,
				"final_frame_received":    false,
				"final_frame_incomplete":  false,
				"remote_cancel_confirmed": false,
				"reason_code":             "cancelled_while_queued",
				"stats":                   unitStats,
				"summary":                 summary,
			}
		})
		if err != nil {
			return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
		}
		emitted = append(emitted, evUnit)
	}

	summary, err := recomputeTaskSummaryTx(ctx, tx, taskID)
	if err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}
	taskTerminal, evTask, err := maybeFinalizeTaskTx(ctx, tx, taskID, nowMs, summary)
	if err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}
	if evTask != nil {
		emitted = append(emitted, *evTask)
	}

	// Re-read final status and seq inside the transaction.
	var finalStatus string
	var finalSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT status, seq FROM tasks WHERE id = ?`, taskID).Scan(&finalStatus, &finalSeq); err != nil {
		return CancelResult{}, wrapTxErr(ctx, "request_cancel", err)
	}

	if err := tx.Commit(); err != nil {
		return CancelResult{}, wrapCommitErr("request_cancel", err)
	}
	return CancelResult{
		AlreadyTerminal: false,
		Task:            TaskBrief{ID: taskID, Status: TaskStatus(finalStatus), Seq: finalSeq},
		Events:          emitted,
		RunningUnitIDs:  runningIDs,
		CancelledQueued: len(queuedIDs),
		TaskNowTerminal: taskTerminal,
	}, nil
}

// RecoverOnStartup marks all leftover non-terminal tasks/units as interrupted (or cancelled if
// cancel_requested=1), retains committed slots, fills pending slots as missing, releases only
// reserved (unclaimed) quotas, preserves completed sibling units, and is idempotent on repeat runs.
func (s *Store) RecoverOnStartup(ctx context.Context, now time.Time) (RecoveryReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UTC().UnixMilli()

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RecoveryReport{}, err
	}
	defer func() { _ = tx.Rollback() }()

	type pendingTask struct {
		id        string
		cancelReq int
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, cancel_requested FROM tasks WHERE status IN ('queued','running') ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return RecoveryReport{}, err
	}
	var tasks []pendingTask
	for rows.Next() {
		var pt pendingTask
		if err := rows.Scan(&pt.id, &pt.cancelReq); err != nil {
			_ = rows.Close()
			return RecoveryReport{}, err
		}
		tasks = append(tasks, pt)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return RecoveryReport{}, err
	}

	var report RecoveryReport
	for _, pt := range tasks {
		report.RecoveredTasks++
		targetStatus := TaskInterrupted
		reason := "process_restarted"
		if pt.cancelReq != 0 {
			targetStatus = TaskCancelled
			reason = "cancelled_before_restart"
		}

		uRows, err := tx.QueryContext(ctx, `SELECT id, status FROM units WHERE task_id = ? AND status IN ('queued','running') ORDER BY ordinal ASC`, pt.id)
		if err != nil {
			return RecoveryReport{}, err
		}
		var nonTermUnits []string
		for uRows.Next() {
			var uid, ust string
			if err := uRows.Scan(&uid, &ust); err != nil {
				_ = uRows.Close()
				return RecoveryReport{}, err
			}
			nonTermUnits = append(nonTermUnits, uid)
		}
		_ = uRows.Close()
		if err := uRows.Err(); err != nil {
			return RecoveryReport{}, err
		}

		for _, uid := range nonTermUnits {
			// Retain all already-committed slots; mark remaining pending slots missing & emit slot.updated (R02).
			if _, err := markPendingSlotsMissingTx(ctx, tx, pt.id, uid, nowMs); err != nil {
				return RecoveryReport{}, err
			}

			released, err := releaseReservedUnitQuotaCheckTx(ctx, tx, uid)
			if err != nil {
				return RecoveryReport{}, err
			}
			if released {
				report.ReleasedQuotaRows++
			}

			unitStats, err := recomputeUnitStatsTx(ctx, tx, uid, nil)
			if err != nil {
				return RecoveryReport{}, err
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE units SET status = ?, finished_at = ?, remote_cancel_confirmed = 0, stats_json = ?, reason_code = ?
				 WHERE id = ?`,
				string(targetStatus), nowMs, mustMarshalJSON(unitStats), reason, uid,
			); err != nil {
				return RecoveryReport{}, err
			}
			if targetStatus == TaskCancelled {
				report.CancelledUnits++
			} else {
				report.InterruptedUnits++
			}

			summary, err := recomputeTaskSummaryTx(ctx, tx, pt.id)
			if err != nil {
				return RecoveryReport{}, err
			}
			if _, err := appendEventTx(ctx, tx, pt.id, "unit.finished", nowMs, func(seq int64) map[string]any {
				return map[string]any{
					"task_id":                 pt.id,
					"seq":                     seq,
					"unit_id":                 uid,
					"status":                  targetStatus,
					"remote_cancel_confirmed": false,
					"reason_code":             reason,
					"stats":                   unitStats,
					"summary":                 summary,
				}
			}); err != nil {
				return RecoveryReport{}, err
			}
		}

		summary, err := recomputeTaskSummaryTx(ctx, tx, pt.id)
		if err != nil {
			return RecoveryReport{}, err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE tasks SET status = ?, finished_at = ?, summary_json = ?, reason_code = ? WHERE id = ?`,
			string(targetStatus), nowMs, mustMarshalJSON(summary), reason, pt.id,
		); err != nil {
			return RecoveryReport{}, err
		}
		if _, err := appendEventTx(ctx, tx, pt.id, "task.finished", nowMs, func(seq int64) map[string]any {
			return map[string]any{
				"task_id":     pt.id,
				"seq":         seq,
				"status":      targetStatus,
				"reason_code": reason,
				"summary":     summary,
			}
		}); err != nil {
			return RecoveryReport{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return RecoveryReport{}, err
	}
	return report, nil
}

// GetTaskSnapshot returns a consistent owner-scoped snapshot (task + units + slots + seq)
// fetched within a single read transaction.
func (s *Store) GetTaskSnapshot(ctx context.Context, ownerID, taskID string) (*TaskSnapshot, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var snap TaskSnapshot
	var statusStr, summaryStr string
	var cancelReq int
	var createdMs int64
	var startedMs, finishedMs sql.NullInt64

	err = tx.QueryRowContext(ctx,
		`SELECT id, owner_id, status, seq, mode, cancel_requested, reason_code, summary_json, created_at, started_at, finished_at
		 FROM tasks WHERE id = ? AND owner_id = ?`,
		taskID, ownerID,
	).Scan(&snap.ID, &snap.OwnerID, &statusStr, &snap.Seq, &snap.Mode, &cancelReq, &snap.ReasonCode, &summaryStr, &createdMs, &startedMs, &finishedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	snap.Status = TaskStatus(statusStr)
	snap.CancelRequested = cancelReq != 0
	snap.CreatedAt = time.UnixMilli(createdMs).UTC()
	if startedMs.Valid {
		t := time.UnixMilli(startedMs.Int64).UTC()
		snap.StartedAt = &t
	}
	if finishedMs.Valid {
		t := time.UnixMilli(finishedMs.Int64).UTC()
		snap.FinishedAt = &t
	}
	_ = json.Unmarshal([]byte(summaryStr), &snap.Summary)

	uRows, err := tx.QueryContext(ctx,
		`SELECT id, backend_id, ordinal, status, protocol_status, started_at, finished_at,
		        final_frame_received, final_frame_incomplete, remote_cancel_confirmed, stats_json, reason_code
		 FROM units WHERE task_id = ? ORDER BY ordinal ASC`,
		taskID,
	)
	if err != nil {
		return nil, err
	}
	var units []UnitSnapshot
	for uRows.Next() {
		var u UnitSnapshot
		var uStatus, statsStr string
		var proto sql.NullString
		var uStart, uFin sql.NullInt64
		var ffRecv, ffInc, remCancel int
		if err := uRows.Scan(&u.ID, &u.BackendID, &u.Ordinal, &uStatus, &proto, &uStart, &uFin, &ffRecv, &ffInc, &remCancel, &statsStr, &u.ReasonCode); err != nil {
			_ = uRows.Close()
			return nil, err
		}
		u.Status = TaskStatus(uStatus)
		if proto.Valid {
			p := proto.String
			u.ProtocolStatus = &p
		}
		if uStart.Valid {
			t := time.UnixMilli(uStart.Int64).UTC()
			u.StartedAt = &t
		}
		if uFin.Valid {
			t := time.UnixMilli(uFin.Int64).UTC()
			u.FinishedAt = &t
		}
		u.FinalFrameReceived = ffRecv != 0
		u.FinalFrameIncomplete = ffInc != 0
		u.RemoteCancelConfirmed = remCancel != 0
		_ = json.Unmarshal([]byte(statsStr), &u.Stats)
		units = append(units, u)
	}
	_ = uRows.Close()
	if err := uRows.Err(); err != nil {
		return nil, err
	}

	for i := range units {
		scRows, err := tx.QueryContext(ctx,
			`SELECT ts.script_id, ts.script_type, ts.display_name, ts.source_kind,
			        ts.content_sha256, ts.content_bytes, ts.timeout_ms, ts.rank, us.ordinal
			 FROM unit_scripts us
			 JOIN task_scripts ts ON ts.task_id = us.task_id AND ts.script_id = us.script_id
			 WHERE us.unit_id = ?
			 ORDER BY us.ordinal ASC`,
			units[i].ID,
		)
		if err != nil {
			return nil, err
		}
		var scripts []TaskScriptManifest
		for scRows.Next() {
			var sm TaskScriptManifest
			var timeoutMs int64
			if err := scRows.Scan(&sm.ScriptID, &sm.ScriptType, &sm.DisplayName, &sm.SourceKind,
				&sm.ContentSHA256, &sm.ContentBytes, &timeoutMs, &sm.Rank, &sm.Ordinal); err != nil {
				_ = scRows.Close()
				return nil, err
			}
			if timeoutMs > 0 {
				sm.TimeoutMs = uint64(timeoutMs)
			}
			scripts = append(scripts, sm)
		}
		_ = scRows.Close()
		if err := scRows.Err(); err != nil {
			return nil, err
		}
		if len(scripts) > 0 {
			units[i].Scripts = scripts
		}

		sRows, err := tx.QueryContext(ctx,
			`SELECT input_index, display_alias, status, usable, metrics_json, reason_code
			 FROM slots WHERE unit_id = ? ORDER BY input_index ASC`,
			units[i].ID,
		)
		if err != nil {
			return nil, err
		}
		slots := make([]SlotSnapshot, 0)
		for sRows.Next() {
			var sl SlotSnapshot
			var usableInt int
			var mStr string
			if err := sRows.Scan(&sl.InputIndex, &sl.Name, &sl.Status, &usableInt, &mStr, &sl.ReasonCode); err != nil {
				_ = sRows.Close()
				return nil, err
			}
			sl.Usable = usableInt != 0
			sl.Metrics = []PublicMetric{}
			_ = json.Unmarshal([]byte(mStr), &sl.Metrics)
			slots = append(slots, sl)
		}
		_ = sRows.Close()
		if err := sRows.Err(); err != nil {
			return nil, err
		}
		units[i].Slots = slots
	}
	snap.Units = units
	return &snap, nil
}

// GetTaskCostSummary recovers the owner-scoped persisted planned, settled, reserved, and released
// unit quota costs and non-sensitive task metadata strictly from SQLite in one read-only transaction.
func (s *Store) GetTaskCostSummary(ctx context.Context, ownerID, taskID string) (*TaskCostSummary, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		sum       TaskCostSummary
		statusStr string
		pubOptStr string
	)
	err = tx.QueryRowContext(ctx,
		`SELECT id, owner_id, mode, status, public_options_json
		 FROM tasks WHERE id = ? AND owner_id = ?`,
		taskID, ownerID,
	).Scan(&sum.TaskID, &sum.OwnerID, &sum.Mode, &statusStr, &pubOptStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sum.Status = TaskStatus(statusStr)
	var pubOpts PublicTaskOptions
	if pubOptStr != "" {
		_ = json.Unmarshal([]byte(pubOptStr), &pubOpts)
	}
	sum.NodeCount = pubOpts.NodeCount
	sum.SourceKind = pubOpts.SourceKind
	sum.SnapshotRef = pubOpts.SnapshotRef

	rows, err := tx.QueryContext(ctx,
		`SELECT u.id, u.backend_id, u.ordinal, u.status, q.node_cost, q.work_cost, q.state
		 FROM units u
		 JOIN quota_units q ON q.unit_id = u.id
		 WHERE u.task_id = ? AND q.owner_id = ?
		 ORDER BY u.ordinal ASC`,
		taskID, ownerID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var rec TaskQuotaUnitRecord
		var uStatusStr string
		if err := rows.Scan(&rec.UnitID, &rec.BackendID, &rec.Ordinal, &uStatusStr, &rec.NodeCost, &rec.WorkCost, &rec.QuotaState); err != nil {
			return nil, err
		}
		rec.UnitStatus = TaskStatus(uStatusStr)
		sum.PlannedNodeUnits += rec.NodeCost
		sum.PlannedWorkUnits += rec.WorkCost
		switch rec.QuotaState {
		case "used":
			sum.SettledNodeUnits += rec.NodeCost
			sum.SettledWorkUnits += rec.WorkCost
		case "reserved":
			sum.ReservedNodeUnits += rec.NodeCost
			sum.ReservedWorkUnits += rec.WorkCost
		case "released":
			sum.ReleasedNodeUnits += rec.NodeCost
			sum.ReleasedWorkUnits += rec.WorkCost
		}
		sum.Units = append(sum.Units, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &sum, nil
}

// GetTaskMeta returns owner-verified task status, current seq, and earliest retained event seq.
func (s *Store) GetTaskMeta(ctx context.Context, ownerID, taskID string) (TaskStatus, int64, int64, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var statusStr string
	var seq int64
	err = tx.QueryRowContext(ctx, `SELECT status, seq FROM tasks WHERE id = ? AND owner_id = ?`, taskID, ownerID).Scan(&statusStr, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, 0, ErrNotFound
	}
	if err != nil {
		return "", 0, 0, err
	}
	var earliest int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MIN(seq), 0) FROM events WHERE task_id = ?`, taskID).Scan(&earliest); err != nil {
		return "", 0, 0, err
	}
	return TaskStatus(statusStr), seq, earliest, nil
}

// ListTasks returns owner-scoped task summaries ordered by created_at DESC, id DESC.
func (s *Store) ListTasks(ctx context.Context, ownerID string, limit int, hasCursor bool, cursorCreatedMs int64, cursorID string) ([]TaskListItem, bool, int64, string, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var (
		rows *sql.Rows
		err  error
	)
	if hasCursor {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, status, seq, mode, cancel_requested, reason_code, summary_json, created_at, started_at, finished_at
			 FROM tasks
			 WHERE owner_id = ? AND (created_at < ? OR (created_at = ? AND id < ?))
			 ORDER BY created_at DESC, id DESC
			 LIMIT ?`,
			ownerID, cursorCreatedMs, cursorCreatedMs, cursorID, limit+1,
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, status, seq, mode, cancel_requested, reason_code, summary_json, created_at, started_at, finished_at
			 FROM tasks
			 WHERE owner_id = ?
			 ORDER BY created_at DESC, id DESC
			 LIMIT ?`,
			ownerID, limit+1,
		)
	}
	if err != nil {
		return nil, false, 0, "", err
	}
	defer rows.Close()

	items := make([]TaskListItem, 0, limit)
	var lastCreatedMs int64
	var lastID string
	hasMore := false

	for rows.Next() {
		if len(items) == limit {
			hasMore = true
			break
		}
		var it TaskListItem
		var statusStr, summaryStr string
		var cancelReq int
		var createdMs int64
		var startedMs, finishedMs sql.NullInt64
		if err := rows.Scan(&it.ID, &statusStr, &it.Seq, &it.Mode, &cancelReq, &it.ReasonCode, &summaryStr, &createdMs, &startedMs, &finishedMs); err != nil {
			return nil, false, 0, "", err
		}
		it.Status = TaskStatus(statusStr)
		it.CancelRequested = cancelReq != 0
		it.CreatedAt = time.UnixMilli(createdMs).UTC()
		if startedMs.Valid {
			t := time.UnixMilli(startedMs.Int64).UTC()
			it.StartedAt = &t
		}
		if finishedMs.Valid {
			t := time.UnixMilli(finishedMs.Int64).UTC()
			it.FinishedAt = &t
		}
		_ = json.Unmarshal([]byte(summaryStr), &it.Summary)
		items = append(items, it)
		lastCreatedMs = createdMs
		lastID = it.ID
	}
	if err := rows.Err(); err != nil {
		return nil, false, 0, "", err
	}
	return items, hasMore, lastCreatedMs, lastID, nil
}

// ListEventsAfter reads committed events strictly after afterSeq in ascending seq order,
// along with the earliest retained event seq and current task status.
func (s *Store) ListEventsAfter(ctx context.Context, ownerID, taskID string, afterSeq int64, limit int) ([]EventRecord, int64, TaskStatus, int64, error) {
	if limit <= 0 {
		limit = 200
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, "", 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var statusStr string
	var curSeq int64
	err = tx.QueryRowContext(ctx, `SELECT status, seq FROM tasks WHERE id = ? AND owner_id = ?`, taskID, ownerID).Scan(&statusStr, &curSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, "", 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, "", 0, err
	}

	var earliestSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MIN(seq), 0) FROM events WHERE task_id = ?`, taskID).Scan(&earliestSeq); err != nil {
		return nil, 0, "", 0, err
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT task_id, seq, kind, public_delta_json, created_at
		 FROM events WHERE task_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`,
		taskID, afterSeq, limit,
	)
	if err != nil {
		return nil, 0, "", 0, err
	}
	defer rows.Close()

	var events []EventRecord
	for rows.Next() {
		var ev EventRecord
		if err := rows.Scan(&ev.TaskID, &ev.Seq, &ev.Kind, &ev.PublicDeltaJSON, &ev.CreatedAtMs); err != nil {
			return nil, 0, "", 0, err
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, "", 0, err
	}
	return events, earliestSeq, TaskStatus(statusStr), curSeq, nil
}

// GetQuotaDaily returns the UTC daily quota counters for ownerID.
func (s *Store) GetQuotaDaily(ctx context.Context, ownerID, utcDay string) (QuotaDaily, error) {
	q := QuotaDaily{OwnerID: ownerID, UTCDay: utcDay}
	err := s.db.QueryRowContext(ctx,
		`SELECT nodes_reserved, nodes_used, work_reserved, work_used FROM quota_daily WHERE owner_id = ? AND utc_day = ?`,
		ownerID, utcDay,
	).Scan(&q.NodesReserved, &q.NodesUsed, &q.WorkReserved, &q.WorkUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return q, nil
	}
	return q, err
}

// PruneEventsBefore deletes events with seq <= maxSeq for testing stale-cursor SSE reset behavior.
func (s *Store) PruneEventsBefore(ctx context.Context, taskID string, maxSeq int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE task_id = ? AND seq <= ?`, taskID, maxSeq)
	return err
}

// Internal transaction helpers.

func appendEventTx(ctx context.Context, tx *sql.Tx, taskID, kind string, nowMs int64, buildDelta func(seq int64) map[string]any) (EventRecord, error) {
	var curSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT seq FROM tasks WHERE id = ?`, taskID).Scan(&curSeq); err != nil {
		return EventRecord{}, err
	}
	nextSeq := curSeq + 1
	if _, err := tx.ExecContext(ctx, `UPDATE tasks SET seq = ? WHERE id = ?`, nextSeq, taskID); err != nil {
		return EventRecord{}, err
	}
	delta := buildDelta(nextSeq)
	deltaBytes, err := json.Marshal(delta)
	if err != nil {
		return EventRecord{}, err
	}
	ev := EventRecord{
		TaskID:          taskID,
		Seq:             nextSeq,
		Kind:            kind,
		PublicDeltaJSON: string(deltaBytes),
		CreatedAtMs:     nowMs,
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO events(task_id, seq, kind, public_delta_json, created_at) VALUES(?, ?, ?, ?, ?)`,
		ev.TaskID, ev.Seq, ev.Kind, ev.PublicDeltaJSON, ev.CreatedAtMs,
	); err != nil {
		return EventRecord{}, err
	}
	return ev, nil
}

func markPendingSlotsMissingTx(ctx context.Context, tx *sql.Tx, taskID, unitID string, nowMs int64) ([]EventRecord, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT input_index FROM slots WHERE unit_id = ? AND status = 'pending' ORDER BY input_index ASC`,
		unitID,
	)
	if err != nil {
		return nil, err
	}
	var indices []int
	for rows.Next() {
		var idx int
		if err := rows.Scan(&idx); err != nil {
			_ = rows.Close()
			return nil, err
		}
		indices = append(indices, idx)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(indices) == 0 {
		return nil, nil
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE slots SET status = 'missing', usable = 0, reason_code = 'missing', updated_at = ?
		 WHERE unit_id = ? AND status = 'pending'`,
		nowMs, unitID,
	); err != nil {
		return nil, err
	}

	summary, err := recomputeTaskSummaryTx(ctx, tx, taskID)
	if err != nil {
		return nil, err
	}

	emitted := make([]EventRecord, 0, len(indices))
	for _, idx := range indices {
		slotIdx := idx
		ev, err := appendEventTx(ctx, tx, taskID, "slot.updated", nowMs, func(seq int64) map[string]any {
			return map[string]any{
				"task_id":     taskID,
				"seq":         seq,
				"unit_id":     unitID,
				"input_index": slotIdx,
				"status":      string(task.SlotMissing),
				"usable":      false,
				"reason_code": "missing",
				"metrics":     []PublicMetric{},
				"summary":     summary,
			}
		})
		if err != nil {
			return nil, err
		}
		emitted = append(emitted, ev)
	}
	return emitted, nil
}

func recomputeUnitStatsTx(ctx context.Context, tx *sql.Tx, unitID string, base *UnitPublicStats) (UnitPublicStats, error) {
	var out UnitPublicStats
	if base != nil {
		out = *base
	} else {
		var existingJSON string
		if err := tx.QueryRowContext(ctx, `SELECT stats_json FROM units WHERE id = ?`, unitID).Scan(&existingJSON); err != nil {
			return UnitPublicStats{}, err
		}
		_ = json.Unmarshal([]byte(existingJSON), &out)
	}

	rows, err := tx.QueryContext(ctx, `SELECT status, usable FROM slots WHERE unit_id = ?`, unitID)
	if err != nil {
		return UnitPublicStats{}, err
	}
	defer rows.Close()

	out.TotalNodes = 0
	out.CompletedSlots = 0
	out.UsableSlots = 0
	out.MissingSlots = 0
	out.FailedSlots = 0
	out.ConflictSlots = 0

	for rows.Next() {
		var st string
		var usable int
		if err := rows.Scan(&st, &usable); err != nil {
			return UnitPublicStats{}, err
		}
		out.TotalNodes++
		switch st {
		case string(task.SlotCompleted):
			out.CompletedSlots++
			if usable != 0 {
				out.UsableSlots++
			}
		case string(task.SlotMissing):
			out.MissingSlots++
		case string(task.SlotNodeFailed):
			out.FailedSlots++
		case string(task.SlotConflict):
			out.FailedSlots++
			out.ConflictSlots++
		}
	}
	if err := rows.Err(); err != nil {
		return UnitPublicStats{}, err
	}
	return out, nil
}

func recomputeTaskSummaryTx(ctx context.Context, tx *sql.Tx, taskID string) (TaskSummary, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT s.status, s.usable FROM slots s JOIN units u ON s.unit_id = u.id WHERE u.task_id = ?`,
		taskID,
	)
	if err != nil {
		return TaskSummary{}, err
	}
	defer rows.Close()

	var sum TaskSummary
	for rows.Next() {
		var st string
		var usable int
		if err := rows.Scan(&st, &usable); err != nil {
			return TaskSummary{}, err
		}
		sum.Total++
		switch st {
		case string(task.SlotCompleted):
			sum.Completed++
			if usable != 0 {
				sum.Usable++
			}
		case string(task.SlotMissing):
			sum.Missing++
		case string(task.SlotNodeFailed), string(task.SlotConflict):
			sum.Failed++
		}
	}
	if err := rows.Err(); err != nil {
		return TaskSummary{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE tasks SET summary_json = ? WHERE id = ?`, mustMarshalJSON(sum), taskID); err != nil {
		return TaskSummary{}, err
	}
	return sum, nil
}

func maybeFinalizeTaskTx(ctx context.Context, tx *sql.Tx, taskID string, nowMs int64, summary TaskSummary) (bool, *EventRecord, error) {
	var taskStatus string
	var cancelReq int
	if err := tx.QueryRowContext(ctx, `SELECT status, cancel_requested FROM tasks WHERE id = ?`, taskID).Scan(&taskStatus, &cancelReq); err != nil {
		return false, nil, err
	}
	if TaskStatus(taskStatus).IsTerminal() {
		return true, nil, nil
	}

	rows, err := tx.QueryContext(ctx, `SELECT status FROM units WHERE task_id = ?`, taskID)
	if err != nil {
		return false, nil, err
	}
	allSucceeded := true
	anyInterrupted := false
	unitCount := 0
	for rows.Next() {
		var uSt string
		if err := rows.Scan(&uSt); err != nil {
			_ = rows.Close()
			return false, nil, err
		}
		unitCount++
		st := TaskStatus(uSt)
		if !st.IsTerminal() {
			_ = rows.Close()
			return false, nil, nil
		}
		if st != TaskSucceeded {
			allSucceeded = false
		}
		if st == TaskInterrupted {
			anyInterrupted = true
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return false, nil, err
	}
	if unitCount == 0 {
		return false, nil, nil
	}

	var finalStatus TaskStatus
	var reason string
	switch {
	case cancelReq != 0:
		finalStatus = TaskCancelled
		reason = "cancelled"
	case anyInterrupted:
		finalStatus = TaskInterrupted
		reason = "interrupted"
	case allSucceeded:
		finalStatus = TaskSucceeded
		reason = ""
	case summary.Usable > 0:
		finalStatus = TaskPartial
		reason = "partial_usable"
	default:
		finalStatus = TaskFailed
		reason = "no_usable_results"
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE tasks SET status = ?, finished_at = ?, summary_json = ?, reason_code = ? WHERE id = ?`,
		string(finalStatus), nowMs, mustMarshalJSON(summary), reason, taskID,
	); err != nil {
		return false, nil, err
	}

	ev, err := appendEventTx(ctx, tx, taskID, "task.finished", nowMs, func(seq int64) map[string]any {
		d := map[string]any{
			"task_id": taskID,
			"seq":     seq,
			"status":  finalStatus,
			"summary": summary,
		}
		if reason != "" {
			d["reason_code"] = reason
		}
		return d
	})
	if err != nil {
		return false, nil, err
	}
	return true, &ev, nil
}

func transitionUnitQuotaLocked(ctx context.Context, tx *sql.Tx, unitID, targetState string) error {
	var ownerID, utcDay, curState string
	var nodeCost, workCost int
	err := tx.QueryRowContext(ctx,
		`SELECT owner_id, utc_day, node_cost, work_cost, state FROM quota_units WHERE unit_id = ?`,
		unitID,
	).Scan(&ownerID, &utcDay, &nodeCost, &workCost, &curState)
	if err != nil {
		return err
	}
	if curState != "reserved" {
		return nil
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE quota_units SET state = ? WHERE unit_id = ? AND state = 'reserved'`,
		targetState, unitID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return nil
	}
	switch targetState {
	case "used":
		_, err = tx.ExecContext(ctx,
			`UPDATE quota_daily
			 SET nodes_reserved = nodes_reserved - ?, nodes_used = nodes_used + ?,
			     work_reserved = work_reserved - ?, work_used = work_used + ?
			 WHERE owner_id = ? AND utc_day = ?`,
			nodeCost, nodeCost, workCost, workCost, ownerID, utcDay,
		)
	case "released":
		_, err = tx.ExecContext(ctx,
			`UPDATE quota_daily
			 SET nodes_reserved = nodes_reserved - ?, work_reserved = work_reserved - ?
			 WHERE owner_id = ? AND utc_day = ?`,
			nodeCost, workCost, ownerID, utcDay,
		)
	}
	return err
}

func releaseReservedUnitQuotaIfNeededTx(ctx context.Context, tx *sql.Tx, unitID string) error {
	_, err := releaseReservedUnitQuotaCheckTx(ctx, tx, unitID)
	return err
}

func releaseReservedUnitQuotaCheckTx(ctx context.Context, tx *sql.Tx, unitID string) (bool, error) {
	var ownerID, utcDay, curState string
	var nodeCost, workCost int
	err := tx.QueryRowContext(ctx,
		`SELECT owner_id, utc_day, node_cost, work_cost, state FROM quota_units WHERE unit_id = ?`,
		unitID,
	).Scan(&ownerID, &utcDay, &nodeCost, &workCost, &curState)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		// R06: Never swallow general database read errors as "no release needed"; force transaction rollback.
		return false, err
	}
	if curState != "reserved" {
		return false, nil
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE quota_units SET state = 'released' WHERE unit_id = ? AND state = 'reserved'`,
		unitID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 1 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE quota_daily SET nodes_reserved = nodes_reserved - ?, work_reserved = work_reserved - ? WHERE owner_id = ? AND utc_day = ?`,
		nodeCost, workCost, ownerID, utcDay,
	); err != nil {
		return false, err
	}
	return true, nil
}

func queryUnitIDsByStatusTx(ctx context.Context, tx *sql.Tx, taskID string, st TaskStatus) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM units WHERE task_id = ? AND status = ? ORDER BY ordinal ASC`, taskID, string(st))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func mustMarshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
