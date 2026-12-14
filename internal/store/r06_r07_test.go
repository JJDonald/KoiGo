package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/task"
)

func TestStorageWriteErrorsAndQuotaReadRollbackR06(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "db", "r06_store.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	adm, err := st.AdmitTask(ctx, AdmitInput{
		OwnerID:        "alice",
		IdemHash:       "r06-1",
		RequestHash:    "req-1",
		Mode:           "ping",
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"n0"},
		PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "inline"},
		Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 10},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. ClaimUnitIf: eligibility callback returning false is NOT a WriteError (leaves reserved intact).
	res, err := st.ClaimUnitIf(ctx, adm.UnitIDs[0], now, func(backendID string) bool {
		return false
	})
	if err != nil || res.Claimed || !res.RejectedUnavailable {
		t.Fatalf("expected clean RejectedUnavailable without error, got res=%+v err=%v", res, err)
	}
	q, err := st.GetQuotaDaily(ctx, "alice", now.Format("2006-01-02"))
	if err != nil || q.NodesReserved != 1 || q.NodesUsed != 0 {
		t.Fatalf("rejected eligibility must preserve reserved quota, got %+v err=%v", q, err)
	}

	// 2. ClaimUnitIf: real SQLite write fault returns *WriteError (CommitUnknown=false) and rolls back cleanly.
	if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER fail_claim BEFORE UPDATE ON units BEGIN SELECT RAISE(ABORT, 'injected_claim_fault'); END;`); err != nil {
		t.Fatal(err)
	}
	_, err = st.ClaimUnitIf(ctx, adm.UnitIDs[0], now, func(string) bool { return true })
	var we *WriteError
	if !errors.As(err, &we) || we.Op != "claim_unit" || we.CommitUnknown {
		t.Fatalf("expected rolled-back WriteError(claim_unit), got %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `DROP TRIGGER fail_claim;`); err != nil {
		t.Fatal(err)
	}
	// Quota must still be reserved (not used!) after claim rollback.
	q, err = st.GetQuotaDaily(ctx, "alice", now.Format("2006-01-02"))
	if err != nil || q.NodesReserved != 1 || q.NodesUsed != 0 {
		t.Fatalf("rolled-back claim must keep reserved=1 used=0, got %+v", q)
	}

	// 3. releaseReservedUnitQuotaCheckTx must propagate non-ErrNoRows DB read errors and roll back tx!
	if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER fail_quota_release BEFORE UPDATE ON quota_units WHEN NEW.state = 'released' BEGIN SELECT RAISE(ABORT, 'injected_quota_fault'); END;`); err != nil {
		t.Fatal(err)
	}
	_, _, err = st.FinishUnit(ctx, FinishUnitInput{
		TaskID:     adm.Task.ID,
		UnitID:     adm.UnitIDs[0],
		Status:     TaskFailed,
		ReasonCode: "backend_unavailable",
		Now:        now,
	})
	if !errors.As(err, &we) || we.Op != "finish_unit" || we.CommitUnknown {
		t.Fatalf("expected FinishUnit WriteError when quota release fails, got %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `DROP TRIGGER fail_quota_release;`); err != nil {
		t.Fatal(err)
	}

	// Also directly verify releaseReservedUnitQuotaCheckTx does NOT swallow read errors (e.g. dropped/missing table or cancelled ctx).
	badCtx, cancelBad := context.WithCancel(ctx)
	cancelBad()
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, qErr := releaseReservedUnitQuotaCheckTx(badCtx, tx, adm.UnitIDs[0]); qErr == nil {
		_ = tx.Rollback()
		t.Fatalf("expected releaseReservedUnitQuotaCheckTx to return error on cancelled context, not swallow it")
	}
	_ = tx.Rollback()

	// 4. Claim succeeds now, then RecordSlotUpdate fault returns *WriteError and leaves slot pending.
	claimRes, err := st.ClaimUnit(ctx, adm.UnitIDs[0], now)
	if err != nil || !claimRes.Claimed {
		t.Fatalf("expected claim to succeed, got res=%+v err=%v", claimRes, err)
	}
	if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER fail_slot BEFORE UPDATE ON slots BEGIN SELECT RAISE(ABORT, 'injected_slot_fault'); END;`); err != nil {
		t.Fatal(err)
	}
	_, err = st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], task.SlotResult{
		InputIndex: 0,
		Status:     task.SlotCompleted,
		Usable:     true,
	}, task.Stats{TotalNodes: 1, CompletedSlots: 1, UsableSlots: 1}, now)
	if !errors.As(err, &we) || we.Op != "record_slot_update" || we.CommitUnknown {
		t.Fatalf("expected RecordSlotUpdate WriteError, got %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `DROP TRIGGER fail_slot;`); err != nil {
		t.Fatal(err)
	}

	// Verify DB remains cleanly recoverable on restart after storage faults clear.
	rec, err := st.RecoverOnStartup(ctx, now)
	if err != nil || rec.RecoveredTasks != 1 || rec.InterruptedUnits != 1 {
		t.Fatalf("expected clean recovery after storage fault, got rep=%+v err=%v", rec, err)
	}
	snap, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Status != TaskInterrupted || snap.Units[0].Stats.MissingSlots != 1 || snap.Summary.Missing != 1 {
		t.Fatalf("recovered snapshot inconsistent: %+v", snap)
	}
}

// TestClaimUnitPreTxWaitTimeoutVsInTxAndCommitFaultsA1 verifies A1 (OPUS-006):
//   - Pre-transaction wait timeout on single SQLite connection (read-only tx holding MaxOpenConns(1))
//     or on Store.mu returns ErrClaimWaitTimeout (IsClaimWaitTimeout=true, IsWriteError=false)
//     with zero state mutation and zero quota conversion.
//   - Any error AFTER BeginTx succeeds (including DeadlineExceeded inside the tx) STILL returns
//     *WriteError{CommitUnknown: false} (IsWriteError=true, IsClaimWaitTimeout=false).
//   - Commit-unknown and closed-store errors remain *WriteError (never misclassified as wait timeout).
func TestClaimUnitPreTxWaitTimeoutVsInTxAndCommitFaultsA1(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	admitOne := func(t *testing.T, st *Store, idem string) AdmitResult {
		t.Helper()
		adm, err := st.AdmitTask(ctx, AdmitInput{
			OwnerID:        "alice",
			IdemHash:       idem,
			RequestHash:    "req-" + idem,
			Mode:           "ping",
			BackendIDs:     []string{"east"},
			DisplayAliases: []string{"n0"},
			PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "inline"},
			Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 20},
			Now:            now,
		})
		if err != nil {
			t.Fatalf("AdmitTask(%s): %v", idem, err)
		}
		return adm
	}

	t.Run("readonly_tx_conn_wait_timeout_is_pre_tx_not_write_error", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a1_ro_wait.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		adm := admitOne(t, st, "a1-ro-1")

		// Hold the single SQLite connection (MaxOpenConns=1) with a read-only transaction,
		// reproducing the exact 500ms probe scenario from OPUS-006.
		roTx, err := st.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatalf("BeginTx(ReadOnly): %v", err)
		}
		var cnt int
		if err := roTx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks`).Scan(&cnt); err != nil {
			_ = roTx.Rollback()
			t.Fatalf("roTx query: %v", err)
		}

		claimCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
		res, err := st.ClaimUnitWithAuth(claimCtx, adm.UnitIDs[0], now, nil, func(string) bool { return true })
		cancel()
		if err == nil || res.Claimed {
			_ = roTx.Rollback()
			t.Fatalf("expected pre-tx wait timeout, got res=%+v err=%v", res, err)
		}
		if !IsClaimWaitTimeout(err) || !errors.Is(err, ErrClaimWaitTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			_ = roTx.Rollback()
			t.Fatalf("expected ErrClaimWaitTimeout wrapping DeadlineExceeded, got %v", err)
		}
		if IsWriteError(err) {
			_ = roTx.Rollback()
			t.Fatalf("pre-tx BeginTx wait timeout must NOT be classified as IsWriteError=true: %v", err)
		}

		// Release read-only tx and verify zero side effects: unit still queued, quota still reserved, next claim succeeds.
		if err := roTx.Rollback(); err != nil {
			t.Fatalf("roTx.Rollback: %v", err)
		}
		snap, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil || snap.Status != TaskQueued || snap.Units[0].Status != TaskQueued {
			t.Fatalf("unit must stay queued after pre-tx wait timeout: snap=%+v err=%v", snap, err)
		}
		q, err := st.GetQuotaDaily(ctx, "alice", now.Format("2006-01-02"))
		if err != nil || q.NodesReserved != 1 || q.NodesUsed != 0 {
			t.Fatalf("quota must remain reserved=1 used=0 after pre-tx wait timeout: %+v err=%v", q, err)
		}

		res2, err := st.ClaimUnitWithAuth(ctx, adm.UnitIDs[0], now, nil, func(string) bool { return true })
		if err != nil || !res2.Claimed {
			t.Fatalf("expected claim to succeed once read-only tx released, got res=%+v err=%v", res2, err)
		}
		q, _ = st.GetQuotaDaily(ctx, "alice", now.Format("2006-01-02"))
		if q.NodesReserved != 0 || q.NodesUsed != 1 {
			t.Fatalf("expected reserved=0 used=1 after single successful claim, got %+v", q)
		}
	})

	t.Run("write_mutex_wait_timeout_is_pre_tx_not_write_error", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a1_mu_wait.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		adm := admitOne(t, st, "a1-mu-1")

		// Hold Store's in-process write semaphore so ClaimUnitWithAuth times out before even entering BeginTx.
		st.mu.Lock()
		start := time.Now()
		claimCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
		res, err := st.ClaimUnitWithAuth(claimCtx, adm.UnitIDs[0], now, nil, func(string) bool { return true })
		cancel()
		elapsed := time.Since(start)
		st.mu.Unlock()

		if err == nil || res.Claimed {
			t.Fatalf("expected write-lock wait timeout, got res=%+v err=%v", res, err)
		}
		if !IsClaimWaitTimeout(err) || IsWriteError(err) {
			t.Fatalf("write-lock wait timeout must return ErrClaimWaitTimeout (not WriteError), got %v", err)
		}
		if elapsed > time.Second {
			t.Fatalf("LockContext should unblock promptly on ctx deadline, took %v", elapsed)
		}
		res2, err := st.ClaimUnitWithAuth(ctx, adm.UnitIDs[0], now, nil, func(string) bool { return true })
		if err != nil || !res2.Claimed {
			t.Fatalf("expected claim to succeed after write lock released, got res=%+v err=%v", res2, err)
		}
	})

	t.Run("in_tx_deadline_exceeded_remains_write_error", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a1_intx_de.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		adm := admitOne(t, st, "a1-intx-1")

		// Let BeginTx and initial SELECT succeed, then expire claimCtx INSIDE the transaction
		// inside the eligible callback so the subsequent UPDATE fails with context.DeadlineExceeded.
		claimCtx, cancel := context.WithTimeout(ctx, 70*time.Millisecond)
		defer cancel()
		_, err = st.ClaimUnitWithAuth(claimCtx, adm.UnitIDs[0], now, nil, func(string) bool {
			<-claimCtx.Done()
			return true
		})
		var we *WriteError
		if !errors.As(err, &we) || we.Op != "claim_unit" || we.CommitUnknown {
			t.Fatalf("in-tx DeadlineExceeded MUST remain rolled-back *WriteError, got %v", err)
		}
		if IsClaimWaitTimeout(err) {
			t.Fatalf("in-tx DeadlineExceeded must NEVER be misclassified as ErrClaimWaitTimeout: %v", err)
		}
		q, err := st.GetQuotaDaily(ctx, "alice", now.Format("2006-01-02"))
		if err != nil || q.NodesReserved != 1 || q.NodesUsed != 0 {
			t.Fatalf("rolled-back in-tx failure must preserve reserved=1 used=0, got %+v err=%v", q, err)
		}
	})

	t.Run("commit_unknown_and_closed_store_remain_write_error", func(t *testing.T) {
		commitErr := wrapCommitErr("claim_unit", context.DeadlineExceeded)
		var we *WriteError
		if !errors.As(commitErr, &we) || !we.CommitUnknown || !IsWriteError(commitErr) || IsClaimWaitTimeout(commitErr) {
			t.Fatalf("commit-unknown DeadlineExceeded must stay CommitUnknown WriteError, got %v", commitErr)
		}

		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a1_closed.db"))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		expiredCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer cancel()
		_, err = st.ClaimUnitWithAuth(expiredCtx, "u_missing", now, nil, nil)
		if !IsWriteError(err) || IsClaimWaitTimeout(err) {
			t.Fatalf("closed store must return WriteError (never ErrClaimWaitTimeout), got %v", err)
		}
	})
}
