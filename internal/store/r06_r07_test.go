package store

import (
	"context"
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
