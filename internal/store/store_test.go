package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/task"
	_ "modernc.org/sqlite"
)

func TestStoreOpenLockMigrationsAndRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("fresh DB init, exclusive lock, and repeat open", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "data", "koigo.db")
		s1, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("Open fresh: %v", err)
		}
		v, err := s1.SchemaVersion(ctx)
		if err != nil || v != CurrentSchemaVersion {
			t.Fatalf("SchemaVersion = %d (err=%v), want %d", v, err, CurrentSchemaVersion)
		}

		// Second instance on same DB must fail with ErrDatabaseLocked.
		if _, err := Open(ctx, dbPath); !errors.Is(err, ErrDatabaseLocked) {
			t.Fatalf("expected ErrDatabaseLocked on second instance, got %v", err)
		}

		if err := s1.Close(); err != nil {
			t.Fatalf("Close s1: %v", err)
		}

		// Re-open cleanly after close.
		s2, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("re-open: %v", err)
		}
		_ = s2.Close()
	})

	t.Run("upgrade synthetic v1 DB to v2 and reject unknown v99 DB", func(t *testing.T) {
		privDir := filepath.Join(t.TempDir(), "v1priv")
		if err := os.Mkdir(privDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(privDir, 0o700); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(privDir, "v1.db")
		rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
		if err != nil {
			t.Fatal(err)
		}
		// Apply only v1 migration manually to create a synthetic older DB.
		if err := runMigrationSet(ctx, rawDB, schemaMigrations[:1]); err != nil {
			t.Fatalf("apply synthetic v1: %v", err)
		}
		_ = rawDB.Close()
		if err := os.Chmod(dbPath, 0o600); err != nil {
			t.Fatal(err)
		}

		// Open must upgrade v1 -> v2 cleanly.
		s, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("Open v1 upgrade: %v", err)
		}
		v, _ := s.SchemaVersion(ctx)
		if v != CurrentSchemaVersion {
			t.Fatalf("upgraded version = %d, want %d", v, CurrentSchemaVersion)
		}
		_ = s.Close()

		// Bump version to 99 and ensure Open refuses to start!
		rawDB2, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB2.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(99, 1)`); err != nil {
			t.Fatal(err)
		}
		_ = rawDB2.Close()

		if _, err := Open(ctx, dbPath); !errors.Is(err, ErrSchemaVersionTooNew) {
			t.Fatalf("expected ErrSchemaVersionTooNew for v99 DB, got %v", err)
		}
	})

	t.Run("failed migration rolls back atomically", func(t *testing.T) {
		privDir := filepath.Join(t.TempDir(), "badmigpriv")
		if err := os.Mkdir(privDir, 0o700); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(privDir, "badmig.db")
		rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()

		badList := append([]migration{}, schemaMigrations...)
		nextVer := CurrentSchemaVersion + 1
		badList = append(badList, migration{
			version: nextVer,
			stmts: []string{
				`CREATE TABLE temp_should_rollback(id INTEGER PRIMARY KEY);`,
				`THIS IS INVALID SQL SYNTAX;`,
			},
		})
		if err := runMigrationSet(ctx, rawDB, badList); err == nil {
			t.Fatalf("expected migration v%d to fail", nextVer)
		}
		var maxVer int
		_ = rawDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&maxVer)
		if maxVer != CurrentSchemaVersion {
			t.Fatalf("schema version after failed v%d = %d, want %d", nextVer, maxVer, CurrentSchemaVersion)
		}
		var tblCount int
		_ = rawDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='temp_should_rollback'`).Scan(&tblCount)
		if tblCount != 0 {
			t.Fatalf("partial table from failed migration was not rolled back")
		}
	})
}

func TestStoreConcurrentIdempotencyAndLastQuotaUnit(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "db", "quota.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	secret := []byte("test-hmac-secret")

	// 1. Concurrent same idempotency key -> exactly 1 creation + 1 replay, 1 quota reservation.
	idemHash := HMACHash(secret, "p1", "idem-1")
	reqHash := HMACHash(secret, "req-body-1")
	var wg sync.WaitGroup
	results := make([]AdmitResult, 4)
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = s.AdmitTask(ctx, AdmitInput{
				OwnerID:        "p1",
				IdemHash:       idemHash,
				RequestHash:    reqHash,
				Mode:           task.ModePing,
				BackendIDs:     []string{"east"},
				DisplayAliases: []string{"n0", "n1"},
				PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 2, SourceKind: "inline"},
				Limits:         QuotaLimits{MaxQueueDepth: 5, DailyNodeUnitLimit: 10},
				Now:            now,
			})
		}(i)
	}
	wg.Wait()

	created := 0
	replayed := 0
	var taskID string
	for i := 0; i < 4; i++ {
		if errs[i] != nil {
			t.Fatalf("admit[%d] err: %v", i, errs[i])
		}
		if taskID == "" {
			taskID = results[i].Task.ID
		} else if results[i].Task.ID != taskID {
			t.Fatalf("concurrent same idem key produced different task IDs: %s vs %s", taskID, results[i].Task.ID)
		}
		if results[i].Replayed {
			replayed++
		} else {
			created++
		}
	}
	if created != 1 || replayed != 3 {
		t.Fatalf("expected 1 created and 3 replayed, got created=%d replayed=%d", created, replayed)
	}

	// Same idem key with different request hash -> ErrIdempotencyConflict.
	if _, err := s.AdmitTask(ctx, AdmitInput{
		OwnerID:        "p1",
		IdemHash:       idemHash,
		RequestHash:    HMACHash(secret, "different-body"),
		Mode:           task.ModePing,
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"n0"},
		Limits:         QuotaLimits{MaxQueueDepth: 5, DailyNodeUnitLimit: 10},
		Now:            now,
	}); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}

	// 2. Two concurrent callers competing for the LAST quota slot (limit=4, 2 already reserved, each needs 2).
	var okCount, errQuotaCount int
	var mu sync.Mutex
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := s.AdmitTask(ctx, AdmitInput{
				OwnerID:        "p1",
				IdemHash:       HMACHash(secret, "p1", "race-last-"+string(rune('a'+idx))),
				RequestHash:    HMACHash(secret, "race-req-"+string(rune('a'+idx))),
				Mode:           task.ModePing,
				BackendIDs:     []string{"east"},
				DisplayAliases: []string{"n0", "n1"},
				Limits:         QuotaLimits{MaxQueueDepth: 5, DailyNodeUnitLimit: 4},
				Now:            now,
			})
			mu.Lock()
			if err == nil {
				okCount++
			} else if errors.Is(err, ErrQuotaExceeded) {
				errQuotaCount++
			} else {
				t.Errorf("unexpected error: %v", err)
			}
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if okCount != 1 || errQuotaCount != 1 {
		t.Fatalf("expected exactly 1 success and 1 quota exceeded, got ok=%d quota_err=%d", okCount, errQuotaCount)
	}
	q, err := s.GetQuotaDaily(ctx, "p1", "2026-12-12")
	if err != nil || q.NodesReserved != 4 || q.NodesUsed != 0 {
		t.Fatalf("unexpected quota state: %+v err=%v", q, err)
	}
}

func TestStoreStartupRecoveryAtAllThreeStatesAndZeroSecretPersistence(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "db", "recover.db")
	s, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	sec := []byte("hmac-key")

	// Task A: stays queued at crash (reserved quota must be released).
	resA, err := s.AdmitTask(ctx, AdmitInput{
		OwnerID:        "p1",
		IdemHash:       HMACHash(sec, "p1", "A"),
		RequestHash:    HMACHash(sec, "reqA"),
		Mode:           task.ModePing,
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"trojan://SECRET_NODE_URI_TOKEN@192.0.2.1:443"},
		Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Task B: 2 units — unit 0 finished succeeded, unit 1 running with slot 0 committed and slot 1 pending.
	resB, err := s.AdmitTask(ctx, AdmitInput{
		OwnerID:        "p1",
		IdemHash:       HMACHash(sec, "p1", "B"),
		RequestHash:    HMACHash(sec, "reqB"),
		Mode:           task.ModePing,
		BackendIDs:     []string{"east", "west"},
		DisplayAliases: []string{"HK-0", "HK-1"},
		Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now.Add(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimUnit(ctx, resB.UnitIDs[0], now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimUnit(ctx, resB.UnitIDs[1], now); err != nil {
		t.Fatal(err)
	}
	rttVal := uint16(24)
	goodSlot := func(uid string, idx int) task.SlotResult {
		return task.SlotResult{
			UnitID:     uid,
			InputIndex: idx,
			InputName:  "HK",
			Status:     task.SlotCompleted,
			Usable:     true,
			Matrices: []miaospeed.DecodedMatrix{
				{Type: miaospeed.MatrixRTTPing, Status: miaospeed.MatrixStatusOK, Quality: miaospeed.MatrixQualityValid, Unit: "ms", Uint16Value: &rttVal},
				{Type: miaospeed.MatrixOutboundGeoIP, Status: miaospeed.MatrixStatusOK, Quality: miaospeed.MatrixQualityValid, GeoIP: &miaospeed.MultiStacks{
					IPv4Stack: []*miaospeed.GeoInfo{{IP: "203.0.113.77", CountryCode: "HK"}},
				}},
			},
		}
	}
	// Finish unit 0 cleanly as succeeded.
	_, _ = s.RecordSlotUpdate(ctx, resB.Task.ID, resB.UnitIDs[0], goodSlot(resB.UnitIDs[0], 0), task.Stats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1}, now)
	_, _ = s.RecordSlotUpdate(ctx, resB.Task.ID, resB.UnitIDs[0], goodSlot(resB.UnitIDs[0], 1), task.Stats{TotalNodes: 2, CompletedSlots: 2, UsableSlots: 2}, now)
	protoOK := "succeeded"
	_, _, err = s.FinishUnit(ctx, FinishUnitInput{
		TaskID:             resB.Task.ID,
		UnitID:             resB.UnitIDs[0],
		Mode:               task.ModePing,
		Status:             TaskSucceeded,
		ProtocolStatus:     &protoOK,
		FinalFrameReceived: true,
		Stats:              UnitPublicStats{TotalNodes: 2, CompletedSlots: 2, UsableSlots: 2},
		Now:                now,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Unit 1 commits only slot 0 before simulated crash!
	if _, err := s.RecordSlotUpdate(ctx, resB.Task.ID, resB.UnitIDs[1], goodSlot(resB.UnitIDs[1], 0), task.Stats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1}, now); err != nil {
		t.Fatal(err)
	}

	// Task C: already finished succeeded before crash (must stay completely untouched).
	resC, err := s.AdmitTask(ctx, AdmitInput{
		OwnerID:        "p1",
		IdemHash:       HMACHash(sec, "p1", "C"),
		RequestHash:    HMACHash(sec, "reqC"),
		Mode:           task.ModePing,
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"S0"},
		Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.ClaimUnit(ctx, resC.UnitIDs[0], now)
	_, _ = s.RecordSlotUpdate(ctx, resC.Task.ID, resC.UnitIDs[0], goodSlot(resC.UnitIDs[0], 0), task.Stats{TotalNodes: 1, CompletedSlots: 1, UsableSlots: 1}, now)
	_, _, err = s.FinishUnit(ctx, FinishUnitInput{
		TaskID:             resC.Task.ID,
		UnitID:             resC.UnitIDs[0],
		Mode:               task.ModePing,
		Status:             TaskSucceeded,
		ProtocolStatus:     &protoOK,
		FinalFrameReceived: true,
		Stats:              UnitPublicStats{TotalNodes: 1, CompletedSlots: 1, UsableSlots: 1},
		Now:                now,
	})
	if err != nil {
		t.Fatal(err)
	}
	snapCBefore, _ := s.GetTaskSnapshot(ctx, "p1", resC.Task.ID)

	// Simulate restart: close and reopen, then run RecoverOnStartup twice!
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	rec1, err := s2.RecoverOnStartup(ctx, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("RecoverOnStartup: %v", err)
	}
	if rec1.RecoveredTasks != 2 || rec1.InterruptedUnits != 2 || rec1.ReleasedQuotaRows != 1 {
		t.Fatalf("unexpected recovery report: %+v", rec1)
	}

	// Verify Task A: interrupted, slot 0 missing, reserved quota released (1 -> 0).
	snapA, _ := s2.GetTaskSnapshot(ctx, "p1", resA.Task.ID)
	if snapA.Status != TaskInterrupted || snapA.Units[0].Status != TaskInterrupted || snapA.Units[0].Slots[0].Status != "missing" {
		t.Fatalf("unexpected Task A after recovery: %+v", snapA)
	}
	if snapA.Units[0].Slots[0].Name != "node-0" {
		t.Fatalf("unsafe URI display name was not sanitized: %q", snapA.Units[0].Slots[0].Name)
	}

	// Verify Task B: unit 0 stays succeeded, unit 1 interrupted with slot 0 retained & slot 1 missing.
	snapB, _ := s2.GetTaskSnapshot(ctx, "p1", resB.Task.ID)
	if snapB.Status != TaskInterrupted || snapB.Units[0].Status != TaskSucceeded || snapB.Units[1].Status != TaskInterrupted {
		t.Fatalf("unexpected Task B after recovery: status=%s u0=%s u1=%s", snapB.Status, snapB.Units[0].Status, snapB.Units[1].Status)
	}
	if snapB.Units[1].Slots[0].Status != "completed" || snapB.Units[1].Slots[1].Status != "missing" {
		t.Fatalf("Task B unit 1 slots mismatch: %+v", snapB.Units[1].Slots)
	}

	// Verify Task C untouched.
	snapCAfter, _ := s2.GetTaskSnapshot(ctx, "p1", resC.Task.ID)
	if snapCAfter.Status != TaskSucceeded || snapCAfter.Seq != snapCBefore.Seq {
		t.Fatalf("completed Task C was altered by recovery: before=%d after=%d status=%s", snapCBefore.Seq, snapCAfter.Seq, snapCAfter.Status)
	}

	// Verify quota: Task A's 1 reserved released; Task B (4 used) + Task C (1 used) = 5 used, 0 reserved!
	q, _ := s2.GetQuotaDaily(ctx, "p1", "2026-12-12")
	if q.NodesReserved != 0 || q.NodesUsed != 5 {
		t.Fatalf("quota after recovery mismatch: %+v (want reserved=0 used=5)", q)
	}

	// Repeat recovery must be 100% idempotent!
	rec2, err := s2.RecoverOnStartup(ctx, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if rec2.RecoveredTasks != 0 || rec2.InterruptedUnits != 0 || rec2.ReleasedQuotaRows != 0 {
		t.Fatalf("repeat recovery was not idempotent: %+v", rec2)
	}

	// Scan raw DB and WAL bytes to verify zero secret URI or unredacted IP leakage.
	for _, p := range []string{dbPath, dbPath + "-wal"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, forbidden := range [][]byte{[]byte("SECRET_NODE_URI_TOKEN"), []byte("203.0.113.77")} {
			if bytes.Contains(raw, forbidden) {
				t.Fatalf("file %s leaked forbidden marker %q", p, string(forbidden))
			}
		}
	}
}
