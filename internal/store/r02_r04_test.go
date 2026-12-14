package store

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/task"
)

func TestSanitizeDisplayAliasStrictR04(t *testing.T) {
	safe := []string{
		"demo",
		"demo-node",
		"fast-node",
		"zero-speed-node",
		"dup-node",
		"dup-ss",
		"same-alias",
		"HK-01",
		"JP 02",
		"US-West (1)",
		"示例节点-同名",
		"n0",
	}
	for i, name := range safe {
		if got := SanitizeDisplayAlias(name, i); got != name {
			t.Fatalf("safe alias %q was unexpectedly replaced with %q", name, got)
		}
	}

	unsafe := []string{
		"",
		"   ",
		"demo 192.0.2.55",
		"acct:alice MARKER_9911 192.0.2.1",
		"alice@example.invalid",
		"user_123456",
		"demo-192-0-2-55",
		"trojan://pass@198.51.100.1:443#hk",
		"node token=abcd1234",
		"node password=xyz",
		"SYNTHETIC_CANARY_TAG",
		"demo-9f8e7d6c",
		"demo MARKER9911",
		"demo account 1",
		"node.example.invalid",
		"2001:db8::1",
		"a/b/c",
		"line1\nline2",
	}
	for i, name := range unsafe {
		want := "node-" + strconv.Itoa(i)
		if got := SanitizeDisplayAlias(name, i); got != want {
			t.Fatalf("unsafe alias %q -> got %q, want stable fallback %q", name, got, want)
		}
	}
}

func TestSanitizeDisplayAliasIndexZeroToNine(t *testing.T) {
	if got := SanitizeDisplayAlias("alice@example.invalid 192.0.2.55", 0); got != "node-0" {
		t.Fatalf("got %q, want node-0", got)
	}
	if got := SanitizeDisplayAlias("alice@example.invalid 192.0.2.55", 1); got != "node-1" {
		t.Fatalf("got %q, want node-1", got)
	}
}

func TestRecoveryAndCancelUnitStatsAndEventConsistencyR02(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "db", "r02.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()

	// Case 1: Zero-progress running + queued tasks recovered -> unit stats, slots, summary, and SSE events MUST all agree!
	admRunning, err := st.AdmitTask(ctx, AdmitInput{
		OwnerID:        "alice",
		IdemHash:       "r02-run",
		RequestHash:    "req-run",
		Mode:           "ping",
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"n0"},
		PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "inline"},
		Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimUnit(ctx, admRunning.UnitIDs[0], now); err != nil {
		t.Fatal(err)
	}

	// Case 2: Partial progress (2 nodes: slot 0 completed/usable, slot 1 pending)
	admPartial, err := st.AdmitTask(ctx, AdmitInput{
		OwnerID:        "alice",
		IdemHash:       "r02-partial",
		RequestHash:    "req-partial",
		Mode:           "ping",
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"p0", "p1"},
		PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 2, SourceKind: "inline"},
		Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimUnit(ctx, admPartial.UnitIDs[0], now); err != nil {
		t.Fatal(err)
	}
	rtt := uint16(22)
	if _, err := st.RecordSlotUpdate(ctx, admPartial.Task.ID, admPartial.UnitIDs[0], task.SlotResult{
		InputIndex: 0,
		Status:     task.SlotCompleted,
		Usable:     true,
		Matrices: []miaospeed.DecodedMatrix{{
			Type:        miaospeed.MatrixRTTPing,
			Status:      miaospeed.MatrixStatusOK,
			Quality:     miaospeed.MatrixQualityValid,
			Unit:        "ms",
			Uint16Value: &rtt,
		}},
	}, task.Stats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1}, now); err != nil {
		t.Fatal(err)
	}

	// Case 3: Completed sibling unit (east succeeded, west running with 1 pending slot)
	admSibling, err := st.AdmitTask(ctx, AdmitInput{
		OwnerID:        "alice",
		IdemHash:       "r02-sibling",
		RequestHash:    "req-sibling",
		Mode:           "ping",
		BackendIDs:     []string{"east", "west"},
		DisplayAliases: []string{"s0"},
		PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east", "west"}, NodeCount: 1, SourceKind: "inline"},
		Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimUnit(ctx, admSibling.UnitIDs[0], now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordSlotUpdate(ctx, admSibling.Task.ID, admSibling.UnitIDs[0], task.SlotResult{
		InputIndex: 0,
		Status:     task.SlotCompleted,
		Usable:     true,
		Matrices: []miaospeed.DecodedMatrix{{
			Type:        miaospeed.MatrixRTTPing,
			Status:      miaospeed.MatrixStatusOK,
			Quality:     miaospeed.MatrixQualityValid,
			Unit:        "ms",
			Uint16Value: &rtt,
		}},
	}, task.Stats{TotalNodes: 1, CompletedSlots: 1, UsableSlots: 1}, now); err != nil {
		t.Fatal(err)
	}
	protoOK := string(task.StatusSucceeded)
	if _, _, err := st.FinishUnit(ctx, FinishUnitInput{
		TaskID:             admSibling.Task.ID,
		UnitID:             admSibling.UnitIDs[0],
		Status:             TaskSucceeded,
		ProtocolStatus:     &protoOK,
		FinalFrameReceived: true,
		Stats:              UnitPublicStats{TotalNodes: 1, CompletedSlots: 1, UsableSlots: 1},
		Now:                now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimUnit(ctx, admSibling.UnitIDs[1], now); err != nil {
		t.Fatal(err)
	}

	// Case 4: Queued cancellation -> unit stats & slot events must agree BEFORE recovery!
	admCancel, err := st.AdmitTask(ctx, AdmitInput{
		OwnerID:        "alice",
		IdemHash:       "r02-cancel",
		RequestHash:    "req-cancel",
		Mode:           "ping",
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"c0", "c1"},
		PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 2, SourceKind: "inline"},
		Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RequestCancel(ctx, "alice", admCancel.Task.ID, now); err != nil {
		t.Fatal(err)
	}
	cancelSnap, err := st.GetTaskSnapshot(ctx, "alice", admCancel.Task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cancelSnap.Summary.Missing != 2 || cancelSnap.Units[0].Stats.MissingSlots != 2 || cancelSnap.Units[0].Stats.TotalNodes != 2 {
		t.Fatalf("queued cancel stats mismatch: summary=%+v unitStats=%+v", cancelSnap.Summary, cancelSnap.Units[0].Stats)
	}

	// Run RecoverOnStartup once and verify all 3 non-terminal tasks!
	rep, err := st.RecoverOnStartup(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RecoveredTasks != 3 || rep.InterruptedUnits != 3 {
		t.Fatalf("unexpected recovery report: %+v", rep)
	}

	// Verify Case 1 (zero progress):
	snap1, err := st.GetTaskSnapshot(ctx, "alice", admRunning.Task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap1.Summary.Missing != 1 || snap1.Units[0].Stats.MissingSlots != 1 || snap1.Units[0].Slots[0].Status != "missing" {
		t.Fatalf("case 1 stats mismatch: summary=%+v unitStats=%+v slot=%+v", snap1.Summary, snap1.Units[0].Stats, snap1.Units[0].Slots[0])
	}
	// Verify Case 1 events contain slot.updated(missing) before unit.finished (with stats) and task.finished!
	evs1, _, _, _, err := st.ListEventsAfter(ctx, "alice", admRunning.Task.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundMissingSlotEv := false
	foundUnitFinStats := false
	for _, ev := range evs1 {
		if ev.Kind == "slot.updated" && bytes.Contains([]byte(ev.PublicDeltaJSON), []byte(`"status":"missing"`)) {
			foundMissingSlotEv = true
		}
		if ev.Kind == "unit.finished" {
			var m map[string]any
			_ = json.Unmarshal([]byte(ev.PublicDeltaJSON), &m)
			if statsMap, ok := m["stats"].(map[string]any); ok && statsMap["missing_slots"] == float64(1) {
				foundUnitFinStats = true
			}
		}
	}
	if !foundMissingSlotEv || !foundUnitFinStats {
		t.Fatalf("case 1 SSE events missing slot transition or unit stats: %+v", evs1)
	}

	// Verify Case 2 (partial progress):
	snap2, err := st.GetTaskSnapshot(ctx, "alice", admPartial.Task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap2.Summary.Completed != 1 || snap2.Summary.Usable != 1 || snap2.Summary.Missing != 1 ||
		snap2.Units[0].Stats.CompletedSlots != 1 || snap2.Units[0].Stats.UsableSlots != 1 || snap2.Units[0].Stats.MissingSlots != 1 {
		t.Fatalf("case 2 partial stats mismatch: summary=%+v unitStats=%+v", snap2.Summary, snap2.Units[0].Stats)
	}

	// Verify Case 3 (completed sibling preserved, interrupted sibling updated):
	snap3, err := st.GetTaskSnapshot(ctx, "alice", admSibling.Task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap3.Units[0].Status != TaskSucceeded || snap3.Units[0].Stats.CompletedSlots != 1 || snap3.Units[0].Stats.MissingSlots != 0 {
		t.Fatalf("case 3 completed sibling mutated: %+v", snap3.Units[0])
	}
	if snap3.Units[1].Status != TaskInterrupted || snap3.Units[1].Stats.MissingSlots != 1 {
		t.Fatalf("case 3 interrupted sibling stats mismatch: %+v", snap3.Units[1])
	}
	if snap3.Summary.Total != 2 || snap3.Summary.Completed != 1 || snap3.Summary.Usable != 1 || snap3.Summary.Missing != 1 {
		t.Fatalf("case 3 task summary mismatch: %+v", snap3.Summary)
	}

	// Second RecoverOnStartup MUST be a strict no-op!
	rep2, err := st.RecoverOnStartup(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.RecoveredTasks != 0 || rep2.InterruptedUnits != 0 || rep2.CancelledUnits != 0 || rep2.ReleasedQuotaRows != 0 {
		t.Fatalf("repeat recovery was not a no-op: %+v", rep2)
	}

	// Verify Open rejects passing a regular file as parent directory (cross-platform R03 check).
	notDir := filepath.Join(t.TempDir(), "file_not_dir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if badSt, err := Open(ctx, filepath.Join(notDir, "koigo.db")); err == nil {
		_ = badSt.Close()
		t.Fatalf("expected Open under regular file parent to fail")
	}

	// Verify PublicMetric explicitly serializes `"value":null` when a requested metric is missing (R09).
	missingSlot := task.SlotResult{
		InputIndex: 0,
		Status:     task.SlotCompleted,
		Usable:     true,
		Matrices: []miaospeed.DecodedMatrix{
			miaospeed.MissingMatrix(miaospeed.MatrixHTTPPing),
		},
	}
	pms := SanitizeSlotMetrics(missingSlot)
	rawPM, err := json.Marshal(pms)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawPM, []byte(`"value":null`)) || !bytes.Contains(rawPM, []byte(`"quality":"missing"`)) {
		t.Fatalf("expected explicit value:null and quality:missing in PublicMetric JSON, got %s", string(rawPM))
	}
}

// TestLateProgressUpdatesRejectedAndConflictTransitionPreservedA2 verifies A2 (OPUS-008):
//   - Late RecordSlotUpdate / RecordQueueUpdate on cancelled terminal task, succeeded terminal task,
//     terminated unit with a running sibling unit, or mismatched (taskID, unitID) return
//     (EventRecord{}, nil) with Committed()==false and leave snapshot, slots, unit stats, summary,
//     seq, and events table byte-for-byte unchanged.
//   - Valid in-flight completed -> conflict and node_failed -> conflict transitions on running units
//     still persist accurately with updated stats, summary, and seq.
func TestLateProgressUpdatesRejectedAndConflictTransitionPreservedA2(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	rtt22 := uint16(22)
	makeCompletedSlot := func(unitID string, idx int) task.SlotResult {
		return task.SlotResult{
			UnitID:     unitID,
			InputIndex: idx,
			Status:     task.SlotCompleted,
			Usable:     true,
			Matrices: []miaospeed.DecodedMatrix{{
				Type:        miaospeed.MatrixRTTPing,
				Status:      miaospeed.MatrixStatusOK,
				Quality:     miaospeed.MatrixQualityValid,
				Unit:        "ms",
				Uint16Value: &rtt22,
			}},
		}
	}
	makeConflictSlot := func(unitID string, idx int) task.SlotResult {
		return task.SlotResult{
			UnitID:     unitID,
			InputIndex: idx,
			Status:     task.SlotConflict,
			Usable:     false,
			ReasonCode: miaospeed.ReasonConflict,
			Matrices: []miaospeed.DecodedMatrix{{
				Type:        miaospeed.MatrixRTTPing,
				Status:      miaospeed.MatrixStatusOK,
				Quality:     miaospeed.MatrixQualityValid,
				Unit:        "ms",
				Uint16Value: &rtt22,
			}},
		}
	}

	assertUnchanged := func(t *testing.T, st *Store, owner, taskID string, snapBefore *TaskSnapshot, evsBefore []EventRecord) {
		t.Helper()
		snapAfter, err := st.GetTaskSnapshot(ctx, owner, taskID)
		if err != nil {
			t.Fatalf("GetTaskSnapshot after: %v", err)
		}
		if !reflect.DeepEqual(snapBefore, snapAfter) {
			t.Fatalf("snapshot mutated by late update!\nbefore=%+v\nafter =%+v", snapBefore, snapAfter)
		}
		evsAfter, _, _, seqAfter, err := st.ListEventsAfter(ctx, owner, taskID, 0, 500)
		if err != nil {
			t.Fatalf("ListEventsAfter after: %v", err)
		}
		if seqAfter != snapBefore.Seq {
			t.Fatalf("seq mutated by late update: got %d want %d", seqAfter, snapBefore.Seq)
		}
		if !reflect.DeepEqual(evsBefore, evsAfter) {
			t.Fatalf("events mutated by late update!\nbefore=%+v\nafter =%+v", evsBefore, evsAfter)
		}
	}

	t.Run("cancelled_terminal_task_rejects_late_slot_and_queue_updates", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a2_cancel.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		adm, err := st.AdmitTask(ctx, AdmitInput{
			OwnerID:        "alice",
			IdemHash:       "a2-canc-1",
			RequestHash:    "r-a2-canc-1",
			Mode:           "ping",
			BackendIDs:     []string{"east"},
			DisplayAliases: []string{"n0"},
			PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "inline"},
			Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
			Now:            now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.RequestCancel(ctx, "alice", adm.Task.ID, now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}

		snapBefore, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if snapBefore.Status != TaskCancelled || snapBefore.Units[0].Slots[0].Status != "missing" || snapBefore.Summary.Completed != 0 {
			t.Fatalf("unexpected cancelled baseline: %+v", snapBefore)
		}
		evsBefore, _, _, _, err := st.ListEventsAfter(ctx, "alice", adm.Task.ID, 0, 500)
		if err != nil {
			t.Fatal(err)
		}
		if evsBefore[len(evsBefore)-1].Kind != "task.finished" {
			t.Fatalf("expected final event task.finished, got %+v", evsBefore[len(evsBefore)-1])
		}

		evSlot, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeCompletedSlot(adm.UnitIDs[0], 0), task.Stats{TotalNodes: 1, CompletedSlots: 1, UsableSlots: 1}, now.Add(2*time.Second))
		if err != nil || evSlot.Committed() || evSlot.Seq != 0 {
			t.Fatalf("late RecordSlotUpdate on cancelled task must be ignored cleanly, got ev=%+v err=%v", evSlot, err)
		}
		evQueue, err := st.RecordQueueUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], 5, now.Add(2*time.Second))
		if err != nil || evQueue.Committed() || evQueue.Seq != 0 {
			t.Fatalf("late RecordQueueUpdate on cancelled task must be ignored cleanly, got ev=%+v err=%v", evQueue, err)
		}
		assertUnchanged(t, st, "alice", adm.Task.ID, snapBefore, evsBefore)
	})

	t.Run("succeeded_terminal_task_rejects_late_slot_conflict_and_queue_updates", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a2_succ.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		adm, err := st.AdmitTask(ctx, AdmitInput{
			OwnerID:        "alice",
			IdemHash:       "a2-succ-1",
			RequestHash:    "r-a2-succ-1",
			Mode:           "ping",
			BackendIDs:     []string{"east"},
			DisplayAliases: []string{"n0"},
			PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "inline"},
			Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
			Now:            now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.ClaimUnit(ctx, adm.UnitIDs[0], now); err != nil {
			t.Fatal(err)
		}
		if ev, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeCompletedSlot(adm.UnitIDs[0], 0), task.Stats{TotalNodes: 1, CompletedSlots: 1, UsableSlots: 1}, now); err != nil || !ev.Committed() {
			t.Fatalf("valid RecordSlotUpdate failed: ev=%+v err=%v", ev, err)
		}
		protoOK := string(task.StatusSucceeded)
		if _, terminal, err := st.FinishUnit(ctx, FinishUnitInput{
			TaskID:             adm.Task.ID,
			UnitID:             adm.UnitIDs[0],
			Status:             TaskSucceeded,
			ProtocolStatus:     &protoOK,
			FinalFrameReceived: true,
			Stats:              UnitPublicStats{TotalNodes: 1, CompletedSlots: 1, UsableSlots: 1},
			Now:                now.Add(time.Second),
		}); err != nil || !terminal {
			t.Fatalf("FinishUnit failed: terminal=%v err=%v", terminal, err)
		}

		snapBefore, _ := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		evsBefore, _, _, _, _ := st.ListEventsAfter(ctx, "alice", adm.Task.ID, 0, 500)

		// Even a conflict transition MUST be rejected once the task/unit is terminal.
		evConf, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeConflictSlot(adm.UnitIDs[0], 0), task.Stats{TotalNodes: 1, ConflictSlots: 1}, now.Add(2*time.Second))
		if err != nil || evConf.Committed() {
			t.Fatalf("late conflict RecordSlotUpdate on succeeded task must be ignored, got ev=%+v err=%v", evConf, err)
		}
		evQueue, err := st.RecordQueueUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], 1, now.Add(2*time.Second))
		if err != nil || evQueue.Committed() {
			t.Fatalf("late RecordQueueUpdate on succeeded task must be ignored, got ev=%+v err=%v", evQueue, err)
		}
		assertUnchanged(t, st, "alice", adm.Task.ID, snapBefore, evsBefore)
	})

	t.Run("finished_unit_with_running_sibling_and_ownership_mismatch_rejected", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a2_sibling.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		adm, err := st.AdmitTask(ctx, AdmitInput{
			OwnerID:        "alice",
			IdemHash:       "a2-sib-1",
			RequestHash:    "r-a2-sib-1",
			Mode:           "ping",
			BackendIDs:     []string{"east", "west"},
			DisplayAliases: []string{"n0", "n1"},
			PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east", "west"}, NodeCount: 2, SourceKind: "inline"},
			Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
			Now:            now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.ClaimUnit(ctx, adm.UnitIDs[0], now); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ClaimUnit(ctx, adm.UnitIDs[1], now); err != nil {
			t.Fatal(err)
		}
		// Commit slot 0 on unit 0, leave slot 1 pending, then finish unit 0 (slot 1 becomes missing; unit 0 becomes partial).
		if ev, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeCompletedSlot(adm.UnitIDs[0], 0), task.Stats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1}, now); err != nil || !ev.Committed() {
			t.Fatalf("unit 0 slot 0 failed: ev=%+v err=%v", ev, err)
		}
		protoPart := string(task.StatusPartial)
		if _, terminal, err := st.FinishUnit(ctx, FinishUnitInput{
			TaskID:             adm.Task.ID,
			UnitID:             adm.UnitIDs[0],
			Status:             TaskPartial,
			ProtocolStatus:     &protoPart,
			FinalFrameReceived: false,
			ReasonCode:         "missing_slots",
			Stats:              UnitPublicStats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1, MissingSlots: 1},
			Now:                now.Add(time.Second),
		}); err != nil || terminal {
			t.Fatalf("FinishUnit(unit 0) unexpected result: terminal=%v err=%v", terminal, err)
		}

		// Task is STILL running (because unit 1 is running), while unit 0 is terminal!
		snapBefore, _ := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if snapBefore.Status != TaskRunning || snapBefore.Units[0].Status != TaskPartial || snapBefore.Units[1].Status != TaskRunning {
			t.Fatalf("unexpected sibling baseline: %+v", snapBefore)
		}
		evsBefore, _, _, _, _ := st.ListEventsAfter(ctx, "alice", adm.Task.ID, 0, 500)

		// Late updates to finished unit 0 (both missing->completed on slot 1 and completed->conflict on slot 0, plus queue) MUST be rejected!
		evLateMiss, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeCompletedSlot(adm.UnitIDs[0], 1), task.Stats{TotalNodes: 2, CompletedSlots: 2, UsableSlots: 2}, now.Add(2*time.Second))
		if err != nil || evLateMiss.Committed() {
			t.Fatalf("late slot update on finished unit 0 must be ignored, got ev=%+v err=%v", evLateMiss, err)
		}
		evLateConf, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeConflictSlot(adm.UnitIDs[0], 0), task.Stats{TotalNodes: 2, ConflictSlots: 1}, now.Add(2*time.Second))
		if err != nil || evLateConf.Committed() {
			t.Fatalf("late conflict update on finished unit 0 must be ignored, got ev=%+v err=%v", evLateConf, err)
		}
		evLateQ, err := st.RecordQueueUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], 2, now.Add(2*time.Second))
		if err != nil || evLateQ.Committed() {
			t.Fatalf("late queue update on finished unit 0 must be ignored, got ev=%+v err=%v", evLateQ, err)
		}
		// Mismatched taskID for still-running unit 1 MUST also be rejected!
		evMismatchSlot, err := st.RecordSlotUpdate(ctx, "t_wrong_task", adm.UnitIDs[1], makeCompletedSlot(adm.UnitIDs[1], 0), task.Stats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1}, now.Add(2*time.Second))
		if err != nil || evMismatchSlot.Committed() {
			t.Fatalf("mismatched taskID RecordSlotUpdate must be ignored, got ev=%+v err=%v", evMismatchSlot, err)
		}
		evMismatchQ, err := st.RecordQueueUpdate(ctx, "t_wrong_task", adm.UnitIDs[1], 1, now.Add(2*time.Second))
		if err != nil || evMismatchQ.Committed() {
			t.Fatalf("mismatched taskID RecordQueueUpdate must be ignored, got ev=%+v err=%v", evMismatchQ, err)
		}
		assertUnchanged(t, st, "alice", adm.Task.ID, snapBefore, evsBefore)

		// Valid updates on running sibling unit 1 MUST still succeed!
		evQ1, err := st.RecordQueueUpdate(ctx, adm.Task.ID, adm.UnitIDs[1], 1, now.Add(3*time.Second))
		if err != nil || !evQ1.Committed() || evQ1.Seq != snapBefore.Seq+1 {
			t.Fatalf("running sibling RecordQueueUpdate failed: ev=%+v err=%v", evQ1, err)
		}
		evS1, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[1], makeCompletedSlot(adm.UnitIDs[1], 0), task.Stats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1}, now.Add(3*time.Second))
		if err != nil || !evS1.Committed() || evS1.Seq != evQ1.Seq+1 {
			t.Fatalf("running sibling RecordSlotUpdate failed: ev=%+v err=%v", evS1, err)
		}
	})

	t.Run("running_unit_completed_and_failed_to_conflict_persists_cleanly", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a2_conflict.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		adm, err := st.AdmitTask(ctx, AdmitInput{
			OwnerID:        "alice",
			IdemHash:       "a2-conf-1",
			RequestHash:    "r-a2-conf-1",
			Mode:           "ping",
			BackendIDs:     []string{"east"},
			DisplayAliases: []string{"n0", "n1"},
			PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 2, SourceKind: "inline"},
			Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
			Now:            now,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Before claim (unit still queued), progress updates must be rejected!
		if ev, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeCompletedSlot(adm.UnitIDs[0], 0), task.Stats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1}, now); err != nil || ev.Committed() {
			t.Fatalf("queued unit must reject RecordSlotUpdate, got ev=%+v err=%v", ev, err)
		}

		if _, err := st.ClaimUnit(ctx, adm.UnitIDs[0], now); err != nil {
			t.Fatal(err)
		}

		// Slot 0: pending -> completed -> conflict
		ev1, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeCompletedSlot(adm.UnitIDs[0], 0), task.Stats{TotalNodes: 2, CompletedSlots: 1, UsableSlots: 1}, now)
		if err != nil || !ev1.Committed() {
			t.Fatalf("slot 0 pending->completed failed: ev=%+v err=%v", ev1, err)
		}
		ev2, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeConflictSlot(adm.UnitIDs[0], 0), task.Stats{TotalNodes: 2, ConflictSlots: 1}, now.Add(time.Second))
		if err != nil || !ev2.Committed() || ev2.Seq != ev1.Seq+1 {
			t.Fatalf("slot 0 completed->conflict MUST persist cleanly, got ev=%+v err=%v", ev2, err)
		}

		// Slot 1: pending -> node_failed -> conflict
		ev3, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], task.SlotResult{
			UnitID: adm.UnitIDs[0], InputIndex: 1, Status: task.SlotNodeFailed, Usable: false, ReasonCode: miaospeed.ReasonBackendInitFailed,
		}, task.Stats{TotalNodes: 2, ConflictSlots: 1, NodeFailedSlots: 1}, now.Add(2*time.Second))
		if err != nil || !ev3.Committed() {
			t.Fatalf("slot 1 pending->node_failed failed: ev=%+v err=%v", ev3, err)
		}
		ev4, err := st.RecordSlotUpdate(ctx, adm.Task.ID, adm.UnitIDs[0], makeConflictSlot(adm.UnitIDs[0], 1), task.Stats{TotalNodes: 2, ConflictSlots: 2}, now.Add(3*time.Second))
		if err != nil || !ev4.Committed() || ev4.Seq != ev3.Seq+1 {
			t.Fatalf("slot 1 node_failed->conflict MUST persist cleanly, got ev=%+v err=%v", ev4, err)
		}

		snap, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if snap.Summary.Completed != 0 || snap.Summary.Usable != 0 || snap.Summary.Failed != 2 ||
			snap.Units[0].Stats.ConflictSlots != 2 || snap.Units[0].Stats.FailedSlots != 2 ||
			snap.Units[0].Slots[0].Status != "conflict" || snap.Units[0].Slots[0].Usable ||
			snap.Units[0].Slots[1].Status != "conflict" || snap.Units[0].Slots[1].Usable {
			t.Fatalf("running conflict transition snapshot mismatch: %+v", snap)
		}
	})

	t.Run("duplicate_finish_and_cancel_override_committed_unit_finish_a2_r1", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "db", "a2_r1_finish.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		adm, err := st.AdmitTask(ctx, AdmitInput{
			OwnerID:        "alice",
			IdemHash:       "a2-r1-fin-1",
			RequestHash:    "r-a2-r1-fin-1",
			Mode:           "ping",
			BackendIDs:     []string{"east", "west"},
			DisplayAliases: []string{"n0"},
			PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east", "west"}, NodeCount: 1, SourceKind: "inline"},
			Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
			Now:            now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.ClaimUnit(ctx, adm.UnitIDs[0], now); err != nil {
			t.Fatal(err)
		}

		// Mismatched taskID FinishUnit must be ignored with zero mutations and committed==false.
		evsMis, termMis, err := st.FinishUnit(ctx, FinishUnitInput{
			TaskID: "t_wrong_task", UnitID: adm.UnitIDs[0], Status: TaskSucceeded, Now: now.Add(time.Second),
		})
		if err != nil || termMis {
			t.Fatalf("mismatched FinishUnit unexpected result: evs=%+v term=%v err=%v", evsMis, termMis, err)
		}
		if _, _, committed := CommittedUnitFinish(evsMis, adm.UnitIDs[0]); committed {
			t.Fatalf("mismatched FinishUnit must report committed=false, got evs=%+v", evsMis)
		}

		// First genuine FinishUnit commits cancelled on east while west remains queued.
		evsFirst, termFirst, err := st.FinishUnit(ctx, FinishUnitInput{
			TaskID: adm.Task.ID, UnitID: adm.UnitIDs[0], Status: TaskCancelled, ReasonCode: "cancelled", Now: now.Add(2 * time.Second),
		})
		if err != nil || termFirst {
			t.Fatalf("first FinishUnit failed: term=%v err=%v", termFirst, err)
		}
		stFirst, reasonFirst, committedFirst := CommittedUnitFinish(evsFirst, adm.UnitIDs[0])
		if !committedFirst || stFirst != TaskCancelled || reasonFirst != "cancelled" {
			t.Fatalf("CommittedUnitFinish mismatch on first commit: status=%s reason=%q committed=%v", stFirst, reasonFirst, committedFirst)
		}

		snapBefore, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil {
			t.Fatal(err)
		}
		evsBefore, _, _, _, err := st.ListEventsAfter(ctx, "alice", adm.Task.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		day := now.UTC().Format("2006-01-02")
		qBefore, err := st.GetQuotaDaily(ctx, "alice", day)
		if err != nil {
			t.Fatal(err)
		}

		// Duplicate FinishUnit with conflicting succeeded status + FinalSlots must perform ZERO mutations.
		evsDup, termDup, err := st.FinishUnit(ctx, FinishUnitInput{
			TaskID:     adm.Task.ID,
			UnitID:     adm.UnitIDs[0],
			Status:     TaskSucceeded,
			ReasonCode: "late_overwrite",
			FinalSlots: []task.SlotResult{makeCompletedSlot(adm.UnitIDs[0], 0)},
			Now:        now.Add(3 * time.Second),
		})
		if err != nil || termDup {
			t.Fatalf("duplicate FinishUnit unexpected result: term=%v err=%v", termDup, err)
		}
		if _, _, committedDup := CommittedUnitFinish(evsDup, adm.UnitIDs[0]); committedDup || len(evsDup) != 0 {
			t.Fatalf("duplicate FinishUnit must return empty events & committed=false, got evs=%+v", evsDup)
		}
		assertUnchanged(t, st, "alice", adm.Task.ID, snapBefore, evsBefore)
		qAfterDup, err := st.GetQuotaDaily(ctx, "alice", day)
		if err != nil || qAfterDup.NodesUsed != qBefore.NodesUsed || qAfterDup.NodesReserved != qBefore.NodesReserved {
			t.Fatalf("duplicate FinishUnit mutated quota: before=%+v after=%+v err=%v", qBefore, qAfterDup, err)
		}

		// Second task: verify persisted cancel_requested=1 override surfaces as TaskCancelled/"cancelled"
		// in CommittedUnitFinish even when caller passed TaskSucceeded.
		adm2, err := st.AdmitTask(ctx, AdmitInput{
			OwnerID:        "alice",
			IdemHash:       "a2-r1-fin-2",
			RequestHash:    "r-a2-r1-fin-2",
			Mode:           "ping",
			BackendIDs:     []string{"east", "west"},
			DisplayAliases: []string{"n0"},
			PublicOptions:  PublicTaskOptions{BackendIDs: []string{"east", "west"}, NodeCount: 1, SourceKind: "inline"},
			Limits:         QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
			Now:            now.Add(4 * time.Second),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.ClaimUnit(ctx, adm2.UnitIDs[0], now.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := st.RequestCancel(ctx, "alice", adm2.Task.ID, now.Add(5*time.Second)); err != nil {
			t.Fatal(err)
		}
		evsOverride, termOverride, err := st.FinishUnit(ctx, FinishUnitInput{
			TaskID: adm2.Task.ID, UnitID: adm2.UnitIDs[0], Status: TaskSucceeded, ReasonCode: "", Now: now.Add(6 * time.Second),
		})
		if err != nil || !termOverride {
			t.Fatalf("FinishUnit under cancel_requested failed: term=%v err=%v", termOverride, err)
		}
		stOver, reasonOver, committedOver := CommittedUnitFinish(evsOverride, adm2.UnitIDs[0])
		if !committedOver || stOver != TaskCancelled || reasonOver != "cancelled" {
			t.Fatalf("expected cancel_requested override to persist cancelled, got status=%s reason=%q committed=%v", stOver, reasonOver, committedOver)
		}
	})
}
