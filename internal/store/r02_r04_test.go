package store

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
