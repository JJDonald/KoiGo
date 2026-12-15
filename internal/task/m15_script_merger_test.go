package task

import (
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

func TestM15ScriptMergeOrderingUnknownRejectionAndUsabilityDistinction(t *testing.T) {
	now := time.Now().UTC()
	nodes := []miaospeed.RequestNode{
		{Name: "N0-UnlockAndNotUnlock", Payload: "name: N0\n"},
		{Name: "N1-NotUnlockWithMissingSecond", Payload: "name: N1\n"},
		{Name: "N2-AllTimeout", Payload: "name: N2\n"},
		{Name: "N3-AllEngineErr", Payload: "name: N3\n"},
		{Name: "N4-NodeInitFailed", Payload: "name: N4\n"},
		{Name: "N5-MissingSlot", Payload: "name: N5\n"},
	}
	reqMats := []miaospeed.MatrixEntry{
		{Type: miaospeed.MatrixScriptTest, Params: "script#0"},
		{Type: miaospeed.MatrixScriptTest, Params: "script#1"},
	}
	m := NewMerger("t-m15", "u-m15", nodes, &MergerOptions{
		AllowSingleResidualBackfill: true,
		Mode:                        ModePing, // also verify pure-script works even under non-download SQLite mode "ping"
		RequestedMatrices:           reqMats,
		ScriptTimeouts: map[string]uint64{
			"script#0": 5000,
			"script#1": 5000,
		},
	})

	// Slot 0: arrives out-of-order (script#1 before script#0) + malicious unknown extra script key.
	rec0 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "N0", Type: "Trojan"},
		InvokeDuration: 120,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#1","Text":"不解锁","TimeElapsed":45}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"evil_unknown","Text":"POLLUTED","TimeElapsed":1}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"解锁(US)","TimeElapsed":60}`},
		},
	}
	// Slot 1: returns explicit "不解锁" for script#0 and omits script#1.
	rec1 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "N1", Type: "Trojan"},
		InvokeDuration: 90,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"不解锁","TimeElapsed":40}`},
		},
	}
	// Slot 2: both scripts timed out using real upstream empty-Text + near-timeout TimeElapsed payloads (M15-R2).
	rec2 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "N2", Type: "Trojan"},
		InvokeDuration: 5000,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"","TimeElapsed":5002}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#1","Text":"","TimeElapsed":4950}`},
		},
	}
	// Slot 3: both scripts hit JS engine error (empty Text + short elapsed, and real disney+.js catch text "脚本出错").
	rec3 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "N3", Type: "Trojan"},
		InvokeDuration: 15,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"","TimeElapsed":4}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#1","Text":"脚本出错","TimeElapsed":5}`},
		},
	}
	// Slot 4: proxy init failure (InvokeDuration = -1).
	rec4 := miaospeed.SlaveEntrySlot{
		InvokeDuration: -1,
		Matrices:       []miaospeed.MatrixResponse{},
	}

	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &rec0}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 2, Record: &rec2}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 3, Record: &rec3}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 4, Record: &rec4}, now)
	// Slot 5 intentionally never received.

	rep := m.Finalize(now)
	if rep.Stats.UsableSlots != 2 || rep.Stats.CompletedSlots != 4 || rep.Stats.NodeFailedSlots != 1 || rep.Stats.MissingSlots != 1 {
		t.Fatalf("unexpected stats: %+v", rep.Stats)
	}

	// Slot 0: ordered [script#0, script#1], unknown rejected, usable=true.
	s0 := rep.Slots[0]
	if !s0.Usable || len(s0.Matrices) != 2 {
		t.Fatalf("slot 0 expected usable with 2 ordered scripts, got %+v", s0)
	}
	if s0.Matrices[0].Script.Key != "script#0" || s0.Matrices[0].Script.Text != "解锁(US)" ||
		s0.Matrices[1].Script.Key != "script#1" || s0.Matrices[1].Script.Text != "不解锁" {
		t.Fatalf("slot 0 script order/content wrong: %+v", s0.Matrices)
	}
	if len(s0.DecodeErrors) == 0 {
		t.Fatalf("expected DecodeErrors to record rejected unrequested script key")
	}

	// Slot 1: "不解锁" is valid usable conclusion, script#1 explicitly missing with key preserved.
	s1 := rep.Slots[1]
	if !s1.Usable || len(s1.Matrices) != 2 {
		t.Fatalf("slot 1 expected usable with 2 entries, got %+v", s1)
	}
	if s1.Matrices[1].Quality != miaospeed.MatrixQualityMissing || s1.Matrices[1].Script == nil || s1.Matrices[1].Script.Key != "script#1" {
		t.Fatalf("slot 1 missing script#1 metadata mismatch: %+v", s1.Matrices[1])
	}

	// Slot 2: script timeout -> unusable with reason script_timeout.
	if rep.Slots[2].Status != SlotCompleted || rep.Slots[2].Usable || rep.Slots[2].ReasonCode != miaospeed.ReasonScriptTimeout {
		t.Fatalf("slot 2 expected script_timeout, got %+v", rep.Slots[2])
	}
	// Slot 3: script engine error -> unusable with reason script_error.
	if rep.Slots[3].Status != SlotCompleted || rep.Slots[3].Usable || rep.Slots[3].ReasonCode != miaospeed.ReasonScriptError {
		t.Fatalf("slot 3 expected script_error, got %+v", rep.Slots[3])
	}
	// Slot 4: node init failure -> node_failed.
	if rep.Slots[4].Status != SlotNodeFailed || rep.Slots[4].Usable || rep.Slots[4].ReasonCode != miaospeed.ReasonBackendInitFailed {
		t.Fatalf("slot 4 expected node_failed, got %+v", rep.Slots[4])
	}
	// Slot 5: missing -> slot_missing.
	if rep.Slots[5].Status != SlotMissing || rep.Slots[5].Usable || rep.Slots[5].ReasonCode != miaospeed.ReasonMissing {
		t.Fatalf("slot 5 expected missing, got %+v", rep.Slots[5])
	}
}

func TestM15PureScriptNotUnlockedReachesSucceeded(t *testing.T) {
	now := time.Now().UTC()
	nodes := []miaospeed.RequestNode{
		{Name: "NodeA", Payload: "name: NodeA\n"},
		{Name: "NodeB", Payload: "name: NodeB\n"},
	}
	m := NewMerger("t-pure-script", "u-pure-script", nodes, &MergerOptions{
		Mode:              ModeCustom,
		RequestedMatrices: []miaospeed.MatrixEntry{{Type: miaospeed.MatrixScriptTest, Params: "script#0"}},
	})
	recA := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "NodeA", Type: "Trojan"},
		InvokeDuration: 55,
		Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"不解锁","TimeElapsed":42}`}},
	}
	recB := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "NodeB", Type: "Trojan"},
		InvokeDuration: 60,
		Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"解锁(JP)","TimeElapsed":48}`}},
	}
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &recA}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &recB}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{recA, recB}}, now)

	rep := m.Finalize(now)
	if rep.Status != StatusSucceeded || rep.Stats.UsableSlots != 2 || rep.Stats.CompletedSlots != 2 {
		t.Fatalf("pure-script task with '不解锁' + '解锁(JP)' must reach succeeded/usable=2, got status=%s stats=%+v", rep.Status, rep.Stats)
	}
}

func TestM15R1AndR2NoResponseAndRealElapsedUsability(t *testing.T) {
	now := time.Now().UTC()
	nodes := []miaospeed.RequestNode{
		{Name: "DeadAllNA", Payload: "name: DeadAllNA\n"},
		{Name: "NotUnlockedPlusNA", Payload: "name: NotUnlockedPlusNA\n"},
		{Name: "TimeoutEmptyText", Payload: "name: TimeoutEmptyText\n"},
		{Name: "ErrorEmptyText", Payload: "name: ErrorEmptyText\n"},
	}
	reqMats := []miaospeed.MatrixEntry{
		{Type: miaospeed.MatrixScriptTest, Params: "script#0"},
		{Type: miaospeed.MatrixScriptTest, Params: "script#1"},
	}
	m := NewMerger("t-r1-r2", "u-r1-r2", nodes, &MergerOptions{
		Mode:              ModeCustom,
		RequestedMatrices: reqMats,
		ScriptTimeouts: map[string]uint64{
			"script#0": 3000,
			"script#1": 10000,
		},
	})

	// Slot 0: all scripts return N/A / N/A1 (dead proxy) -> unusable script_no_response!
	rec0 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "DeadAllNA", Type: "Trojan"},
		InvokeDuration: 15000,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"N/A","Background":"142,140,142","TimeElapsed":15000}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#1","Text":"N/A1","Background":"142,140,142","TimeElapsed":15000}`},
		},
	}
	// Slot 1: one explicit "不解锁" + one "N/A" -> usable=true!
	rec1 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "NotUnlockedPlusNA", Type: "Trojan"},
		InvokeDuration: 220,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"不解锁","TimeElapsed":80}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#1","Text":"N/A","TimeElapsed":140}`},
		},
	}
	// Slot 2: empty Text near per-script timeout (script#0=3000ms -> 2990ms; script#1=10000ms -> 10003ms) -> script_timeout.
	rec2 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "TimeoutEmptyText", Type: "Trojan"},
		InvokeDuration: 10003,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"","TimeElapsed":2990}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#1","Text":"","TimeElapsed":10003}`},
		},
	}
	// Slot 3: empty Text with short elapsed (3ms) + "N/A" -> script_error prioritized deterministically over script_no_response.
	rec3 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "ErrorEmptyText", Type: "Trojan"},
		InvokeDuration: 50,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"","TimeElapsed":3}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#1","Text":"N/A","TimeElapsed":40}`},
		},
	}

	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &rec0}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 2, Record: &rec2}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 3, Record: &rec3}, now)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{rec0, rec1, rec2, rec3}}, now)

	rep := m.Finalize(now)
	if rep.Stats.UsableSlots != 1 || rep.Stats.CompletedSlots != 4 {
		t.Fatalf("expected 1 usable slot out of 4 completed, got %+v", rep.Stats)
	}
	if rep.Slots[0].Usable || rep.Slots[0].ReasonCode != miaospeed.ReasonScriptNoResponse {
		t.Fatalf("slot 0 (all N/A) expected unusable script_no_response, got %+v", rep.Slots[0])
	}
	if !rep.Slots[1].Usable || rep.Slots[1].ReasonCode != "" {
		t.Fatalf("slot 1 (不解锁 + N/A) expected usable, got %+v", rep.Slots[1])
	}
	if rep.Slots[2].Usable || rep.Slots[2].ReasonCode != miaospeed.ReasonScriptTimeout {
		t.Fatalf("slot 2 (empty Text near timeout) expected unusable script_timeout, got %+v", rep.Slots[2])
	}
	if rep.Slots[3].Usable || rep.Slots[3].ReasonCode != miaospeed.ReasonScriptError {
		t.Fatalf("slot 3 (empty Text short elapsed) expected unusable script_error, got %+v", rep.Slots[3])
	}

	// R1.4: Mixed latency + script task still determines usability from RTT/HTTP (N/A script does NOT mark a live latency node unusable).
	mMixed := NewMerger("t-mixed", "u-mixed", nodes[:1], &MergerOptions{
		Mode: ModePing,
		RequestedMatrices: []miaospeed.MatrixEntry{
			{Type: miaospeed.MatrixRTTPing},
			{Type: miaospeed.MatrixScriptTest, Params: "script#0"},
		},
	})
	recMixed := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "DeadAllNA", Type: "Trojan"},
		InvokeDuration: 80,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":45}`},
			{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"script#0","Text":"N/A","TimeElapsed":15000}`},
		},
	}
	mMixed.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &recMixed}, now)
	repMixed := mMixed.Finalize(now)
	if !repMixed.Slots[0].Usable {
		t.Fatalf("mixed latency + N/A script slot must remain usable via valid RTT, got %+v", repMixed.Slots[0])
	}
}
