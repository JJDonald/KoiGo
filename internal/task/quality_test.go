package task

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

func TestT10PingNormalDualZeroNormalCompleted3Usable2(t *testing.T) {
	nodes := []miaospeed.RequestNode{
		{Name: "N0-OK", Payload: "name: N0-OK\n"},
		{Name: "N1-Zero", Payload: "name: N1-Zero\n"},
		{Name: "N2-OK", Payload: "name: N2-OK\n"},
	}
	m := NewMerger("t10-ping", "u1", nodes, &MergerOptions{
		AllowSingleResidualBackfill: true,
		Mode:                        ModePing,
	})

	rec0 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "N0-OK", Type: "Shadowsocks"},
		InvokeDuration: 80,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":30}`},
			{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":90}`},
		},
	}
	rec1 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{},
		InvokeDuration: 0,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":0}`},
			{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":0}`},
		},
	}
	rec2 := miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: "N2-OK", Type: "Trojan"},
		InvokeDuration: 110,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":10}`},
			{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":50}`},
		},
	}

	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &rec0}, time.Now())
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, time.Now())
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 2, Record: &rec2}, time.Now())
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{rec0, rec1, rec2}}, time.Now())

	rep := m.Finalize(time.Now())
	// v0.1 protocol status preserved; T10 separates completed=3 from usable=2!
	if rep.Status != StatusSucceeded {
		t.Fatalf("protocol report status = %s, want succeeded", rep.Status)
	}
	if rep.Stats.CompletedSlots != 3 || rep.Stats.UsableSlots != 2 || rep.Stats.UnusableCompletedSlots != 1 {
		t.Fatalf("expected completed=3 usable=2 unusable_completed=1, got %+v", rep.Stats)
	}
	if rep.Slots[1].Status != SlotCompleted || rep.Slots[1].Usable || rep.Slots[1].ReasonCode != miaospeed.ReasonZeroLatency {
		t.Fatalf("slot 1 mismatch: %+v", rep.Slots[1])
	}
	// Raw value 0, unit ms, decode status ok preserved; quality=no_data, quality_reason=zero_latency.
	mRTT := rep.Slots[1].Matrices[0]
	if mRTT.Status != miaospeed.MatrixStatusOK || mRTT.Unit != "ms" || *mRTT.Uint16Value != 0 || mRTT.Quality != miaospeed.MatrixQualityNoData || mRTT.QualityReason != miaospeed.ReasonZeroLatency {
		t.Fatalf("slot 1 RTT metric mismatch: %+v", mRTT)
	}

	// Effective averages must exclude 0 ms slot: RTT=(30+10)/2=20, HTTP=(90+50)/2=70.
	if rep.EffectiveMetrics.RTT.ValidCount != 2 || math.Abs(*rep.EffectiveMetrics.RTT.MeanMs-20.0) > 1e-9 {
		t.Fatalf("unexpected RTT effective aggregate: %+v", rep.EffectiveMetrics.RTT)
	}
	if rep.EffectiveMetrics.HTTP.ValidCount != 2 || math.Abs(*rep.EffectiveMetrics.HTTP.MeanMs-70.0) > 1e-9 {
		t.Fatalf("unexpected HTTP effective aggregate: %+v", rep.EffectiveMetrics.HTTP)
	}
	// Ranking must exclude slot 1 and order N2 (10ms) before N0 (30ms).
	if len(rep.EffectiveMetrics.RTT.Ranking) != 2 || rep.EffectiveMetrics.RTT.Ranking[0].InputIndex != 2 || rep.EffectiveMetrics.RTT.Ranking[1].InputIndex != 0 {
		t.Fatalf("unexpected RTT ranking: %+v", rep.EffectiveMetrics.RTT.Ranking)
	}
}

func TestT10SpeedZeroWithPositivePingAndIndependentLatencyStats(t *testing.T) {
	t.Run("speed mode requires positive SPEED_AVERAGE; positive ping cannot substitute", func(t *testing.T) {
		nodes := []miaospeed.RequestNode{
			{Name: "ZeroDLWithPing", Payload: "name: ZeroDLWithPing\n"},
			{Name: "FastDL", Payload: "name: FastDL\n"},
		}
		m := NewMerger("t10-spd", "u1", nodes, &MergerOptions{
			AllowSingleResidualBackfill: true,
			Mode:                        ModeSpeed,
		})

		rec0 := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "ZeroDLWithPing", Type: "Shadowsocks"},
			InvokeDuration: 8010,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":25}`},
				{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":60}`},
				{Type: miaospeed.MatrixAverageSpeed, Payload: `{"Value":0}`},
				{Type: miaospeed.MatrixMaxSpeed, Payload: `{"Value":0}`},
				{Type: miaospeed.MatrixPerSecondSpeed, Payload: `{"Max":0,"Average":0,"Speeds":[0,0,0]}`},
			},
		}
		rec1 := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "FastDL", Type: "Shadowsocks"},
			InvokeDuration: 8050,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":40}`},
				{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":100}`},
				{Type: miaospeed.MatrixAverageSpeed, Payload: `{"Value":5000000}`},
				{Type: miaospeed.MatrixMaxSpeed, Payload: `{"Value":8000000}`},
				{Type: miaospeed.MatrixPerSecondSpeed, Payload: `{"Max":8000000,"Average":5000000,"Speeds":[4000000,6000000]}`},
			},
		}

		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &rec0}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{rec0, rec1}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Stats.CompletedSlots != 2 || rep.Stats.UsableSlots != 1 {
			t.Fatalf("expected completed=2 usable=1, got %+v", rep.Stats)
		}
		if rep.Slots[0].Usable || rep.Slots[0].ReasonCode != miaospeed.ReasonZeroDownload {
			t.Fatalf("slot 0 with ping>0 and speed=0 must be unusable(zero_download), got %+v", rep.Slots[0])
		}
		if rep.Slots[0].Matrices[4].Quality != miaospeed.MatrixQualityNoData || rep.Slots[0].Matrices[4].QualityReason != miaospeed.ReasonZeroDownload {
			t.Fatalf("all-zero per-second curve must be marked zero_download: %+v", rep.Slots[0].Matrices[4])
		}
		if rep.EffectiveMetrics.Download.ValidCount != 1 || *rep.EffectiveMetrics.Download.MaxBps != 5000000 {
			t.Fatalf("download aggregate should exclude 0 B/s slot: %+v", rep.EffectiveMetrics.Download)
		}
	})

	t.Run("RTT and HTTP statistics are independent; partial positive ping counts as usable", func(t *testing.T) {
		nodes := []miaospeed.RequestNode{
			{Name: "RTTOnly", Payload: "name: RTTOnly\n"},
			{Name: "HTTPOnly", Payload: "name: HTTPOnly\n"},
		}
		m := NewMerger("t10-indep", "u1", nodes, &MergerOptions{Mode: ModePing})

		rec0 := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "RTTOnly", Type: "Trojan"},
			InvokeDuration: 50,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":22}`},
				{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":0}`},
			},
		}
		rec1 := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "HTTPOnly", Type: "Trojan"},
			InvokeDuration: 90,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":0}`},
				{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":88}`},
			},
		}
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &rec0}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{rec0, rec1}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Stats.UsableSlots != 2 {
			t.Fatalf("ping mode should treat at least one positive RTT/HTTP as usable: %+v", rep.Stats)
		}
		if rep.EffectiveMetrics.RTT.ValidCount != 1 || *rep.EffectiveMetrics.RTT.MeanMs != 22 {
			t.Fatalf("RTT effective stats mismatch: %+v", rep.EffectiveMetrics.RTT)
		}
		if rep.EffectiveMetrics.HTTP.ValidCount != 1 || *rep.EffectiveMetrics.HTTP.MeanMs != 88 {
			t.Fatalf("HTTP effective stats mismatch: %+v", rep.EffectiveMetrics.HTTP)
		}
	})
}

func TestT10EdgeCasesNullAveragesLegalZerosConflictAndReasons(t *testing.T) {
	t.Run("all-zero produces JSON null averages; missing matrix, decode error, init failure, unreceived, conflict all distinct", func(t *testing.T) {
		nodes := []miaospeed.RequestNode{
			{Name: "MissingMatrix", Payload: "name: MissingMatrix\n"},
			{Name: "DecodeError", Payload: "name: DecodeError\n"},
			{Name: "InitFailed", Payload: "name: InitFailed\n"},
			{Name: "Unreceived", Payload: "name: Unreceived\n"},
			{Name: "Conflict", Payload: "name: Conflict\n"},
		}
		m := NewMerger("t10-edges", "u1", nodes, &MergerOptions{Mode: ModePing})

		rec0 := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "MissingMatrix", Type: "Trojan"},
			InvokeDuration: 30,
			Matrices:       []miaospeed.MatrixResponse{},
		}
		rec1 := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "DecodeError", Type: "Trojan"},
			InvokeDuration: 30,
			Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{bad`}},
		}
		rec2 := miaospeed.SlaveEntrySlot{
			InvokeDuration: -1,
			Matrices:       []miaospeed.MatrixResponse{},
		}
		rec4a := rttRecord("Conflict", 20, 40)
		rec4b := rttRecord("Conflict", 99, 120)

		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &rec0}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 2, Record: &rec2}, time.Now())
		// Index 3 intentionally unreceived.
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 4, Record: &rec4a}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 4, Record: &rec4b}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Stats.UsableSlots != 0 {
			t.Fatalf("expected 0 usable slots (conflict excluded!), got %+v", rep.Stats)
		}
		if rep.Slots[0].ReasonCode != miaospeed.ReasonMissingMatrix {
			t.Fatalf("slot 0 reason = %q, want missing_matrix", rep.Slots[0].ReasonCode)
		}
		if rep.Slots[1].ReasonCode != miaospeed.ReasonDecodeError {
			t.Fatalf("slot 1 reason = %q, want decode_error", rep.Slots[1].ReasonCode)
		}
		if rep.Slots[2].Status != SlotNodeFailed || rep.Slots[2].ReasonCode != miaospeed.ReasonBackendInitFailed {
			t.Fatalf("slot 2 mismatch: %+v", rep.Slots[2])
		}
		if rep.Slots[3].Status != SlotMissing || rep.Slots[3].ReasonCode != miaospeed.ReasonMissing {
			t.Fatalf("slot 3 mismatch: %+v", rep.Slots[3])
		}
		if rep.Slots[4].Status != SlotConflict || rep.Slots[4].Usable || rep.Slots[4].ReasonCode != miaospeed.ReasonConflict {
			t.Fatalf("slot 4 conflict must not be usable: %+v", rep.Slots[4])
		}

		// Verify null JSON serialization for empty effective aggregates!
		b, err := json.Marshal(rep.EffectiveMetrics)
		if err != nil {
			t.Fatalf("marshal effective metrics: %v", err)
		}
		s := string(b)
		if !strings.Contains(s, `"mean_ms":null`) || !strings.Contains(s, `"mean_bps":null`) {
			t.Fatalf("expected JSON null for empty effective means, got: %s", s)
		}
	})

	t.Run("legal 0% packet loss, 0.0 SD, and script not-unlocked are valid", func(t *testing.T) {
		dLoss := miaospeed.DecodeMatrix(miaospeed.MatrixResponse{Type: miaospeed.MatrixPacketLoss, Payload: `{"Value":0}`})
		if dLoss.Quality != miaospeed.MatrixQualityValid {
			t.Fatalf("0%% packet loss must be valid, got %+v", dLoss)
		}
		dSD := miaospeed.DecodeMatrix(miaospeed.MatrixResponse{Type: miaospeed.MatrixSDRTT, Payload: `{"Value":0}`})
		if dSD.Quality != miaospeed.MatrixQualityValid {
			t.Fatalf("0.0 SD must be valid, got %+v", dSD)
		}
		dScript := miaospeed.DecodeMatrix(miaospeed.MatrixResponse{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"nf","Text":"不解锁","TimeElapsed":150}`})
		if dScript.Quality != miaospeed.MatrixQualityValid {
			t.Fatalf("script not-unlocked must be valid, got %+v", dScript)
		}
	})
}
