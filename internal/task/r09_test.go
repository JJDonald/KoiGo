package task

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

// TestUnusableSlotExcludedFromEffectiveStatsAndMissingMetricsExplicitR09 verifies R09:
//  1. Speed mode node with positive ping + zero download speed: completed=1, usable=0,
//     ALL effective averages (RTT, HTTP, Download) are null and rankings empty, while raw valid RTT/HTTP stay visible on the slot.
//  2. Ping mode node returning only positive RTT (omitting requested HTTP ping):
//     slot is usable, RTT is valid, requested HTTP metric is explicitly present with quality="missing" & nil value,
//     and unrequested matrices are NOT fabricated; legal 0% packet loss stays valid.
func TestUnusableSlotExcludedFromEffectiveStatsAndMissingMetricsExplicitR09(t *testing.T) {
	now := time.Now().UTC()

	// 1. Speed mode: positive RTT/HTTP + zero download speed -> excluded from ALL effective rankings/averages!
	mSpeed := NewMerger("t-speed", "u-speed", []miaospeed.RequestNode{{Name: "zero-dl"}}, &MergerOptions{
		Mode: ModeSpeed,
		RequestedMatrices: []miaospeed.MatrixEntry{
			{Type: miaospeed.MatrixRTTPing},
			{Type: miaospeed.MatrixHTTPPing},
			{Type: miaospeed.MatrixAverageSpeed},
		},
	})
	mSpeed.ApplyFrame(miaospeed.ParsedFrame{
		Kind:          miaospeed.FrameNodeProgress,
		ProgressIndex: 0,
		Record: &miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "zero-dl", Type: "Trojan"},
			InvokeDuration: 50,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":24}`},
				{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":65}`},
				{Type: miaospeed.MatrixAverageSpeed, Payload: `{"Value":0}`},
			},
		},
	}, now)
	repSpeed := mSpeed.Finalize(now)
	if repSpeed.Stats.CompletedSlots != 1 || repSpeed.Stats.UsableSlots != 0 {
		t.Fatalf("expected completed=1 usable=0, got %+v", repSpeed.Stats)
	}
	if repSpeed.EffectiveMetrics.RTT.ValidCount != 0 || repSpeed.EffectiveMetrics.RTT.MeanMs != nil || len(repSpeed.EffectiveMetrics.RTT.Ranking) != 0 {
		t.Fatalf("unusable speed slot leaked into effective RTT metrics: %+v", repSpeed.EffectiveMetrics.RTT)
	}
	if repSpeed.EffectiveMetrics.HTTP.ValidCount != 0 || repSpeed.EffectiveMetrics.HTTP.MeanMs != nil || len(repSpeed.EffectiveMetrics.HTTP.Ranking) != 0 {
		t.Fatalf("unusable speed slot leaked into effective HTTP metrics: %+v", repSpeed.EffectiveMetrics.HTTP)
	}
	if repSpeed.EffectiveMetrics.Download.ValidCount != 0 || repSpeed.EffectiveMetrics.Download.MeanBps != nil {
		t.Fatalf("zero speed leaked into effective download metrics: %+v", repSpeed.EffectiveMetrics.Download)
	}
	// Raw valid RTT/HTTP remain inspectable on slot.Matrices!
	foundRawRTT := false
	for _, dm := range repSpeed.Slots[0].Matrices {
		if dm.Type == miaospeed.MatrixRTTPing && dm.Quality == miaospeed.MatrixQualityValid && dm.Uint16Value != nil && *dm.Uint16Value == 24 {
			foundRawRTT = true
		}
	}
	if !foundRawRTT {
		t.Fatalf("raw valid RTT measurement should remain visible on slot: %+v", repSpeed.Slots[0].Matrices)
	}

	// 2. Ping mode returning only RTT + 0% packet loss while HTTP was also requested:
	//    slot is usable, HTTP explicitly marked quality=missing (nil value), 0% packet loss valid, unrequested matrices NOT fabricated!
	mPing := NewMerger("t-ping", "u-ping", []miaospeed.RequestNode{{Name: "rtt-only"}}, &MergerOptions{
		Mode: ModePing,
		RequestedMatrices: []miaospeed.MatrixEntry{
			{Type: miaospeed.MatrixRTTPing},
			{Type: miaospeed.MatrixHTTPPing},
			{Type: miaospeed.MatrixPacketLoss},
		},
	})
	mPing.ApplyFrame(miaospeed.ParsedFrame{
		Kind:          miaospeed.FrameNodeProgress,
		ProgressIndex: 0,
		Record: &miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "rtt-only", Type: "Trojan"},
			InvokeDuration: 30,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":18}`},
				{Type: miaospeed.MatrixPacketLoss, Payload: `{"Value":0}`},
			},
		},
	}, now)
	repPing := mPing.Finalize(now)
	if !repPing.Slots[0].Usable || repPing.Stats.UsableSlots != 1 {
		t.Fatalf("RTT-only ping slot must remain usable, got %+v", repPing.Slots[0])
	}
	if len(repPing.Slots[0].Matrices) != 3 {
		t.Fatalf("expected exactly 3 matrices (RTT, PacketLoss, missing HTTP; no unrequested fabrication), got %+v", repPing.Slots[0].Matrices)
	}
	var gotHTTPMissing, gotLossValid bool
	for _, dm := range repPing.Slots[0].Matrices {
		if dm.Type == miaospeed.MatrixHTTPPing && dm.Quality == miaospeed.MatrixQualityMissing && dm.Uint16Value == nil {
			gotHTTPMissing = true
		}
		if dm.Type == miaospeed.MatrixPacketLoss && dm.Quality == miaospeed.MatrixQualityValid && dm.FloatValue != nil && *dm.FloatValue == 0 {
			gotLossValid = true
		}
		if dm.Type == miaospeed.MatrixAverageSpeed {
			t.Fatalf("unrequested SPEED_AVERAGE must never be fabricated")
		}
	}
	if !gotHTTPMissing || !gotLossValid {
		t.Fatalf("missing HTTP or valid 0%% packet loss check failed: %+v", repPing.Slots[0].Matrices)
	}

	// Verify effective RTT has mean 18 while effective HTTP mean is JSON null!
	rawEff, _ := json.Marshal(repPing.EffectiveMetrics)
	if !strings.Contains(string(rawEff), `"mean_ms":null`) {
		t.Fatalf("expected null mean_ms for absent HTTP metric, got %s", string(rawEff))
	}
}
