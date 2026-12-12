package task

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/gorilla/websocket"
)

func rttRecord(name string, rtt uint16, dur int64) miaospeed.SlaveEntrySlot {
	return miaospeed.SlaveEntrySlot{
		ProxyInfo:      miaospeed.ProxyInfo{Name: name, Type: "Trojan"},
		InvokeDuration: dur,
		Matrices: []miaospeed.MatrixResponse{
			{Type: miaospeed.MatrixRTTPing, Payload: mustJSON(map[string]any{"Value": rtt})},
		},
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestMergerQueuingDoesNotOccupySlot0OrCount(t *testing.T) {
	nodes := []miaospeed.RequestNode{
		{Name: "HK-0", Payload: "name: HK-0\n"},
		{Name: "HK-1", Payload: "name: HK-1\n"},
	}
	m := NewMerger("t1", "u1", nodes, nil)

	// API v2 zero-record queuing frame with Index=0 and Queuing=2.
	ev1 := m.ApplyFrame(miaospeed.ParsedFrame{
		Kind:    miaospeed.FrameQueuing,
		ID:      "r1",
		Queuing: 2,
	}, time.Now())
	if len(ev1) != 1 || ev1[0].Type != EventQueueUpdate || ev1[0].CompletedCount != 0 {
		t.Fatalf("unexpected queuing event: %+v", ev1)
	}

	// Real node 0 arrives later.
	rec0 := rttRecord("HK-0", 25, 80)
	rec1 := rttRecord("HK-1", 40, 95)
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ID: "r1", ProgressIndex: 0, Record: &rec0}, time.Now())
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ID: "r1", ProgressIndex: 1, Record: &rec1}, time.Now())
	m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, ID: "r1", FinalResults: []miaospeed.SlaveEntrySlot{rec0, rec1}}, time.Now())

	rep := m.Finalize(time.Now())
	if rep.Status != StatusSucceeded || rep.Stats.CompletedSlots != 2 || rep.Stats.QueuingFrames != 1 {
		t.Fatalf("unexpected report: status=%s stats=%+v", rep.Status, rep.Stats)
	}
	if !rep.FirstRealNodeReceived {
		t.Fatal("expected FirstRealNodeReceived=true")
	}
	if *rep.Slots[0].Matrices[0].Uint16Value != 25 || *rep.Slots[1].Matrices[0].Uint16Value != 40 {
		t.Fatalf("slot values mismatch: %+v", rep.Slots)
	}
}

func TestMergerSameNameNodesDuplicatesConflictsAndOutOfBounds(t *testing.T) {
	nodes := []miaospeed.RequestNode{
		{Name: "香港", Payload: "name: 香港\nserver: 192.0.2.1\n"},
		{Name: "香港", Payload: "name: 香港\nserver: 192.0.2.2\n"},
		{Name: "香港", Payload: "name: 香港\nserver: 192.0.2.3\n"},
	}

	t.Run("same-name nodes out of order with duplicates stay separate and not double-counted", func(t *testing.T) {
		m := NewMerger("t-same", "u1", nodes, nil)
		r0 := rttRecord("香港", 11, 50)
		r1 := rttRecord("香港", 22, 60)
		r2 := rttRecord("香港", 33, 70)

		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 2, Record: &r2}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &r0}, time.Now())
		// Duplicate frame for slot 0!
		dupEvs := m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &r0}, time.Now())
		if len(dupEvs) != 1 || dupEvs[0].Type != EventSlotDuplicate {
			t.Fatalf("expected EventSlotDuplicate, got %+v", dupEvs)
		}
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &r1}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{r2, r0, r1}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Status != StatusSucceeded || rep.Stats.CompletedSlots != 3 || rep.Stats.DuplicateFrames != 1 {
			t.Fatalf("unexpected report: status=%s stats=%+v", rep.Status, rep.Stats)
		}
		if len(rep.Slots) != 3 {
			t.Fatalf("expected 3 slots, got %d", len(rep.Slots))
		}
		if *rep.Slots[0].Matrices[0].Uint16Value != 11 || *rep.Slots[1].Matrices[0].Uint16Value != 22 || *rep.Slots[2].Matrices[0].Uint16Value != 33 {
			t.Fatalf("same-name nodes merged or misordered: %+v", rep.Slots)
		}
		if rep.Slots[0].DuplicateCount != 1 {
			t.Fatalf("slot 0 DuplicateCount = %d, want 1", rep.Slots[0].DuplicateCount)
		}
	})

	t.Run("conflicting record on same slot flags conflict and keeps original", func(t *testing.T) {
		m := NewMerger("t-conf", "u1", nodes[:2], nil)
		r0a := rttRecord("香港", 15, 50)
		r0b := rttRecord("香港", 99, 120)
		r1 := rttRecord("香港", 25, 60)

		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &r0a}, time.Now())
		confEvs := m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &r0b}, time.Now())
		if len(confEvs) != 1 || confEvs[0].Type != EventSlotConflict {
			t.Fatalf("expected EventSlotConflict, got %+v", confEvs)
		}
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &r1}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{r0a, r1}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Status != StatusPartial || rep.Stats.ConflictSlots != 1 || rep.Stats.CompletedSlots != 1 {
			t.Fatalf("unexpected conflict report: status=%s stats=%+v", rep.Status, rep.Stats)
		}
		if rep.Slots[0].Status != SlotConflict || *rep.Slots[0].Matrices[0].Uint16Value != 15 || len(rep.Slots[0].ConflictRecords) != 1 {
			t.Fatalf("slot 0 should retain original record and conflict list: %+v", rep.Slots[0])
		}
	})

	t.Run("out-of-bounds progress indices are rejected", func(t *testing.T) {
		m := NewMerger("t-oob", "u1", nodes[:1], nil)
		r0 := rttRecord("香港", 20, 40)
		oobEv1 := m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: -1, Record: &r0}, time.Now())
		oobEv2 := m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 5, Record: &r0}, time.Now())
		if oobEv1[0].Type != EventOutOfBounds || oobEv2[0].Type != EventOutOfBounds {
			t.Fatalf("expected EventOutOfBounds, got %+v / %+v", oobEv1, oobEv2)
		}
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &r0}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{r0}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Status != StatusPartial || rep.Stats.OutOfBoundsFrames != 2 {
			t.Fatalf("expected partial with 2 OOB frames, got status=%s stats=%+v", rep.Status, rep.Stats)
		}
	})
}

func TestMergerFinalResultOutOfOrderReconciliation(t *testing.T) {
	t.Run("docs example: 2 same-name nodes, only progress 1 received, final=[rec1,rec0] never duplicates rec1", func(t *testing.T) {
		nodes := []miaospeed.RequestNode{
			{Name: "同名节点", Payload: "name: 同名节点\n"},
			{Name: "同名节点", Payload: "name: 同名节点\n"},
		}
		rec1 := rttRecord("同名节点", 20, 50)
		rec0 := rttRecord("同名节点", 88, 120)

		// Default: strict 1-to-1 residual proof reconciles Slot 0 with rec0 (NEVER rec1!).
		m := NewMerger("t-ex4", "u1", nodes, nil)
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{rec1, rec0}}, time.Now())
		rep := m.Finalize(time.Now())
		if rep.Status != StatusSucceeded || rep.Stats.FinalReconciledSlots != 1 {
			t.Fatalf("expected strict single-residual reconciliation, got status=%s stats=%+v", rep.Status, rep.Stats)
		}
		if rep.Slots[0].Source != SlotSourceFinalReconciled || *rep.Slots[0].Matrices[0].Uint16Value != 88 {
			t.Fatalf("slot 0 must receive rec0 (88ms), NEVER rec1 (20ms): %+v", rep.Slots[0])
		}
		if *rep.Slots[1].Matrices[0].Uint16Value != 20 {
			t.Fatalf("slot 1 must remain rec1 (20ms): %+v", rep.Slots[1])
		}

		// With residual backfill disabled: Slot 0 stays explicitly missing and task is partial.
		mStrict := NewMerger("t-ex4-strict", "u1", nodes, &MergerOptions{AllowSingleResidualBackfill: false})
		mStrict.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, time.Now())
		mStrict.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{rec1, rec0}}, time.Now())
		repStrict := mStrict.Finalize(time.Now())
		if repStrict.Status != StatusPartial || repStrict.Slots[0].Status != SlotMissing || repStrict.Stats.UnmatchedFinalRecords != 1 {
			t.Fatalf("expected partial with missing slot 0 and 1 unmatched, got status=%s slot0=%s stats=%+v", repStrict.Status, repStrict.Slots[0].Status, repStrict.Stats)
		}
	})

	t.Run("3 same-name nodes with 2 missing progresses refuses positional or name-based backfill", func(t *testing.T) {
		nodes := []miaospeed.RequestNode{
			{Name: "同名", Payload: "name: 同名\n"},
			{Name: "同名", Payload: "name: 同名\n"},
			{Name: "同名", Payload: "name: 同名\n"},
		}
		rec0 := rttRecord("同名", 10, 40)
		rec1 := rttRecord("同名", 20, 50)
		rec2 := rttRecord("同名", 30, 60)

		m := NewMerger("t-3ambig", "u1", nodes, nil)
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &rec1}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{rec1, rec2, rec0}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Status != StatusPartial || rep.Stats.MissingSlots != 2 || rep.Stats.UnmatchedFinalRecords != 2 {
			t.Fatalf("expected partial with 2 missing and 2 unmatched, got status=%s stats=%+v", rep.Status, rep.Stats)
		}
		if rep.Slots[0].Status != SlotMissing || rep.Slots[1].Status != SlotCompleted || rep.Slots[2].Status != SlotMissing {
			t.Fatalf("unexpected slot statuses: %s, %s, %s", rep.Slots[0].Status, rep.Slots[1].Status, rep.Slots[2].Status)
		}
	})

	t.Run("2 distinct-name nodes with both progress frames dropped refuses name-based guessing", func(t *testing.T) {
		nodes := []miaospeed.RequestNode{
			{Name: "Alpha", Payload: "name: Alpha\n"},
			{Name: "Beta", Payload: "name: Beta\n"},
		}
		recA := rttRecord("Alpha", 15, 40)
		recB := rttRecord("Beta", 35, 70)

		m := NewMerger("t-distinct-drop", "u1", nodes, nil)
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{recB, recA}}, time.Now())
		rep := m.Finalize(time.Now())
		if rep.Status != StatusFailed || rep.Stats.MissingSlots != 2 || rep.Stats.UnmatchedFinalRecords != 2 {
			t.Fatalf("expected failed with 2 missing and 2 unmatched, got status=%s stats=%+v", rep.Status, rep.Stats)
		}
	})
}

func TestMergerDisconnectMissingFinalBackendErrorAndNodeFailures(t *testing.T) {
	nodes := []miaospeed.RequestNode{
		{Name: "N0", Payload: "name: N0\n"},
		{Name: "N1", Payload: "name: N1\n"},
	}

	t.Run("all slots received via Progress but final frame missing retains data and flags FinalFrameMissing", func(t *testing.T) {
		m := NewMerger("t-nofinal", "u1", nodes, nil)
		r0 := rttRecord("N0", 20, 40)
		r1 := rttRecord("N1", 30, 50)
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &r0}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &r1}, time.Now())
		m.SetTransportError("unexpected EOF")

		rep := m.Finalize(time.Now())
		if rep.Status != StatusSucceeded || !rep.FinalFrameMissing || rep.FinalFrameReceived {
			t.Fatalf("expected succeeded with FinalFrameMissing=true, got status=%s missing=%v received=%v", rep.Status, rep.FinalFrameMissing, rep.FinalFrameReceived)
		}
		if rep.Stats.CompletedSlots != 2 || rep.TransportError != "unexpected EOF" {
			t.Fatalf("expected retained slots and transport error, got stats=%+v err=%q", rep.Stats, rep.TransportError)
		}
	})

	t.Run("backend Error is never swallowed even if all slots already completed", func(t *testing.T) {
		m := NewMerger("t-err", "u1", nodes[:1], nil)
		r0 := rttRecord("N0", 20, 40)
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &r0}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameError, Error: "backend internal error"}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Status != StatusPartial || rep.BackendError != "backend internal error" {
			t.Fatalf("server Error was swallowed: status=%s err=%q", rep.Status, rep.BackendError)
		}
	})

	t.Run("node init failure (-1) is SlotNodeFailed while script not-unlocked is valid SlotCompleted", func(t *testing.T) {
		m := NewMerger("t-nodefail", "u1", nodes, nil)
		notUnlocked := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "N0", Type: "Trojan"},
			InvokeDuration: 210,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixScriptTest, Payload: `{"Key":"nf","Text":"不解锁","TimeElapsed":200}`},
			},
		}
		initFail := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{},
			InvokeDuration: -1,
			Matrices:       []miaospeed.MatrixResponse{},
		}
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &notUnlocked}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &initFail}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{notUnlocked, initFail}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Slots[0].Status != SlotCompleted || rep.Slots[1].Status != SlotNodeFailed || rep.Slots[1].NodeFailureReason != "backend_init_failed" {
			t.Fatalf("unexpected slot statuses: %+v", rep.Slots)
		}
		if rep.Status != StatusPartial {
			t.Fatalf("expected partial status when 1 slot completed and 1 init-failed, got %s", rep.Status)
		}
	})
}

func TestExecutorIntegrationDownloadSpeedDisconnectAndCancel(t *testing.T) {
	const token = "exec-secret-token"
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	t.Run("queued cancel makes zero connections", func(t *testing.T) {
		var dialCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dialCount.Add(1)
			http.Error(w, "should not be dialed", http.StatusInternalServerError)
		}))
		defer srv.Close()

		client, err := miaospeed.NewClient(miaospeed.EndpointConfig{
			Address: "ws" + strings.TrimPrefix(srv.URL, "http"),
			Token:   token,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		exec := NewExecutor(MiaospeedClientAdapter{Client: client})
		rep := exec.Execute(ctx, ExecuteInput{
			TaskID: "queued-cancel",
			Token:  token,
			Request: miaospeed.Request{
				Basics:  miaospeed.RequestBasics{Invoker: "1"},
				Options: miaospeed.RequestOptions{Matrices: []miaospeed.MatrixEntry{{Type: miaospeed.MatrixRTTPing}}},
				Configs: miaospeed.RequestConfigs{ApiVersion: miaospeed.APIV2},
				Nodes:   []miaospeed.RequestNode{{Name: "n1", Payload: "name: n1\n"}},
			},
		})
		if dialCount.Load() != 0 {
			t.Fatalf("dialCount = %d, want 0 for queued cancel", dialCount.Load())
		}
		if rep.Status != StatusCancelled || rep.RemoteCancelConfirmed {
			t.Fatalf("unexpected report: status=%s remoteConfirmed=%v", rep.Status, rep.RemoteCancelConfirmed)
		}
	})

	t.Run("download speed end-to-end retains B/s and full per-second samples plus IP redaction", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			_, _, err = conn.ReadMessage()
			if err != nil {
				return
			}

			samples := make([]uint64, 25)
			for i := range samples {
				samples[i] = uint64((i + 1) * 100000)
			}
			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "SpeedNode", Address: "198.51.100.7", Type: "Trojan"},
				InvokeDuration: 3200,
				Matrices: []miaospeed.MatrixResponse{
					{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":18}`},
					{Type: miaospeed.MatrixAverageSpeed, Payload: `{"Value":1300000}`},
					{Type: miaospeed.MatrixMaxSpeed, Payload: `{"Value":2500000}`},
					{Type: miaospeed.MatrixPerSecondSpeed, Payload: mustJSON(map[string]any{"Max": 2500000, "Average": 1300000, "Speeds": samples})},
					{Type: miaospeed.MatrixOutboundGeoIP, Payload: `{"IPv4Stack":[{"ip":"203.0.113.9","country_code":"SG"}]}`},
				},
			}
			_ = conn.WriteJSON(map[string]any{
				"ID":               "remote-spd-1",
				"MiaoSpeedVersion": "4.8.0-mock",
				"Progress":         map[string]any{"Index": 0, "Queuing": 0, "Record": slot},
			})
			_ = conn.WriteJSON(map[string]any{
				"ID":               "remote-spd-1",
				"MiaoSpeedVersion": "4.8.0-mock",
				"Result":           map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}},
			})
		}))
		defer srv.Close()

		client, err := miaospeed.NewClient(miaospeed.EndpointConfig{
			Address: "ws" + strings.TrimPrefix(srv.URL, "http"),
			Token:   token,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		exec := NewExecutor(MiaospeedClientAdapter{Client: client})
		rep := exec.Execute(context.Background(), ExecuteInput{
			TaskID:      "spd-task",
			BackendID:   "mock-1",
			BackendName: "Mock",
			Token:       token,
			RedactIPs:   true,
			Request: miaospeed.Request{
				Basics: miaospeed.RequestBasics{Invoker: "1"},
				Options: miaospeed.RequestOptions{
					Matrices: []miaospeed.MatrixEntry{
						{Type: miaospeed.MatrixRTTPing},
						{Type: miaospeed.MatrixAverageSpeed},
						{Type: miaospeed.MatrixMaxSpeed},
						{Type: miaospeed.MatrixPerSecondSpeed},
						{Type: miaospeed.MatrixOutboundGeoIP},
					},
				},
				Configs: miaospeed.RequestConfigs{
					DownloadDuration:  3,
					DownloadThreading: 1,
					PingAverageOver:   1,
					TaskRetry:         1,
					TaskTimeout:       3000,
					ApiVersion:        miaospeed.APIV2,
				},
				Nodes: []miaospeed.RequestNode{{Name: "SpeedNode", Payload: "name: SpeedNode\ntype: trojan\n"}},
			},
		})
		if rep.Status != StatusSucceeded || len(rep.Slots) != 1 {
			t.Fatalf("unexpected speed report: status=%s err=%s", rep.Status, rep.TransportError)
		}
		s := rep.Slots[0]
		if s.Matrices[1].Unit != "B/s" || *s.Matrices[1].Uint64Value != 1300000 {
			t.Fatalf("average speed unit/value mismatch: %+v", s.Matrices[1])
		}
		if len(s.Matrices[3].PerSecondSpeed.Speeds) != 25 {
			t.Fatalf("expected 25 per-second samples, got %d", len(s.Matrices[3].PerSecondSpeed.Speeds))
		}
		if s.ObservedProxy.Address != "198.51.*.*" || s.Matrices[4].GeoIP.IPv4Stack[0].IP != "203.0.*.*" {
			t.Fatalf("expected redacted IPs, got proxy=%q geo=%+v", s.ObservedProxy.Address, s.Matrices[4].GeoIP.IPv4Stack[0])
		}
	})

	t.Run("mid-stream cancel retains completed slot, closes WS, never resubmits", func(t *testing.T) {
		var dialCount atomic.Int32
		serverClosed := make(chan struct{})
		var closeOnce sync.Once
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dialCount.Add(1)
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer func() {
				_ = conn.Close()
				closeOnce.Do(func() { close(serverClosed) })
			}()
			_, _, err = conn.ReadMessage()
			if err != nil {
				return
			}
			slot0 := rttRecord("Node-0", 19, 45)
			_ = conn.WriteJSON(map[string]any{
				"ID":       "remote-cancel-1",
				"Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot0},
			})
			// Block until client disconnects.
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		}))
		defer srv.Close()

		client, err := miaospeed.NewClient(miaospeed.EndpointConfig{
			Address:     "ws" + strings.TrimPrefix(srv.URL, "http"),
			Token:       token,
			IdleTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		exec := NewExecutor(MiaospeedClientAdapter{Client: client})
		rep := exec.Execute(ctx, ExecuteInput{
			TaskID: "mid-cancel",
			Token:  token,
			OnEvent: func(ev Event) {
				if ev.Type == EventSlotCompleted {
					cancel()
				}
			},
			Request: miaospeed.Request{
				Basics:  miaospeed.RequestBasics{Invoker: "1"},
				Options: miaospeed.RequestOptions{Matrices: []miaospeed.MatrixEntry{{Type: miaospeed.MatrixRTTPing}}},
				Configs: miaospeed.RequestConfigs{ApiVersion: miaospeed.APIV2},
				Nodes: []miaospeed.RequestNode{
					{Name: "Node-0", Payload: "name: Node-0\n"},
					{Name: "Node-1", Payload: "name: Node-1\n"},
				},
			},
		})
		if dialCount.Load() != 1 {
			t.Fatalf("expected exactly 1 dial (no auto-retry), got %d", dialCount.Load())
		}
		if rep.Status != StatusCancelled || rep.RemoteCancelConfirmed {
			t.Fatalf("expected cancelled with RemoteCancelConfirmed=false, got status=%s confirmed=%v", rep.Status, rep.RemoteCancelConfirmed)
		}
		if rep.Slots[0].Status != SlotCompleted || rep.Slots[1].Status != SlotMissing {
			t.Fatalf("expected slot 0 retained and slot 1 missing, got %s / %s", rep.Slots[0].Status, rep.Slots[1].Status)
		}
		select {
		case <-serverClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("server did not observe connection close on cancel")
		}
	})
}

func TestMergerBidirectionalFinalFrameCompleteness(t *testing.T) {
	nodes := []miaospeed.RequestNode{
		{Name: "Node-A", Payload: "name: Node-A\n"},
		{Name: "Node-B", Payload: "name: Node-B\n"},
	}
	recA := rttRecord("Node-A", 20, 40)
	recB := rttRecord("Node-B", 35, 60)
	recX := rttRecord("Node-B", 99, 150)

	t.Run("final Result missing one record [A] marks partial and FinalFrameIncomplete while retaining A and B", func(t *testing.T) {
		m := NewMerger("t-short", "u1", nodes, nil)
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &recA}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &recB}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{recA}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Status != StatusPartial {
			t.Fatalf("Status = %s, want partial", rep.Status)
		}
		if !rep.FinalFrameReceived || rep.FinalFrameMissing || !rep.FinalFrameIncomplete {
			t.Fatalf("flags mismatch: received=%v missing=%v incomplete=%v", rep.FinalFrameReceived, rep.FinalFrameMissing, rep.FinalFrameIncomplete)
		}
		if rep.Stats.CompletedSlots != 2 || rep.Stats.MissingSlots != 0 || rep.Stats.FinalResultRecords != 1 || rep.Stats.MissingFinalRecords != 1 || rep.Stats.UnmatchedFinalRecords != 0 {
			t.Fatalf("unexpected stats: %+v", rep.Stats)
		}
	})

	t.Run("final Result empty [] marks partial with MissingFinalRecords=2 while retaining A and B", func(t *testing.T) {
		m := NewMerger("t-empty-final", "u1", nodes, nil)
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &recA}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &recB}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Status != StatusPartial || !rep.FinalFrameIncomplete || rep.FinalFrameMissing {
			t.Fatalf("unexpected report: status=%s incomplete=%v missing=%v", rep.Status, rep.FinalFrameIncomplete, rep.FinalFrameMissing)
		}
		if rep.Stats.CompletedSlots != 2 || rep.Stats.MissingFinalRecords != 2 {
			t.Fatalf("unexpected stats: %+v", rep.Stats)
		}
	})

	t.Run("final Result mismatched content [A, X] reports both MissingFinalRecords=1 and UnmatchedFinalRecords=1", func(t *testing.T) {
		m := NewMerger("t-mismatch-final", "u1", nodes, nil)
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 0, Record: &recA}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameNodeProgress, ProgressIndex: 1, Record: &recB}, time.Now())
		m.ApplyFrame(miaospeed.ParsedFrame{Kind: miaospeed.FrameResult, FinalResults: []miaospeed.SlaveEntrySlot{recA, recX}}, time.Now())

		rep := m.Finalize(time.Now())
		if rep.Status != StatusPartial || !rep.FinalFrameIncomplete {
			t.Fatalf("expected partial+incomplete, got status=%s incomplete=%v", rep.Status, rep.FinalFrameIncomplete)
		}
		if rep.Stats.MissingFinalRecords != 1 || rep.Stats.UnmatchedFinalRecords != 1 {
			t.Fatalf("expected missing=1 unmatched=1, got %+v", rep.Stats)
		}
	})
}

func TestExecutorEmitsPreflightWarningsBeforeDialAndSanitizesAuditURLs(t *testing.T) {
	const token = "tok"
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var sequence []string
	var seqMu sync.Mutex
	addStep := func(s string) {
		seqMu.Lock()
		sequence = append(sequence, s)
		seqMu.Unlock()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addStep("server_dialed")
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _, err = conn.ReadMessage()
		if err != nil {
			return
		}
		slot := rttRecord("N0", 20, 40)
		_ = conn.WriteJSON(map[string]any{"ID": "r1", "Progress": map[string]any{"Index": 0, "Record": slot}})
		_ = conn.WriteJSON(map[string]any{"ID": "r1", "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}}})
	}))
	defer srv.Close()

	client, err := miaospeed.NewClient(miaospeed.EndpointConfig{
		Address: "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws?token=WS_QUERY_SECRET",
		Token:   token,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	exec := NewExecutor(MiaospeedClientAdapter{Client: client})
	rep := exec.Execute(context.Background(), ExecuteInput{
		TaskID: "warn-order",
		Token:  token,
		OnEvent: func(ev Event) {
			if ev.Type == EventPreflightWarning || ev.Type == EventStarted {
				addStep(string(ev.Type))
			}
		},
		Request: miaospeed.Request{
			Basics:  miaospeed.RequestBasics{Invoker: "1"},
			Options: miaospeed.RequestOptions{Matrices: []miaospeed.MatrixEntry{{Type: miaospeed.MatrixAverageSpeed}}},
			Configs: miaospeed.RequestConfigs{
				DownloadURL:       "https://cdn.example.invalid/test.bin?sig=DL_SECRET_VAL#frag",
				PingAddress:       "http://ping.example.invalid/204?key=PING_SECRET_VAL",
				DownloadDuration:  45, // triggers Check() warning
				DownloadThreading: 1,
				ApiVersion:        miaospeed.APIV2,
			},
			Nodes: []miaospeed.RequestNode{{Name: "N0", Payload: "name: N0\n"}},
		},
	})

	if rep.Status != StatusSucceeded {
		t.Fatalf("unexpected status: %s err=%s", rep.Status, rep.TransportError)
	}
	if len(sequence) < 3 || sequence[0] != "preflight_warning" || sequence[1] != "started" || sequence[2] != "server_dialed" {
		t.Fatalf("preflight warning must occur BEFORE started & server dial, got sequence=%v", sequence)
	}
	if rep.ConfigAudit.DownloadURL != "https://cdn.example.invalid/test.bin" {
		t.Fatalf("ConfigAudit.DownloadURL leaked query/fragment: %q", rep.ConfigAudit.DownloadURL)
	}
	if rep.ConfigAudit.PingAddress != "http://ping.example.invalid/204" {
		t.Fatalf("ConfigAudit.PingAddress leaked query: %q", rep.ConfigAudit.PingAddress)
	}
	if strings.Contains(rep.Endpoint, "WS_QUERY_SECRET") {
		t.Fatalf("Report.Endpoint leaked query secret: %q", rep.Endpoint)
	}
}
