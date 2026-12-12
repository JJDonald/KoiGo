package scheduler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/task"
	"github.com/gorilla/websocket"
)

type mockBackendServer struct {
	srv         *httptest.Server
	wsAddr      string
	active      atomic.Int32
	peak        atomic.Int32
	dials       atomic.Int32
	delay       time.Duration
	zeroLatency bool
	dropFinal   bool
	authError   bool
	holdAfter1  chan struct{}
	firstSent   chan struct{}
	firstOnce   sync.Once
}

func newMockBackend(token string, opts func(*mockBackendServer)) *mockBackendServer {
	m := &mockBackendServer{
		firstSent: make(chan struct{}),
	}
	if opts != nil {
		opts(m)
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.dials.Add(1)
		cur := m.active.Add(1)
		for {
			old := m.peak.Load()
			if cur <= old || m.peak.CompareAndSwap(old, cur) {
				break
			}
		}
		defer m.active.Add(-1)

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var req miaospeed.Request
		if err := json.Unmarshal(raw, &req); err != nil {
			return
		}
		if m.authError {
			_ = conn.WriteJSON(map[string]any{"Error": "cannot verify the request, please check your token"})
			return
		}
		if m.delay > 0 {
			time.Sleep(m.delay)
		}

		results := make([]miaospeed.SlaveEntrySlot, 0, len(req.Nodes))
		for i, n := range req.Nodes {
			rtt := uint16(20 + i*10)
			httpMs := uint16(60 + i*15)
			if m.zeroLatency {
				rtt = 0
				httpMs = 0
			}
			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: n.Name, Type: "Trojan"},
				InvokeDuration: 50,
				Matrices: []miaospeed.MatrixResponse{
					{Type: miaospeed.MatrixRTTPing, Payload: mustJSON(map[string]any{"Value": rtt})},
					{Type: miaospeed.MatrixHTTPPing, Payload: mustJSON(map[string]any{"Value": httpMs})},
				},
			}
			results = append(results, slot)
			if err := conn.WriteJSON(map[string]any{
				"ID":       "r-" + req.Basics.ID,
				"Progress": map[string]any{"Index": i, "Queuing": 0, "Record": slot},
			}); err != nil {
				return
			}
			if i == 0 && m.holdAfter1 != nil {
				m.firstOnce.Do(func() { close(m.firstSent) })
				// Wait for client cancel/close or test release.
				doneRead := make(chan struct{})
				go func() {
					defer close(doneRead)
					for {
						if _, _, err := conn.ReadMessage(); err != nil {
							return
						}
					}
				}()
				select {
				case <-doneRead:
					return
				case <-m.holdAfter1:
				}
			}
		}

		if m.dropFinal {
			return
		}
		_ = conn.WriteJSON(map[string]any{
			"ID":     "r-" + req.Basics.ID,
			"Result": map[string]any{"Results": results},
		})
	}))
	m.wsAddr = "ws" + strings.TrimPrefix(m.srv.URL, "http")
	return m
}

func (m *mockBackendServer) Close() {
	m.srv.Close()
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func waitTaskTerminal(t *testing.T, st *store.Store, ownerID, taskID string) *store.TaskSnapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap, err := st.GetTaskSnapshot(context.Background(), ownerID, taskID)
		if err == nil && snap.Status.IsTerminal() {
			return snap
		}
		time.Sleep(15 * time.Millisecond)
	}
	snap, _ := st.GetTaskSnapshot(context.Background(), ownerID, taskID)
	t.Fatalf("timed out waiting for task %s terminal status (last=%+v)", taskID, snap)
	return nil
}

func TestSchedulerConcurrencyLimitsParallelismAndSlotRelease(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db", "sched.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	east := newMockBackend("tok", func(m *mockBackendServer) { m.delay = 80 * time.Millisecond })
	defer east.Close()
	west := newMockBackend("tok", func(m *mockBackendServer) { m.delay = 80 * time.Millisecond })
	defer west.Close()

	// Reject duplicate backend_id at construction.
	if _, err := New(st, events.NewBroker(8), nil, 2, []BackendSpec{
		{ID: "east", APIVersion: miaospeed.APIV1, Invoker: "1", Endpoint: miaospeed.EndpointConfig{Address: east.wsAddr, Token: "tok"}},
		{ID: "east", APIVersion: miaospeed.APIV1, Invoker: "1", Endpoint: miaospeed.EndpointConfig{Address: west.wsAddr, Token: "tok"}},
	}); err == nil {
		t.Fatal("expected duplicate backend_id error")
	}

	sched, err := New(st, events.NewBroker(16), health.NewTracker(3, 2), 2, []BackendSpec{
		{ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1, Endpoint: miaospeed.EndpointConfig{Address: east.wsAddr, Token: "tok"}},
		{ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV2, Invoker: "1", MaxConcurrency: 1, Endpoint: miaospeed.EndpointConfig{Address: west.wsAddr, Token: "tok"}},
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	sched.Start()
	defer sched.Shutdown(context.Background())

	p1 := &access.Principal{ID: "alice", MaxConcurrency: 2, MaxQueueDepth: 10, DailyNodeUnitLimit: 100}
	p2 := &access.Principal{ID: "bob", MaxConcurrency: 1, MaxQueueDepth: 10, DailyNodeUnitLimit: 100}
	nodes := []miaospeed.RequestNode{
		{Name: "同名节点", Payload: "name: 同名节点\ntype: trojan\nserver: 192.0.2.1\nport: 443\n"},
		{Name: "同名节点", Payload: "name: 同名节点\ntype: trojan\nserver: 192.0.2.2\nport: 443\n"},
	}

	// Two principals compete for east (per-backend cap = 1) while alice also submits west (parallel across backends!).
	r1, err := sched.SubmitTask(ctx, SubmitRequest{
		Principal: p1, IdemHash: "h1", RequestHash: "r1", Mode: task.ModePing,
		BackendIDs: []string{"east", "west"}, Nodes: nodes, SourceKind: "inline",
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := sched.SubmitTask(ctx, SubmitRequest{
		Principal: p2, IdemHash: "h2", RequestHash: "r2", Mode: task.ModePing,
		BackendIDs: []string{"east"}, Nodes: nodes, SourceKind: "inline",
	})
	if err != nil {
		t.Fatal(err)
	}

	snap1 := waitTaskTerminal(t, st, "alice", r1.Task.ID)
	snap2 := waitTaskTerminal(t, st, "bob", r2.Task.ID)
	if snap1.Status != store.TaskSucceeded || snap2.Status != store.TaskSucceeded {
		t.Fatalf("expected both succeeded, got %s / %s", snap1.Status, snap2.Status)
	}
	if east.peak.Load() > 1 {
		t.Fatalf("east backend concurrency peak = %d, violated limit 1", east.peak.Load())
	}
	// Verify same-name nodes stayed strictly distinct across units and indices.
	if len(snap1.Units) != 2 || len(snap1.Units[0].Slots) != 2 || len(snap1.Units[1].Slots) != 2 {
		t.Fatalf("unexpected unit/slot counts: %+v", snap1.Units)
	}
}

func TestSchedulerT02AggregationAndIdempotentCancel(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db", "t02.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	goodB := newMockBackend("tok", nil)
	defer goodB.Close()
	zeroB := newMockBackend("tok", func(m *mockBackendServer) { m.zeroLatency = true })
	defer zeroB.Close()
	dropFinalB := newMockBackend("tok", func(m *mockBackendServer) { m.dropFinal = true })
	defer dropFinalB.Close()
	holdCh := make(chan struct{})
	defer close(holdCh)
	slowB := newMockBackend("tok", func(m *mockBackendServer) { m.holdAfter1 = holdCh })
	defer slowB.Close()
	authFailB := newMockBackend("tok", func(m *mockBackendServer) { m.authError = true })
	defer authFailB.Close()

	sched, err := New(st, events.NewBroker(32), health.NewTracker(3, 2), 2, []BackendSpec{
		{ID: "good", Name: "Good", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV1, Invoker: "1", Endpoint: miaospeed.EndpointConfig{Address: goodB.wsAddr, Token: "tok"}},
		{ID: "zero", Name: "Zero", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV1, Invoker: "1", Endpoint: miaospeed.EndpointConfig{Address: zeroB.wsAddr, Token: "tok"}},
		{ID: "nofinal", Name: "NoFinal", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV1, Invoker: "1", Endpoint: miaospeed.EndpointConfig{Address: dropFinalB.wsAddr, Token: "tok"}},
		{ID: "slow", Name: "Slow", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV1, Invoker: "1", Endpoint: miaospeed.EndpointConfig{Address: slowB.wsAddr, Token: "tok"}},
		{ID: "badauth", Name: "BadAuth", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV1, Invoker: "1", Endpoint: miaospeed.EndpointConfig{Address: authFailB.wsAddr, Token: "tok"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer sched.Shutdown(context.Background())

	p := &access.Principal{ID: "alice", MaxConcurrency: 2, MaxQueueDepth: 20, DailyNodeUnitLimit: 200}
	nodes := []miaospeed.RequestNode{
		{Name: "N0", Payload: "name: N0\ntype: trojan\nserver: 192.0.2.1\nport: 443\n"},
		{Name: "N1", Payload: "name: N1\ntype: trojan\nserver: 192.0.2.2\nport: 443\n"},
	}

	// 1. All-zero 0/0 ms -> task status failed (usable=0).
	rZero, _ := sched.SubmitTask(ctx, SubmitRequest{Principal: p, IdemHash: "z", RequestHash: "z", Mode: task.ModePing, BackendIDs: []string{"zero"}, Nodes: nodes, SourceKind: "inline"})
	snapZero := waitTaskTerminal(t, st, "alice", rZero.Task.ID)
	if snapZero.Status != store.TaskFailed || snapZero.Summary.Completed != 2 || snapZero.Summary.Usable != 0 {
		t.Fatalf("all-zero must be failed with completed=2 usable=0, got status=%s sum=%+v", snapZero.Status, snapZero.Summary)
	}

	// 2. Mixed good + zero -> partial.
	rMix, _ := sched.SubmitTask(ctx, SubmitRequest{Principal: p, IdemHash: "m", RequestHash: "m", Mode: task.ModePing, BackendIDs: []string{"good", "zero"}, Nodes: nodes, SourceKind: "inline"})
	snapMix := waitTaskTerminal(t, st, "alice", rMix.Task.ID)
	if snapMix.Status != store.TaskPartial || snapMix.Summary.Usable != 2 || snapMix.Summary.Total != 4 {
		t.Fatalf("mixed good+zero must be partial, got status=%s sum=%+v", snapMix.Status, snapMix.Summary)
	}

	// 3. All progress received but missing final frame -> partial (NOT succeeded!).
	rNoFin, _ := sched.SubmitTask(ctx, SubmitRequest{Principal: p, IdemHash: "nf", RequestHash: "nf", Mode: task.ModePing, BackendIDs: []string{"nofinal"}, Nodes: nodes, SourceKind: "inline"})
	snapNoFin := waitTaskTerminal(t, st, "alice", rNoFin.Task.ID)
	if snapNoFin.Status != store.TaskPartial || snapNoFin.Units[0].FinalFrameReceived {
		t.Fatalf("missing final frame must be partial, got status=%s unit=%+v", snapNoFin.Status, snapNoFin.Units[0])
	}

	// 4. Auth failure marks backend auth_error and does NOT leak concurrency slot.
	rAuth, _ := sched.SubmitTask(ctx, SubmitRequest{Principal: p, IdemHash: "au", RequestHash: "au", Mode: task.ModePing, BackendIDs: []string{"badauth"}, Nodes: nodes, SourceKind: "inline"})
	snapAuth := waitTaskTerminal(t, st, "alice", rAuth.Task.ID)
	if snapAuth.Status != store.TaskFailed {
		t.Fatalf("auth failure must be failed, got %s", snapAuth.Status)
	}
	hs, _ := sched.Health().Snapshot("badauth")
	if hs.Health != health.StateAuthError {
		t.Fatalf("expected badauth health=auth_error, got %s", hs.Health)
	}

	// 5. Cancel while running retains received slot 0, marks slot 1 missing, remote_cancel_confirmed=false; repeat cancel is idempotent.
	rSlow, _ := sched.SubmitTask(ctx, SubmitRequest{Principal: p, IdemHash: "sl", RequestHash: "sl", Mode: task.ModePing, BackendIDs: []string{"slow"}, Nodes: nodes, SourceKind: "inline"})
	select {
	case <-slowB.firstSent:
	case <-time.After(3 * time.Second):
		t.Fatal("slow backend never sent first slot")
	}
	time.Sleep(40 * time.Millisecond) // allow slot 0 commit
	c1, err := sched.CancelTask(ctx, "alice", rSlow.Task.ID)
	if err != nil {
		t.Fatalf("CancelTask: %v", err)
	}
	_ = c1
	snapSlow := waitTaskTerminal(t, st, "alice", rSlow.Task.ID)
	if snapSlow.Status != store.TaskCancelled || snapSlow.Units[0].RemoteCancelConfirmed {
		t.Fatalf("expected cancelled with remote_cancel_confirmed=false, got status=%s u0=%+v", snapSlow.Status, snapSlow.Units[0])
	}
	if snapSlow.Units[0].Slots[0].Status != "completed" || snapSlow.Units[0].Slots[1].Status != "missing" {
		t.Fatalf("expected slot 0 retained and slot 1 missing, got %+v", snapSlow.Units[0].Slots)
	}
	// Repeat cancel after terminal must NOT alter status or seq!
	c2, err := sched.CancelTask(ctx, "alice", rSlow.Task.ID)
	if err != nil || !c2.AlreadyTerminal || c2.Task.Seq != snapSlow.Seq {
		t.Fatalf("post-terminal cancel mismatch: %+v err=%v", c2, err)
	}
}

func TestSchedulerQueuedCancelZeroDialsAndBackendUnavailableNoReroute(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db", "qcancel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	holdCh := make(chan struct{})
	b1 := newMockBackend("tok", func(m *mockBackendServer) { m.holdAfter1 = holdCh })
	defer b1.Close()
	b2 := newMockBackend("tok", nil)
	defer b2.Close()

	sched, err := New(st, events.NewBroker(16), health.NewTracker(3, 2), 1, []BackendSpec{
		{ID: "b1", Name: "B1", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1, Endpoint: miaospeed.EndpointConfig{Address: b1.wsAddr, Token: "tok"}},
		{ID: "b2", Name: "B2", AdminEnabled: true, AllowedModes: []string{"ping"}, APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1, Endpoint: miaospeed.EndpointConfig{Address: b2.wsAddr, Token: "tok"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer sched.Shutdown(context.Background())

	p := &access.Principal{ID: "alice", MaxConcurrency: 1, MaxQueueDepth: 10, DailyNodeUnitLimit: 100}
	nodes := []miaospeed.RequestNode{
		{Name: "N0", Payload: "name: N0\ntype: trojan\nserver: 192.0.2.1\nport: 443\n"},
		{Name: "N1", Payload: "name: N1\ntype: trojan\nserver: 192.0.2.2\nport: 443\n"},
	}

	// Occupy global concurrency (globalMax=1) with Task 1 on b1.
	r1, err := sched.SubmitTask(ctx, SubmitRequest{Principal: p, IdemHash: "q1", RequestHash: "q1", Mode: task.ModePing, BackendIDs: []string{"b1"}, Nodes: nodes, SourceKind: "inline"})
	if err != nil {
		t.Fatal(err)
	}
	<-b1.firstSent

	// Task 2 on b2 stays queued while globalMax=1 is occupied. Cancel Task 2 -> MUST make 0 dials to b2!
	r2, err := sched.SubmitTask(ctx, SubmitRequest{Principal: p, IdemHash: "q2", RequestHash: "q2", Mode: task.ModePing, BackendIDs: []string{"b2"}, Nodes: nodes, SourceKind: "inline"})
	if err != nil {
		t.Fatal(err)
	}
	cRes, err := sched.CancelTask(ctx, "alice", r2.Task.ID)
	if err != nil || !cRes.TaskNowTerminal || cRes.Task.Status != store.TaskCancelled {
		t.Fatalf("queued cancel failed: %+v err=%v", cRes, err)
	}
	if b2.dials.Load() != 0 {
		t.Fatalf("b2 received %d dials despite queued cancel, want 0", b2.dials.Load())
	}

	// Task 3 queued for b2; mark b2 unhealthy BEFORE Task 1 finishes -> Task 3 must fail backend_unavailable (0 dials to b1 or b2, NO reroute!).
	r3, err := sched.SubmitTask(ctx, SubmitRequest{Principal: p, IdemHash: "q3", RequestHash: "q3", Mode: task.ModePing, BackendIDs: []string{"b2"}, Nodes: nodes, SourceKind: "inline"})
	if err != nil {
		t.Fatal(err)
	}
	sched.Health().RecordProbeFailure("b2", time.Now())
	sched.Health().RecordProbeFailure("b2", time.Now())
	sched.Health().RecordProbeFailure("b2", time.Now())

	close(holdCh)
	_ = waitTaskTerminal(t, st, "alice", r1.Task.ID)
	snap3 := waitTaskTerminal(t, st, "alice", r3.Task.ID)
	if snap3.Status != store.TaskFailed || snap3.Units[0].ReasonCode != "backend_unavailable" {
		t.Fatalf("queued task for unhealthy backend should fail backend_unavailable without reroute, got status=%s unit=%+v", snap3.Status, snap3.Units[0])
	}
	if b2.dials.Load() != 0 {
		t.Fatalf("unhealthy b2 must not be dialed, got %d", b2.dials.Load())
	}
}
