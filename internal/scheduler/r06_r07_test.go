package scheduler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/gorilla/websocket"
	_ "modernc.org/sqlite"
)

func execTriggerOnDB(t *testing.T, dbPath, stmt string) {
	t.Helper()
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(stmt); err != nil {
		t.Fatalf("exec trigger %q failed: %v", stmt, err)
	}
}

// TestStorageFaultsHaltDispatchAndRecoverCleanlyR06 verifies R06 across claim, progress, and finish faults:
//   - Storage write errors halt all new dispatches & admissions (ErrStorageDegraded)
//   - Zero backend dials occur on claim fault; progress fault never reports succeeded
//   - After clearing fault, RecoverOnStartup leaves zero hanging reserved quotas and zero resubmits
func TestStorageFaultsHaltDispatchAndRecoverCleanlyR06(t *testing.T) {
	t.Run("claim_fault_halts_dispatch_zero_dials_and_recovers", func(t *testing.T) {
		var dials atomic.Int32
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dials.Add(1)
			conn, err := upgrader.Upgrade(w, r, nil)
			if err == nil {
				_ = conn.Close()
			}
		}))
		defer ws.Close()

		dbPath := filepath.Join(t.TempDir(), "db", "r06_claim.db")
		st, err := store.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatal(err)
		}
		broker := events.NewBroker(16)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(ws.URL, "http"), Token: "tok"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()

		// Inject a SQLite trigger that aborts ClaimUnit's UPDATE units SET status='running'.
		execTriggerOnDB(t, dbPath, `CREATE TRIGGER fail_claim BEFORE UPDATE OF status ON units WHEN NEW.status = 'running' BEGIN SELECT RAISE(ABORT, 'disk_full'); END;`)

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 1, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		_, err = sched.SubmitTask(context.Background(), SubmitRequest{
			Principal: alice, IdemHash: "c1", RequestHash: "r1", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Wait for scheduler to detect storage fault on claim.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && !sched.IsStorageDegraded() {
			time.Sleep(15 * time.Millisecond)
		}
		if !sched.IsStorageDegraded() {
			t.Fatalf("expected scheduler to enter storage degraded state on claim failure")
		}
		if dials.Load() != 0 {
			t.Fatalf("claim storage fault must produce ZERO backend dials, got %d", dials.Load())
		}

		// New task admissions MUST be rejected with ErrStorageDegraded!
		_, err = sched.SubmitTask(context.Background(), SubmitRequest{
			Principal: alice, IdemHash: "c2", RequestHash: "r2", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if !errors.Is(err, ErrStorageDegraded) {
			t.Fatalf("expected ErrStorageDegraded after storage fault, got %v", err)
		}

		// Clear fault, simulate restart recovery -> reserved quota released, zero hanging rows, zero dials!
		execTriggerOnDB(t, dbPath, `DROP TRIGGER fail_claim;`)
		_ = sched.Shutdown(context.Background())
		_ = st.Close()

		st2, err := store.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()
		_, err = st2.RecoverOnStartup(context.Background(), time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		q, err := st2.GetQuotaDaily(context.Background(), "alice", time.Now().UTC().Format("2006-01-02"))
		if err != nil {
			t.Fatal(err)
		}
		if q.NodesReserved != 0 || q.NodesUsed != 0 {
			t.Fatalf("expected zero hanging quota after claim rollback + recovery, got %+v", q)
		}
		if dials.Load() != 0 {
			t.Fatalf("expected zero backend dials after recovery, got %d", dials.Load())
		}
	})

	t.Run("progress_write_fault_aborts_unit_halts_dispatch_never_succeeds", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			_ = json.Unmarshal(raw, &req)
			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n0", Address: "198.51.100.1:443", Type: "Trojan"},
				InvokeDuration: 20,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":15}`}},
			}
			_ = conn.WriteJSON(map[string]any{"ID": "r1", "Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot}})
			_ = conn.WriteJSON(map[string]any{"ID": "r1", "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}}})
		}))
		defer ws.Close()

		dbPath := filepath.Join(t.TempDir(), "db", "r06_progress.db")
		st, err := store.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		broker := events.NewBroker(16)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(ws.URL, "http"), Token: "tok"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(context.Background()) }()

		// Trigger fails ONLY when RecordSlotUpdate tries to set status='completed'.
		execTriggerOnDB(t, dbPath, `CREATE TRIGGER fail_slot_prog BEFORE UPDATE OF status ON slots WHEN NEW.status = 'completed' BEGIN SELECT RAISE(ABORT, 'disk_io_err'); END;`)

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 1, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(context.Background(), SubmitRequest{
			Principal: alice, IdemHash: "p1", RequestHash: "rp1", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && !sched.IsStorageDegraded() {
			time.Sleep(15 * time.Millisecond)
		}
		if !sched.IsStorageDegraded() {
			t.Fatalf("expected progress write fault to trip storage degradation")
		}
		// Give FinishUnit a brief moment to finalize failed(storage_write_failed).
		time.Sleep(100 * time.Millisecond)
		execTriggerOnDB(t, dbPath, `DROP TRIGGER fail_slot_prog;`)
		snap, err := st.GetTaskSnapshot(context.Background(), "alice", adm.Task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if snap.Status == store.TaskSucceeded {
			t.Fatalf("task with failed progress persistence must NEVER report succeeded: %+v", snap)
		}
	})
}

// TestAuthFailureHandshakeDetectionStaleTaskGuardAndTimeoutNonAuthR07 verifies all R07 requirements:
//   - HTTP 401/403 handshake rejection marks backend auth_error, hides it from ListVisibleBackends, blocks next task (zero dials)
//   - Earlier parallel task finishing succeeded later MUST NOT clear newer auth_error
//   - Plain dial/read timeout MUST NOT be misclassified as auth_error
func TestAuthFailureHandshakeDetectionStaleTaskGuardAndTimeoutNonAuthR07(t *testing.T) {
	t.Run("handshake_401_hides_backend_and_stale_parallel_success_cannot_clear_auth_error", func(t *testing.T) {
		var dialSeq atomic.Int32
		slowStarted := make(chan struct{})
		releaseSlow := make(chan struct{})
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

		ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seq := dialSeq.Add(1)
			if seq == 2 {
				// Second parallel task receives explicit HTTP 401 Unauthorized on WS upgrade!
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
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
			_ = json.Unmarshal(raw, &req)
			close(slowStarted)
			<-releaseSlow
			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n0", Address: "198.51.100.1:443", Type: "Trojan"},
				InvokeDuration: 20,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":15}`}},
			}
			_ = conn.WriteJSON(map[string]any{"ID": "r-slow", "Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot}})
			_ = conn.WriteJSON(map[string]any{"ID": "r-slow", "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}}})
		}))
		defer ws.Close()

		st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "db", "r07_auth.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		broker := events.NewBroker(16)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 4, []BackendSpec{{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 2, // allow 2 parallel units!
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(ws.URL, "http"), Token: "tok"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(context.Background()) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 10, MaxNodesPerTask: 10, DailyNodeUnitLimit: 100,
		}

		// Task 1 starts first (before auth_error) and holds.
		adm1, err := sched.SubmitTask(context.Background(), SubmitRequest{
			Principal: alice, IdemHash: "auth-t1", RequestHash: "ar1", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		<-slowStarted

		// Task 2 dials concurrently and gets HTTP 401 on WS handshake!
		adm2, err := sched.SubmitTask(context.Background(), SubmitRequest{
			Principal: alice, IdemHash: "auth-t2", RequestHash: "ar2", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Wait for Task 2 to finish -> east MUST become auth_error and disappear from ListVisibleBackends!
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			snap2, _ := st.GetTaskSnapshot(context.Background(), "alice", adm2.Task.ID)
			if snap2 != nil && snap2.Status.IsTerminal() {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		stAuth, _ := tracker.Snapshot("east")
		if stAuth.Health != health.StateAuthError {
			t.Fatalf("HTTP 401 handshake rejection must mark backend auth_error, got %+v", stAuth)
		}
		if visible := sched.ListVisibleBackends(alice); len(visible) != 0 {
			t.Fatalf("auth_error backend must be hidden from ListVisibleBackends, got %+v", visible)
		}

		// Now release older Task 1 so it completes with succeeded -> MUST NOT clear auth_error!
		close(releaseSlow)
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			snap1, _ := st.GetTaskSnapshot(context.Background(), "alice", adm1.Task.ID)
			if snap1 != nil && snap1.Status.IsTerminal() {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		stAfter, _ := tracker.Snapshot("east")
		if stAfter.Health != health.StateAuthError || stAfter.IsSchedulable() {
			t.Fatalf("late parallel task success cleared newer auth_error: %+v", stAfter)
		}

		// Task 3 submitted after auth_error must be rejected with ErrBackendUnavailable and ZERO new dials!
		_, err = sched.SubmitTask(context.Background(), SubmitRequest{
			Principal: alice, IdemHash: "auth-t3", RequestHash: "ar3", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if !errors.Is(err, ErrBackendUnavailable) {
			t.Fatalf("expected ErrBackendUnavailable after auth_error, got %v", err)
		}
		if dialSeq.Load() != 2 {
			t.Fatalf("expected exactly 2 dials total, got %d", dialSeq.Load())
		}
	})

	t.Run("plain_timeout_never_misclassified_as_auth_error", func(t *testing.T) {
		hold := make(chan struct{})
		defer close(hold)
		ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Hold HTTP response past DialTimeout to trigger a plain handshake timeout.
			select {
			case <-hold:
			case <-r.Context().Done():
			}
		}))
		defer ws.Close()

		st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "db", "r07_timeout.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		broker := events.NewBroker(16)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{
				Address:     "ws" + strings.TrimPrefix(ws.URL, "http"),
				Token:       "tok",
				DialTimeout: 120 * time.Millisecond,
			},
		}})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(context.Background()) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 1, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(context.Background(), SubmitRequest{
			Principal: alice, IdemHash: "to-1", RequestHash: "rto1", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			snap, _ := st.GetTaskSnapshot(context.Background(), "alice", adm.Task.ID)
			if snap != nil && snap.Status.IsTerminal() {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		stTO, _ := tracker.Snapshot("east")
		if stTO.Health == health.StateAuthError {
			t.Fatalf("plain timeout was misclassified as auth_error: %+v", stTO)
		}
	})
}

// TestThreePrincipalRoundRobinDoesNotSkipNextPrincipalR08 verifies R08:
// With global concurrency 1 and principals A (1 unit), B (1 unit), C (1 unit) waiting,
// dispatching A (which removes A from principalOrder) MUST advance to B (not skip to C): A -> B -> C.
// Also verifies a busy backend for one principal does not block another principal's schedulable unit.
func TestThreePrincipalRoundRobinDoesNotSkipNextPrincipalR08(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "db", "r08_rr.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	broker := events.NewBroker(16)
	tracker := health.NewTracker(3, 2)
	sched, err := New(st, broker, tracker, 1, []BackendSpec{
		{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws://127.0.0.1:1/ws", Token: "tok"},
		},
		{
			ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws://127.0.0.1:1/ws", Token: "tok"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Manually seed A (1 unit), B (1 unit), C (1 unit) into the queue without starting workers
	// to test deterministic nextSchedulableLocked() order!
	sched.mu.Lock()
	sched.principalOrder = []string{"A", "B", "C"}
	sched.queues["A"] = []*queuedUnit{{taskID: "tA", unitID: "uA", ownerID: "A", principalLimit: 1, backendID: "east"}}
	sched.queues["B"] = []*queuedUnit{{taskID: "tB", unitID: "uB", ownerID: "B", principalLimit: 1, backendID: "east"}}
	sched.queues["C"] = []*queuedUnit{{taskID: "tC", unitID: "uC", ownerID: "C", principalLimit: 1, backendID: "east"}}
	sched.mu.Unlock()

	var order []string
	for i := 0; i < 3; i++ {
		u, unavail := sched.nextSchedulableLocked()
		if unavail != nil || u == nil {
			t.Fatalf("step %d: expected runnable unit, got u=%v unavail=%v", i, u, unavail)
		}
		order = append(order, u.ownerID)
		sched.releaseSlots(u.ownerID, u.backendID)
	}
	if strings.Join(order, "->") != "A->B->C" {
		t.Fatalf("R08 3-principal RR skipped a principal: got %v, want [A B C]", order)
	}

	// Verify busy backend on A does NOT block B's unit on west when globalMax=2.
	sched.globalMax = 2
	sched.mu.Lock()
	sched.principalOrder = []string{"A", "B"}
	sched.backendActive["east"] = 1 // east is busy!
	sched.globalActive = 1
	sched.queues["A"] = []*queuedUnit{{taskID: "tA2", unitID: "uA2", ownerID: "A", principalLimit: 1, backendID: "east"}}
	sched.queues["B"] = []*queuedUnit{{taskID: "tB2", unitID: "uB2", ownerID: "B", principalLimit: 1, backendID: "west"}}
	sched.mu.Unlock()

	u, _ := sched.nextSchedulableLocked()
	if u == nil || u.ownerID != "B" || u.backendID != "west" {
		t.Fatalf("busy east blocked schedulable west unit for B: got %+v", u)
	}
	sched.releaseSlots(u.ownerID, u.backendID)
}
