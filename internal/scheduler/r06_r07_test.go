package scheduler

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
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

func openA1StoreWithKeys(t *testing.T, dbPath string) (*store.Store, *store.CryptoKeyRing) {
	t.Helper()
	ctx := context.Background()
	dk := make([]byte, 32)
	ik := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(ik); err != nil {
		t.Fatal(err)
	}
	t.Setenv("A1_TEST_DATA_KEY", base64.StdEncoding.EncodeToString(dk))
	t.Setenv("A1_TEST_INDEX_KEY", base64.StdEncoding.EncodeToString(ik))
	keys, err := store.LoadCryptoKeyRingFromEnv("A1_TEST_DATA_KEY", "A1_TEST_INDEX_KEY")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureIdentityKeyMetadata(ctx, keys, store.DBPurposeTrialMigration); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	return st, keys
}

func holdStoreLockForA1(t *testing.T, st *store.Store, keys *store.CryptoKeyRing, blockerUID int64, idem string) (release func()) {
	t.Helper()
	held := make(chan struct{})
	rel := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := st.ChangeTelegramGrant(context.Background(), keys, store.GrantChangeInput{
			CallerID:         "a1-blocker",
			IdempotencyKey:   idem,
			TelegramUID:      blockerUID,
			Permission:       store.PermissionUse,
			Enabled:          true,
			ExpectedRevision: 0,
			CommitHook: func(tx *sql.Tx) error {
				close(held)
				<-rel
				return tx.Commit()
			},
		})
		done <- err
	}()
	<-held
	var once sync.Once
	return func() {
		once.Do(func() {
			close(rel)
			if err := <-done; err != nil {
				t.Fatalf("a1 blocker tx failed: %v", err)
			}
		})
	}
}

func newA1SuccessWS(t *testing.T, dialCounter *atomic.Int32) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dialCounter.Add(1)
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
			InvokeDuration: 15,
			Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":12}`}},
		}
		_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot}})
		_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}}})
	}))
}

// TestClaimPreTxWaitTimeoutBoundedRecoveryAndR06PreservationA1 verifies A1 (OPUS-006) directly on Scheduler:
//  1. Controllable pre-tx wait timeout AFTER dequeue and BEFORE BeginTx: releases slots immediately,
//     does NOT trip global storage degradation, allows independent tasks to proceed, retries boundedly,
//     completes cleanly with zero lost tasks, zero double slots, zero duplicate dials, and zero hanging quota.
//  2. Cancel or Telegram auth revocation during wait/backoff: zero dials, successor gate never opens,
//     reserved quota released once.
//  3. Transient wait timeout on pipeline predecessor preserves gate until slot commits, then advances normally.
//  4. Persistent pre-tx wait timeout exhausts bounded retries, enters explicit R06 degraded fault state
//     (zero infinite loop, zero dials, slots released), and recovers cleanly on restart.
func TestClaimPreTxWaitTimeoutBoundedRecoveryAndR06PreservationA1(t *testing.T) {
	ctx := context.Background()
	today := time.Now().UTC().Format("2006-01-02")

	t.Run("transient_pre_tx_timeout_after_dequeue_recovers_and_independent_task_proceeds", func(t *testing.T) {
		var eastDials, westDials atomic.Int32
		wsEast := newA1SuccessWS(t, &eastDials)
		defer wsEast.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		dbPath := filepath.Join(t.TempDir(), "db", "a1_transient.db")
		st, keys := openA1StoreWithKeys(t, dbPath)
		defer func() { _ = st.Close() }()

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.claimTimeout = 120 * time.Millisecond
		sched.claimWaitMaxRetries = 3
		sched.claimWaitBaseBackoff = 120 * time.Millisecond
		sched.claimWaitMaxBackoff = 500 * time.Millisecond

		var targetAttempts atomic.Int32
		firstAttemptEntered := make(chan struct{})
		releaseBlockerCh := make(chan func(), 1)
		sched.beforeClaimHook = func(u *queuedUnit) {
			if u.ownerID == "alice" && targetAttempts.Add(1) == 1 {
				// Confirm unit is already dequeued and holding 1 slot BEFORE we inject the wait timeout.
				sched.mu.Lock()
				ga := sched.globalActive
				ba := sched.backendActive["east"]
				pa := sched.principalActive["alice"]
				sched.mu.Unlock()
				if ga != 1 || ba != 1 || pa != 1 {
					t.Errorf("expected dequeued unit to hold (1,1,1) slots before claim, got (%d,%d,%d)", ga, ba, pa)
				}
				rel := holdStoreLockForA1(t, st, keys, 91000001, "a1-trans-blocker")
				releaseBlockerCh <- rel
				close(firstAttemptEntered)
			}
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(ctx) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 1, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		bob := &access.Principal{
			ID: "bob", AllowedBackends: map[string]struct{}{"west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 1, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}

		admAlice, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a1-alice-1", RequestHash: "r-a1-1", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		<-firstAttemptEntered
		releaseBlocker := <-releaseBlockerCh

		// Wait until attempt 1 hits ErrClaimWaitTimeout, releases its slots, and re-enqueues alice's unit.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			sched.mu.Lock()
			q := sched.queues["alice"]
			requeued := len(q) == 1 && q[0].claimWaitRetries == 1
			ga := sched.globalActive
			sched.mu.Unlock()
			if requeued && ga == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		sched.mu.Lock()
		qLen := len(sched.queues["alice"])
		gaMid := sched.globalActive
		baMid := sched.backendActive["east"]
		paMid := sched.principalActive["alice"]
		sched.mu.Unlock()
		if qLen != 1 || gaMid != 0 || baMid != 0 || paMid != 0 {
			releaseBlocker()
			t.Fatalf("after pre-tx wait timeout expected requeued=1 and slots=(0,0,0), got q=%d slots=(%d,%d,%d)", qLen, gaMid, baMid, paMid)
		}
		if sched.IsStorageDegraded() {
			releaseBlocker()
			t.Fatalf("single transient pre-tx wait timeout must NOT trip global storage degradation")
		}
		if eastDials.Load() != 0 {
			releaseBlocker()
			t.Fatalf("expected 0 dials during pre-tx wait timeout, got %d", eastDials.Load())
		}

		// Clear blocker and immediately submit independent task for bob -> bob proceeds without waiting for alice!
		releaseBlocker()
		admBob, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: bob, IdemHash: "a1-bob-1", RequestHash: "r-b1-1", Mode: "ping",
			BackendIDs: []string{"west"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatalf("independent bob SubmitTask failed: %v", err)
		}

		waitTerminal := func(owner, taskID string) *store.TaskSnapshot {
			t.Helper()
			dl := time.Now().Add(4 * time.Second)
			for time.Now().Before(dl) {
				snap, err := st.GetTaskSnapshot(ctx, owner, taskID)
				if err == nil && snap != nil && snap.Status.IsTerminal() {
					return snap
				}
				time.Sleep(15 * time.Millisecond)
			}
			t.Fatalf("timed out waiting for %s/%s terminal", owner, taskID)
			return nil
		}

		snapBob := waitTerminal("bob", admBob.Task.ID)
		snapAlice := waitTerminal("alice", admAlice.Task.ID)
		if snapBob.Status != store.TaskSucceeded || snapAlice.Status != store.TaskSucceeded {
			t.Fatalf("expected both tasks succeeded, got alice=%s bob=%s", snapAlice.Status, snapBob.Status)
		}
		if eastDials.Load() != 1 || westDials.Load() != 1 {
			t.Fatalf("expected exactly 1 dial per backend (zero duplicate dials), got east=%d west=%d", eastDials.Load(), westDials.Load())
		}
		if targetAttempts.Load() != 2 {
			t.Fatalf("expected exactly 2 claim attempts for alice (1 timeout + 1 success), got %d", targetAttempts.Load())
		}

		qAlice, _ := st.GetQuotaDaily(ctx, "alice", today)
		qBob, _ := st.GetQuotaDaily(ctx, "bob", today)
		if qAlice.NodesReserved != 0 || qAlice.NodesUsed != 1 || qBob.NodesReserved != 0 || qBob.NodesUsed != 1 {
			t.Fatalf("unexpected quota settlement: alice=%+v bob=%+v", qAlice, qBob)
		}

		// Wait briefly for worker defers to finish releasing slots.
		dlSlots := time.Now().Add(2 * time.Second)
		for time.Now().Before(dlSlots) {
			sched.mu.Lock()
			active := sched.globalActive
			sched.mu.Unlock()
			if active == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		sched.mu.Lock()
		if sched.globalActive != 0 || len(sched.backendActive) != 0 || len(sched.principalActive) != 0 {
			t.Fatalf("leaked concurrency slots: global=%d backend=%v principal=%v", sched.globalActive, sched.backendActive, sched.principalActive)
		}
		sched.mu.Unlock()
		if sched.IsStorageDegraded() {
			t.Fatalf("scheduler must remain healthy after transient claim wait recovery")
		}
	})

	t.Run("cancel_during_backoff_zero_dials_and_successor_gate_terminated", func(t *testing.T) {
		var eastDials, westDials atomic.Int32
		wsEast := newA1SuccessWS(t, &eastDials)
		defer wsEast.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		dbPath := filepath.Join(t.TempDir(), "db", "a1_cancel.db")
		st, keys := openA1StoreWithKeys(t, dbPath)
		defer func() { _ = st.Close() }()

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.claimTimeout = 100 * time.Millisecond
		sched.claimWaitMaxRetries = 3
		sched.claimWaitBaseBackoff = 500 * time.Millisecond
		sched.claimWaitMaxBackoff = time.Second

		var attempts atomic.Int32
		blockerCh := make(chan func(), 1)
		sched.beforeClaimHook = func(u *queuedUnit) {
			if attempts.Add(1) == 1 {
				blockerCh <- holdStoreLockForA1(t, st, keys, 91000002, "a1-cancel-blocker")
			}
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(ctx) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a1-canc-1", RequestHash: "r-canc-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		releaseBlocker := <-blockerCh
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			sched.mu.Lock()
			q := sched.queues["alice"]
			ok := len(q) == 1 && q[0].claimWaitRetries == 1 && sched.globalActive == 0
			sched.mu.Unlock()
			if ok {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Verify successor west is still strictly waiting_predecessor (not prematurely released).
		states := sched.UnitDispatchStates(adm.Task.ID)
		if len(states) != 2 || states[1].Phase != PhaseWaitingPredecessor || states[1].GateReleased {
			releaseBlocker()
			t.Fatalf("expected successor unit 1 still waiting_predecessor, got %+v", states)
		}

		// Release DB blocker and cancel task BEFORE backoff retry fires!
		releaseBlocker()
		cRes, err := sched.CancelTask(ctx, "alice", adm.Task.ID)
		if err != nil || !cRes.TaskNowTerminal || cRes.Task.Status != store.TaskCancelled {
			t.Fatalf("expected immediate cancel of queued task during backoff, got res=%+v err=%v", cRes, err)
		}

		// Wait past backoff window to prove zero retry dials ever happen!
		time.Sleep(600 * time.Millisecond)
		if eastDials.Load() != 0 || westDials.Load() != 0 {
			t.Fatalf("cancelled task dialed backend after backoff! east=%d west=%d", eastDials.Load(), westDials.Load())
		}
		q, _ := st.GetQuotaDaily(ctx, "alice", today)
		if q.NodesReserved != 0 || q.NodesUsed != 0 {
			t.Fatalf("cancelled task must release all reserved quota once, got %+v", q)
		}
		if sched.IsStorageDegraded() {
			t.Fatalf("cancel during claim-wait backoff must not degrade scheduler")
		}
	})

	t.Run("auth_revocation_during_backoff_zero_dials_and_successor_gate_terminated", func(t *testing.T) {
		var eastDials, westDials atomic.Int32
		wsEast := newA1SuccessWS(t, &eastDials)
		defer wsEast.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		dbPath := filepath.Join(t.TempDir(), "db", "a1_revoke.db")
		st, keys := openA1StoreWithKeys(t, dbPath)
		defer func() { _ = st.Close() }()

		const tgUID int64 = 91000010
		gr, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "a1-rev-grant",
			TelegramUID: tgUID, Permission: store.PermissionUse, Enabled: true, ExpectedRevision: 0,
		})
		if err != nil {
			t.Fatal(err)
		}
		tgState, err := st.LookupTelegramGrantStateWithClock(ctx, keys, tgUID, nil)
		if err != nil || !tgState.Exists {
			t.Fatalf("LookupTelegramGrantStateWithClock: state=%+v err=%v", tgState, err)
		}
		ownerID := tgState.OwnerNamespaceID

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.claimTimeout = 100 * time.Millisecond
		sched.claimWaitMaxRetries = 3
		sched.claimWaitBaseBackoff = 300 * time.Millisecond
		sched.claimWaitMaxBackoff = time.Second

		var attempts atomic.Int32
		blockerCh := make(chan func(), 1)
		sched.beforeClaimHook = func(u *queuedUnit) {
			if attempts.Add(1) == 1 {
				blockerCh <- holdStoreLockForA1(t, st, keys, 91000003, "a1-revoke-blocker")
			}
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(ctx) }()

		tgPrincipal := &access.Principal{
			ID: ownerID, AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: tgPrincipal, IdemHash: "a1-rev-1", RequestHash: "r-rev-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			TelegramAuth: &store.TelegramAuthCheck{
				Keys:            keys,
				TelegramUID:     tgUID,
				ExpectedOwnerID: ownerID,
			},
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		releaseBlocker := <-blockerCh
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			sched.mu.Lock()
			q := sched.queues[ownerID]
			ok := len(q) == 1 && q[0].claimWaitRetries == 1 && sched.globalActive == 0
			sched.mu.Unlock()
			if ok {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Release blocker and immediately revoke user's permission BEFORE backoff retry runs!
		releaseBlocker()
		if _, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "a1-rev-revoke",
			TelegramUID: tgUID, Permission: store.PermissionUse, Enabled: false, ExpectedRevision: gr.Revision,
		}); err != nil {
			t.Fatalf("revoke use grant: %v", err)
		}

		dl := time.Now().Add(3 * time.Second)
		var finalSnap *store.TaskSnapshot
		for time.Now().Before(dl) {
			snap, err := st.GetTaskSnapshot(ctx, ownerID, adm.Task.ID)
			if err == nil && snap != nil && snap.Status.IsTerminal() {
				finalSnap = snap
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if finalSnap == nil || finalSnap.Status != store.TaskFailed {
			t.Fatalf("expected task failed after auth revocation during backoff, got %+v", finalSnap)
		}
		for _, u := range finalSnap.Units {
			if u.Status != store.TaskFailed || u.ReasonCode != "actor_use_revoked" {
				t.Fatalf("expected all units failed(actor_use_revoked), got %+v", u)
			}
		}
		if eastDials.Load() != 0 || westDials.Load() != 0 {
			t.Fatalf("revoked user task must have ZERO dials! east=%d west=%d", eastDials.Load(), westDials.Load())
		}
		q, _ := st.GetQuotaDaily(ctx, ownerID, today)
		if q.NodesReserved != 0 || q.NodesUsed != 0 {
			t.Fatalf("revoked task must release reserved quota once, got %+v", q)
		}
		if sched.IsStorageDegraded() {
			t.Fatalf("auth revocation during claim retry must not degrade scheduler")
		}
	})

	t.Run("pipeline_successor_gate_advances_normally_after_transient_recovery", func(t *testing.T) {
		var eastDials, westDials atomic.Int32
		wsEast := newA1SuccessWS(t, &eastDials)
		defer wsEast.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		dbPath := filepath.Join(t.TempDir(), "db", "a1_pipe.db")
		st, keys := openA1StoreWithKeys(t, dbPath)
		defer func() { _ = st.Close() }()

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.claimTimeout = 100 * time.Millisecond
		sched.claimWaitMaxRetries = 3
		sched.claimWaitBaseBackoff = 60 * time.Millisecond

		var eastAttempts atomic.Int32
		blockerCh := make(chan func(), 1)
		sched.beforeClaimHook = func(u *queuedUnit) {
			if u.backendID == "east" && eastAttempts.Add(1) == 1 {
				blockerCh <- holdStoreLockForA1(t, st, keys, 91000004, "a1-pipe-blocker")
			}
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(ctx) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a1-pipe-1", RequestHash: "r-pipe-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		releaseBlocker := <-blockerCh
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			sched.mu.Lock()
			q := sched.queues["alice"]
			ok := len(q) == 1 && q[0].claimWaitRetries == 1 && sched.globalActive == 0
			sched.mu.Unlock()
			if ok {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		statesMid := sched.UnitDispatchStates(adm.Task.ID)
		if len(statesMid) != 2 || statesMid[1].Phase != PhaseWaitingPredecessor || statesMid[1].GateReleased {
			releaseBlocker()
			t.Fatalf("pipeline gate must stay closed during predecessor claim-wait timeout, got %+v", statesMid)
		}
		releaseBlocker()

		dl := time.Now().Add(4 * time.Second)
		var snap *store.TaskSnapshot
		for time.Now().Before(dl) {
			s, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
			if err == nil && s != nil && s.Status.IsTerminal() {
				snap = s
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if snap == nil || snap.Status != store.TaskSucceeded {
			t.Fatalf("expected pipeline task succeeded after transient recovery, got %+v", snap)
		}
		if eastDials.Load() != 1 || westDials.Load() != 1 {
			t.Fatalf("expected 1 dial per backend, got east=%d west=%d", eastDials.Load(), westDials.Load())
		}
		q, _ := st.GetQuotaDaily(ctx, "alice", today)
		if q.NodesReserved != 0 || q.NodesUsed != 2 {
			t.Fatalf("expected reserved=0 used=2, got %+v", q)
		}
	})

	t.Run("persistent_timeout_exhausts_bounded_retries_trips_r06_and_recovers", func(t *testing.T) {
		var eastDials, westDials atomic.Int32
		wsEast := newA1SuccessWS(t, &eastDials)
		defer wsEast.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		dbPath := filepath.Join(t.TempDir(), "db", "a1_exhaust.db")
		st, keys := openA1StoreWithKeys(t, dbPath)

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
		sched.claimTimeout = 60 * time.Millisecond
		sched.claimWaitMaxRetries = 2
		sched.claimWaitBaseBackoff = 25 * time.Millisecond
		sched.claimWaitMaxBackoff = 50 * time.Millisecond

		var attempts atomic.Int32
		blockerCh := make(chan func(), 1)
		sched.beforeClaimHook = func(u *queuedUnit) {
			if attempts.Add(1) == 1 {
				blockerCh <- holdStoreLockForA1(t, st, keys, 91000005, "a1-exhaust-blocker")
			}
		}
		sched.Start()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a1-exh-1", RequestHash: "r-exh-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatal(err)
		}

		releaseBlocker := <-blockerCh
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && !sched.IsStorageDegraded() {
			time.Sleep(15 * time.Millisecond)
		}
		if !sched.IsStorageDegraded() {
			releaseBlocker()
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("expected persistent pre-tx wait timeout to exhaust bounded retries and trip R06 storage degradation")
		}
		if got := attempts.Load(); got != 3 {
			releaseBlocker()
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("expected exactly 1+2=3 bounded claim attempts, got %d", got)
		}
		if !store.IsClaimWaitTimeout(sched.StorageFault()) {
			releaseBlocker()
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("expected StorageFault to wrap ErrClaimWaitTimeout, got %v", sched.StorageFault())
		}
		sched.mu.Lock()
		ga := sched.globalActive
		sched.mu.Unlock()
		if ga != 0 {
			releaseBlocker()
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("expected all concurrency slots released on exhaustion, got globalActive=%d", ga)
		}
		if eastDials.Load() != 0 || westDials.Load() != 0 {
			releaseBlocker()
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("exhausted claim wait must have ZERO dials, got east=%d west=%d", eastDials.Load(), westDials.Load())
		}
		if _, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a1-exh-2", RequestHash: "r-exh-2", Mode: "ping",
			BackendIDs: []string{"east"}, SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		}); !errors.Is(err, ErrStorageDegraded) {
			releaseBlocker()
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("expected ErrStorageDegraded after exhaustion, got %v", err)
		}

		// Clear persistent blocker, restart, and verify clean RecoverOnStartup (no hanging quota, zero dials).
		releaseBlocker()
		_ = sched.Shutdown(ctx)
		_ = st.Close()

		st2, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		snap, err := st2.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil || snap.Status != store.TaskInterrupted {
			t.Fatalf("expected interrupted after recovery, got snap=%+v err=%v", snap, err)
		}
		q, err := st2.GetQuotaDaily(ctx, "alice", today)
		if err != nil || q.NodesReserved != 0 || q.NodesUsed != 0 {
			t.Fatalf("expected zero hanging reserved quota after recovery, got %+v err=%v", q, err)
		}
		if eastDials.Load() != 0 || westDials.Load() != 0 {
			t.Fatalf("recovery must produce zero re-dials, got east=%d west=%d", eastDials.Load(), westDials.Load())
		}
	})
}

// TestStaleProgressCallbacksDoNotNotifyBrokerUnlockPipelineOrDegradeA2 verifies A2 (OPUS-008)
// end-to-end through Scheduler, Executor, Merger, Store, and Broker:
//  1. If a unit is already terminal in SQLite when late queue/slot progress callbacks fire,
//     OnQueueUpdated and OnSlotMerged observe ev.Committed()==false and emit ZERO Broker
//     notifications, do NOT unlock the pipeline successor, do NOT mutate SQLite slots/seq,
//     and do NOT trip global storage degradation.
//  2. A genuine running completed -> conflict transition still persists through Executor ->
//     Scheduler -> Store while preserving first-slot pipeline successor release semantics.
func TestStaleProgressCallbacksDoNotNotifyBrokerUnlockPipelineOrDegradeA2(t *testing.T) {
	ctx := context.Background()

	t.Run("stale_progress_after_unit_terminal_emits_no_broker_no_unlock_no_fault", func(t *testing.T) {
		eastConnected := make(chan struct{})
		sendLateFrames := make(chan struct{})
		eastDone := make(chan struct{})
		var westDials atomic.Int32

		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		wsEast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			close(eastConnected)
			<-sendLateFrames
			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n0", Address: "198.51.100.1:443", Type: "Trojan"},
				InvokeDuration: 15,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":12}`}},
			}
			// Send late queuing + progress + final frames AFTER unit 0 was already finalized in SQLite.
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 0, "Queuing": 3}})
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot}})
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}}})
			close(eastDone)
		}))
		defer wsEast.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db", "a2_sched_stale.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(ctx) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a2-stale-1", RequestHash: "r-a2-stale-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		<-eastConnected

		// Finalize east unit out-of-band as cancelled in SQLite while west remains queued & predecessor-gated.
		// Do NOT set sched.cancellingTasks: duplicate FinishUnit must itself refuse to release west (A2-R1).
		if _, _, err := st.FinishUnit(ctx, store.FinishUnitInput{
			TaskID:     adm.Task.ID,
			UnitID:     adm.UnitIDs[0],
			Status:     store.TaskCancelled,
			ReasonCode: "cancelled",
			Now:        time.Now().UTC(),
		}); err != nil {
			t.Fatalf("pre-finish east unit: %v", err)
		}
		sched.mu.Lock()
		if stEast := sched.unitStateByID[adm.UnitIDs[0]]; stEast != nil {
			stEast.ReasonCode = "prior_cancelled_reason"
		}
		sched.mu.Unlock()

		snapBefore, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil {
			t.Fatal(err)
		}
		evsBefore, _, _, _, err := st.ListEventsAfter(ctx, "alice", adm.Task.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		day := time.Now().UTC().Format("2006-01-02")
		qBefore, err := st.GetQuotaDaily(ctx, "alice", day)
		if err != nil {
			t.Fatal(err)
		}

		sub, unsub := broker.Subscribe(adm.Task.ID)
		defer unsub()

		close(sendLateFrames)
		<-eastDone
		// Wait until east worker exits finishUnitSafe and releases its active slot.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			sched.mu.Lock()
			_, running := sched.runningCancels[adm.UnitIDs[0]]
			active := sched.globalActive
			sched.mu.Unlock()
			if !running && active == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)

		// 1. ZERO Broker notifications should have arrived from stale progress or duplicate FinishUnit!
		select {
		case seq := <-sub.Notify:
			t.Fatalf("stale progress/duplicate finish spuriously notified Broker with seq=%d", seq)
		default:
		}
		// 2. Pipeline successor west must NOT have been unlocked or dialed, and east's in-memory ReasonCode must NOT be overwritten!
		if westDials.Load() != 0 {
			t.Fatalf("stale callback/duplicate finish erroneously unlocked pipeline successor west! dials=%d", westDials.Load())
		}
		states := sched.UnitDispatchStates(adm.Task.ID)
		if len(states) != 2 || states[0].Phase != PhaseTerminal || states[0].ReasonCode != "prior_cancelled_reason" ||
			states[1].Phase != PhaseWaitingPredecessor || states[1].GateReleased {
			t.Fatalf("unexpected dispatch states after duplicate finish: %+v", states)
		}
		// 3. Global storage degradation must NOT be tripped!
		if sched.IsStorageDegraded() {
			t.Fatalf("stale progress/duplicate finish must NOT trip storage degradation: %v", sched.StorageFault())
		}
		// 4. SQLite snapshot, slot status (missing), summary, seq, events, and quota must be completely unchanged!
		snapAfter, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if snapAfter.Seq != snapBefore.Seq || snapAfter.Status != store.TaskRunning ||
			snapAfter.Units[0].Status != store.TaskCancelled || snapAfter.Units[1].Status != store.TaskQueued ||
			snapAfter.Units[0].Slots[0].Status != "missing" || snapAfter.Summary.Completed != 0 {
			t.Fatalf("stale callback/duplicate finish mutated SQLite state: before=%+v after=%+v", snapBefore, snapAfter)
		}
		evsAfter, _, _, _, _ := st.ListEventsAfter(ctx, "alice", adm.Task.ID, 0, 100)
		if len(evsAfter) != len(evsBefore) {
			t.Fatalf("stale callback/duplicate finish appended unexpected events: before=%d after=%d", len(evsBefore), len(evsAfter))
		}
		qAfter, err := st.GetQuotaDaily(ctx, "alice", day)
		if err != nil || qAfter.NodesUsed != qBefore.NodesUsed || qAfter.NodesReserved != qBefore.NodesReserved {
			t.Fatalf("duplicate finish altered quota: before=%+v after=%+v err=%v", qBefore, qAfter, err)
		}
		// 5. Explicit authoritative CancelTask (NOT late frames) disposes west and releases its remaining reservation!
		cRes, err := sched.CancelTask(ctx, "alice", adm.Task.ID)
		if err != nil || !cRes.TaskNowTerminal || cRes.Task.Status != store.TaskCancelled {
			t.Fatalf("explicit CancelTask disposal failed: res=%+v err=%v", cRes, err)
		}
		qDisposed, err := st.GetQuotaDaily(ctx, "alice", day)
		if err != nil || qDisposed.NodesUsed != 1 || qDisposed.NodesReserved != 0 || westDials.Load() != 0 {
			t.Fatalf("explicit CancelTask disposal left reservation or dialed west: q=%+v dials=%d err=%v", qDisposed, westDials.Load(), err)
		}
	})

	t.Run("duplicate_finish_final_only_no_progress_and_reconcile_disposal_a2_r1", func(t *testing.T) {
		eastConnected := make(chan struct{})
		sendFinalOnly := make(chan struct{})
		eastDone := make(chan struct{})
		var westDials atomic.Int32

		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		wsEast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			close(eastConnected)
			<-sendFinalOnly
			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n0", Address: "198.51.100.1:443", Type: "Trojan"},
				InvokeDuration: 15,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":12}`}},
			}
			// Send ONLY the final Result frame (zero queue/slot progress frames), matching A2/finalonly.diff.
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}}})
			close(eastDone)
		}))
		defer wsEast.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		dbPath := filepath.Join(t.TempDir(), "db", "a2_r1_finalonly.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
		sched.Start()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a2-r1-finalonly-1", RequestHash: "r-a2-r1-finalonly-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatal(err)
		}
		<-eastConnected

		// Isolate durable unit state: finalize east out-of-band as cancelled, with NO task-wide cancel override.
		if _, _, err := st.FinishUnit(ctx, store.FinishUnitInput{
			TaskID:     adm.Task.ID,
			UnitID:     adm.UnitIDs[0],
			Status:     store.TaskCancelled,
			ReasonCode: "cancelled",
			Now:        time.Now().UTC(),
		}); err != nil {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("pre-finish east unit: %v", err)
		}

		day := time.Now().UTC().Format("2006-01-02")
		snapBefore, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatal(err)
		}
		qBefore, err := st.GetQuotaDaily(ctx, "alice", day)
		if err != nil {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatal(err)
		}
		t.Logf("finalonly before: seq=%d task=%s east=%s west=%s used=%d reserved=%d",
			snapBefore.Seq, snapBefore.Status, snapBefore.Units[0].Status, snapBefore.Units[1].Status, qBefore.NodesUsed, qBefore.NodesReserved)

		sub, unsub := broker.Subscribe(adm.Task.ID)
		close(sendFinalOnly)
		<-eastDone
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			sched.mu.Lock()
			_, running := sched.runningCancels[adm.UnitIDs[0]]
			active := sched.globalActive
			sched.mu.Unlock()
			if !running && active == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		unsub()

		select {
		case seq := <-sub.Notify:
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("duplicate final-only finish spuriously notified Broker with seq=%d", seq)
		default:
		}
		snapAfter, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatal(err)
		}
		qAfter, err := st.GetQuotaDaily(ctx, "alice", day)
		if err != nil {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatal(err)
		}
		states := sched.UnitDispatchStates(adm.Task.ID)
		evsNew, _, _, _, err := st.ListEventsAfter(ctx, "alice", adm.Task.ID, snapBefore.Seq, 100)
		if err != nil {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatal(err)
		}
		t.Logf("finalonly after: seq=%d task=%s east=%s west=%s westDials=%d gate=%v used=%d reserved=%d newEvents=%d",
			snapAfter.Seq, snapAfter.Status, snapAfter.Units[0].Status, snapAfter.Units[1].Status,
			westDials.Load(), states[1].GateReleased, qAfter.NodesUsed, qAfter.NodesReserved, len(evsNew))

		if snapAfter.Seq != snapBefore.Seq || len(evsNew) != 0 ||
			snapAfter.Status != store.TaskRunning ||
			snapAfter.Units[0].Status != store.TaskCancelled ||
			snapAfter.Units[1].Status != store.TaskQueued ||
			westDials.Load() != 0 ||
			states[1].GateReleased || states[1].Phase != PhaseWaitingPredecessor ||
			qAfter.NodesUsed != 1 || qAfter.NodesReserved != 1 ||
			sched.IsStorageDegraded() {
			_ = sched.Shutdown(ctx)
			_ = st.Close()
			t.Fatalf("A2-R1 duplicate final-only invariant violated: before=%+v after=%+v qAfter=%+v states=%+v westDials=%d newEvs=%+v",
				snapBefore, snapAfter, qAfter, states, westDials.Load(), evsNew)
		}

		// Clean shutdown + restart RecoverOnStartup disposes the waiting successor without late frames or hanging quota.
		_ = sched.Shutdown(ctx)
		_ = st.Close()

		st2, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup failed: %v", err)
		}
		snapRec, err := st2.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
		if err != nil {
			t.Fatal(err)
		}
		qRec, err := st2.GetQuotaDaily(ctx, "alice", day)
		if err != nil {
			t.Fatal(err)
		}
		if snapRec.Status != store.TaskInterrupted || snapRec.Units[0].Status != store.TaskCancelled ||
			snapRec.Units[1].Status != store.TaskInterrupted || qRec.NodesUsed != 1 || qRec.NodesReserved != 0 || westDials.Load() != 0 {
			t.Fatalf("restart reconcile disposal mismatch: snap=%+v q=%+v westDials=%d", snapRec, qRec, westDials.Load())
		}
	})

	t.Run("normal_cancel_task_control_zero_successor_dial_and_zero_reserved", func(t *testing.T) {
		eastConnected := make(chan struct{})
		releaseEast := make(chan struct{})
		var westDials atomic.Int32

		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		wsEast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			close(eastConnected)
			<-releaseEast
			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n0", Address: "198.51.100.1:443", Type: "Trojan"},
				InvokeDuration: 15,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":12}`}},
			}
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}}})
		}))
		defer wsEast.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db", "a2_r1_cancel_ctrl.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(ctx) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a2-r1-cancel-1", RequestHash: "r-a2-r1-cancel-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		<-eastConnected

		cRes, err := sched.CancelTask(ctx, "alice", adm.Task.ID)
		if err != nil {
			t.Fatalf("CancelTask failed: %v", err)
		}
		if cRes.TaskNowTerminal {
			t.Fatalf("expected east still running until worker finishes cancel, got %+v", cRes)
		}
		close(releaseEast)

		dl := time.Now().Add(3 * time.Second)
		var snap *store.TaskSnapshot
		for time.Now().Before(dl) {
			s, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
			if err == nil && s != nil && s.Status.IsTerminal() {
				snap = s
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if snap == nil {
			t.Fatal("timed out waiting for normal cancelled task terminal")
		}
		q, err := st.GetQuotaDaily(ctx, "alice", time.Now().UTC().Format("2006-01-02"))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("normal cancel control: task=%s east=%s west=%s westDials=%d used=%d reserved=%d",
			snap.Status, snap.Units[0].Status, snap.Units[1].Status, westDials.Load(), q.NodesUsed, q.NodesReserved)
		if snap.Status != store.TaskCancelled || snap.Units[0].Status != store.TaskCancelled ||
			snap.Units[1].Status != store.TaskCancelled || westDials.Load() != 0 ||
			q.NodesUsed != 1 || q.NodesReserved != 0 || sched.IsStorageDegraded() {
			t.Fatalf("normal cancel control mismatch: snap=%+v q=%+v westDials=%d", snap, q, westDials.Load())
		}
	})

	t.Run("normal_zero_slot_failure_still_releases_successor_and_settles_quota", func(t *testing.T) {
		var eastDials, westDials atomic.Int32
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		wsEastFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			eastDials.Add(1)
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			// Read request then close without emitting any progress or result slots -> normal zero-slot failure.
			_, _, _ = conn.ReadMessage()
			_ = conn.Close()
		}))
		defer wsEastFail.Close()
		wsWest := newA1SuccessWS(t, &westDials)
		defer wsWest.Close()

		st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db", "a2_r1_fail_ctrl.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEastFail.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(ctx) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a2-r1-fail-1", RequestHash: "r-a2-r1-fail-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{{Name: "n0", Payload: "name: n0\n"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		dl := time.Now().Add(4 * time.Second)
		var snap *store.TaskSnapshot
		for time.Now().Before(dl) {
			s, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
			if err == nil && s != nil && s.Status.IsTerminal() {
				snap = s
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if snap == nil {
			t.Fatal("timed out waiting for zero-slot failure successor task terminal")
		}
		q, err := st.GetQuotaDaily(ctx, "alice", time.Now().UTC().Format("2006-01-02"))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("normal failure control: task=%s east=%s west=%s eastDials=%d westDials=%d used=%d reserved=%d",
			snap.Status, snap.Units[0].Status, snap.Units[1].Status, eastDials.Load(), westDials.Load(), q.NodesUsed, q.NodesReserved)
		if snap.Status != store.TaskPartial || snap.Units[0].Status != store.TaskFailed ||
			snap.Units[1].Status != store.TaskSucceeded || eastDials.Load() != 1 || westDials.Load() != 1 ||
			q.NodesUsed != 2 || q.NodesReserved != 0 || sched.IsStorageDegraded() {
			t.Fatalf("normal zero-slot failure control mismatch: snap=%+v q=%+v eastDials=%d westDials=%d",
				snap, q, eastDials.Load(), westDials.Load())
		}
	})

	t.Run("running_completed_to_conflict_and_pipeline_release_preserved", func(t *testing.T) {
		var westDials atomic.Int32
		westStarted := make(chan struct{})
		releaseEastConflict := make(chan struct{})
		var westOnce sync.Once

		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		wsEast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			slot0A := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n0", Address: "198.51.100.1:443", Type: "Trojan"},
				InvokeDuration: 15,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":15}`}},
			}
			slot0Conflict := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n0", Address: "198.51.100.1:443", Type: "Trojan"},
				InvokeDuration: 95,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":95}`}},
			}
			slot1 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n1", Address: "198.51.100.2:443", Type: "Trojan"},
				InvokeDuration: 20,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":20}`}},
			}
			// First real node completes -> should commit and unlock pipeline successor west!
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot0A}})
			<-releaseEastConflict
			// Conflicting record for already-completed slot 0 while east is STILL running -> MUST transition completed -> conflict!
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot0Conflict}})
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 1, "Queuing": 0, "Record": slot1}})
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot0A, slot1}}})
		}))
		defer wsEast.Close()

		wsWest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			westDials.Add(1)
			westOnce.Do(func() { close(westStarted) })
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
			s0 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n0", Address: "198.51.100.1:443", Type: "Trojan"},
				InvokeDuration: 11,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":11}`}},
			}
			s1 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "n1", Address: "198.51.100.2:443", Type: "Trojan"},
				InvokeDuration: 12,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":12}`}},
			}
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": s0}})
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 1, "Queuing": 0, "Record": s1}})
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{s0, s1}}})
		}))
		defer wsWest.Close()

		st, err := store.Open(ctx, filepath.Join(t.TempDir(), "db", "a2_sched_conflict.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := New(st, broker, tracker, 2, []BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsEast.URL, "http"), Token: "tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsWest.URL, "http"), Token: "tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(ctx) }()

		alice := &access.Principal{
			ID: "alice", AllowedBackends: map[string]struct{}{"east": {}, "west": {}}, AllowedModes: map[string]struct{}{"ping": {}},
			MaxConcurrency: 2, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}
		adm, err := sched.SubmitTask(ctx, SubmitRequest{
			Principal: alice, IdemHash: "a2-conf-pipe-1", RequestHash: "r-a2-conf-pipe-1", Mode: "ping",
			BackendIDs: []string{"east", "west"}, DispatchMode: "pipeline", SourceKind: "inline",
			Nodes: []miaospeed.RequestNode{
				{Name: "n0", Payload: "name: n0\n"},
				{Name: "n1", Payload: "name: n1\n"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Wait until east's first real slot commit releases west (pipeline semantics preserved!).
		select {
		case <-westStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("pipeline successor west was not released after east's first committed slot")
		}
		close(releaseEastConflict)

		dl := time.Now().Add(4 * time.Second)
		var snap *store.TaskSnapshot
		for time.Now().Before(dl) {
			s, err := st.GetTaskSnapshot(ctx, "alice", adm.Task.ID)
			if err == nil && s != nil && s.Status.IsTerminal() {
				snap = s
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if snap == nil {
			t.Fatal("timed out waiting for pipeline conflict task terminal")
		}
		if snap.Status != store.TaskPartial {
			t.Fatalf("expected task partial (east partial with conflict + west succeeded), got %+v", snap)
		}
		if snap.Units[0].Status != store.TaskPartial || snap.Units[0].Slots[0].Status != "conflict" || snap.Units[0].Slots[0].Usable ||
			snap.Units[0].Stats.ConflictSlots != 1 || snap.Units[0].Slots[1].Status != "completed" {
			t.Fatalf("running completed->conflict on east not persisted accurately: %+v", snap.Units[0])
		}
		if snap.Units[1].Status != store.TaskSucceeded || westDials.Load() != 1 {
			t.Fatalf("pipeline successor west should succeed once, got unit=%+v dials=%d", snap.Units[1], westDials.Load())
		}
		if sched.IsStorageDegraded() {
			t.Fatalf("scheduler must stay healthy, got fault=%v", sched.StorageFault())
		}
	})
}
