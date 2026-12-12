package api_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/gorilla/websocket"
)

type countableMockBackend struct {
	srv         *httptest.Server
	dials       atomic.Int32
	inFlight    atomic.Int32
	peakFlight  atomic.Int32
	globalNow   *atomic.Int32
	globalPeak  *atomic.Int32
	mu          sync.Mutex
	holdAfter0  chan struct{}
	slot0Signal chan struct{}
	slot0Once   sync.Once
	delay       time.Duration
}

func updatePeak(peak *atomic.Int32, cur int32) {
	for {
		old := peak.Load()
		if cur <= old || peak.CompareAndSwap(old, cur) {
			return
		}
	}
}

func newCountableMockBackend(globalNow, globalPeak *atomic.Int32) *countableMockBackend {
	b := &countableMockBackend{
		globalNow:  globalNow,
		globalPeak: globalPeak,
		delay:      40 * time.Millisecond,
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.dials.Add(1)
		cur := b.inFlight.Add(1)
		updatePeak(&b.peakFlight, cur)
		gCur := b.globalNow.Add(1)
		updatePeak(b.globalPeak, gCur)
		defer func() {
			b.inFlight.Add(-1)
			b.globalNow.Add(-1)
		}()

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

		b.mu.Lock()
		delay := b.delay
		hold := b.holdAfter0
		b.mu.Unlock()

		isSpeed := false
		for _, rm := range req.Options.Matrices {
			if rm.Type == miaospeed.MatrixAverageSpeed {
				isSpeed = true
				break
			}
		}

		if delay > 0 {
			time.Sleep(delay)
		}

		results := make([]miaospeed.SlaveEntrySlot, 0, len(req.Nodes))
		for i, n := range req.Nodes {
			mats := []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: fmt.Sprintf(`{"Value":%d}`, 15+i*5)},
				{Type: miaospeed.MatrixHTTPPing, Payload: fmt.Sprintf(`{"Value":%d}`, 45+i*5)},
			}
			if isSpeed {
				if strings.Contains(n.Name, "zero-speed") {
					// Valid ping + all-zero download speed -> MUST NOT be counted usable in speed mode!
					mats = append(mats,
						miaospeed.MatrixResponse{Type: miaospeed.MatrixAverageSpeed, Payload: `{"Value":0}`},
						miaospeed.MatrixResponse{Type: miaospeed.MatrixMaxSpeed, Payload: `{"Value":0}`},
						miaospeed.MatrixResponse{Type: miaospeed.MatrixPerSecondSpeed, Payload: `{"Max":0,"Average":0,"Speeds":[0,0,0]}`},
					)
				} else {
					mats = append(mats,
						miaospeed.MatrixResponse{Type: miaospeed.MatrixAverageSpeed, Payload: `{"Value":6000000}`},
						miaospeed.MatrixResponse{Type: miaospeed.MatrixMaxSpeed, Payload: `{"Value":9000000}`},
						miaospeed.MatrixResponse{Type: miaospeed.MatrixPerSecondSpeed, Payload: `{"Max":9000000,"Average":6000000,"Speeds":[5000000,7000000]}`},
					)
				}
			}

			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: n.Name, Address: "198.51.100.88:443", Type: "Trojan"},
				InvokeDuration: 35,
				Matrices:       mats,
			}
			results = append(results, slot)
			if err := conn.WriteJSON(map[string]any{
				"ID":       "r-" + req.Basics.ID,
				"Progress": map[string]any{"Index": i, "Queuing": 0, "Record": slot},
			}); err != nil {
				return
			}

			if i == 0 && hold != nil {
				b.mu.Lock()
				sig := b.slot0Signal
				b.mu.Unlock()
				if sig != nil {
					b.slot0Once.Do(func() { close(sig) })
				}
				closedByPeer := make(chan struct{})
				go func() {
					defer close(closedByPeer)
					for {
						if _, _, err := conn.ReadMessage(); err != nil {
							return
						}
					}
				}()
				select {
				case <-closedByPeer:
					return
				case <-hold:
				}
			}
		}

		_ = conn.WriteJSON(map[string]any{
			"ID":     "r-" + req.Basics.ID,
			"Result": map[string]any{"Results": results},
		})
	}))
	return b
}

func (b *countableMockBackend) setHold() (slot0Sig <-chan struct{}, release func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	hold := make(chan struct{})
	sig := make(chan struct{})
	b.holdAfter0 = hold
	b.slot0Signal = sig
	b.slot0Once = sync.Once{}
	var relOnce sync.Once
	return sig, func() {
		relOnce.Do(func() {
			b.mu.Lock()
			if b.holdAfter0 == hold {
				b.holdAfter0 = nil
			}
			b.mu.Unlock()
			close(hold)
		})
	}
}

func (b *countableMockBackend) Close() {
	b.srv.Close()
}

type sseMsg struct {
	ID    int64
	Event string
	Data  string
}

func consumeSSE(resp *http.Response, maxCount int) []sseMsg {
	sc := bufio.NewScanner(resp.Body)
	var out []sseMsg
	var cur sseMsg
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, ":") {
			continue
		}
		if line == "" {
			if cur.Event != "" || cur.Data != "" {
				out = append(out, cur)
				cur = sseMsg{}
				if maxCount > 0 && len(out) >= maxCount {
					return out
				}
			}
			continue
		}
		if strings.HasPrefix(line, "id:") {
			v, _ := strconv.ParseInt(strings.TrimSpace(line[3:]), 10, 64)
			cur.ID = v
		} else if strings.HasPrefix(line, "event:") {
			cur.Event = strings.TrimSpace(line[6:])
		} else if strings.HasPrefix(line, "data:") {
			cur.Data = strings.TrimSpace(line[5:])
		}
	}
	return out
}

// TestV02DualCallerDualBackendAcceptance proves all six v0.2 final acceptance criteria in a single run:
//  1. Concurrency peak enforcement (global=2, per-backend=1, per-principal=1/2) across two callers & two backends
//  2. Strict cross-principal permission & task isolation
//  3. Zero-speed not counted usable (completed > usable; partial / failed business status)
//  4. SSE disconnect & Last-Event-ID reconnect recovery without cancelling task
//  5. Cancellation preserving already-received slots with remote_cancel_confirmed=false
//  6. Simulated process restart recovery with ZERO backend resubmissions
func TestV02DualCallerDualBackendAcceptance(t *testing.T) {
	var globalNow, globalPeak atomic.Int32
	east := newCountableMockBackend(&globalNow, &globalPeak)
	defer east.Close()
	west := newCountableMockBackend(&globalNow, &globalPeak)
	defer west.Close()

	dbPath := filepath.Join(t.TempDir(), "db", "acceptance_v02.db")
	t.Setenv("ACC_ALICE_TOK", "acc-caller-a-token")
	t.Setenv("ACC_BOB_TOK", "acc-caller-b-token")

	startService := func() (*store.Store, *scheduler.Scheduler, *httptest.Server) {
		st, err := store.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.RecoverOnStartup(context.Background(), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		auth, err := access.NewAuthorizer([]access.PrincipalConfig{
			{
				ID:                   "alice",
				Role:                 "user",
				TokenEnv:             "ACC_ALICE_TOK",
				AllowedBackends:      []string{"east", "west"},
				AllowedModes:         []string{"ping", "speed"},
				MaxConcurrency:       2,
				MaxQueueDepth:        10,
				MaxNodesPerTask:      20,
				DailyNodeUnitLimit:   200,
				DailyWorkLimit:       2000,
				MaxDownloadDurationS: 10,
				MaxDownloadThreads:   2,
			},
			{
				ID:                 "bob",
				Role:               "user",
				TokenEnv:           "ACC_BOB_TOK",
				AllowedBackends:    []string{"east"},
				AllowedModes:       []string{"ping"},
				MaxConcurrency:     1,
				MaxQueueDepth:      5,
				MaxNodesPerTask:    10,
				DailyNodeUnitLimit: 100,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		broker := events.NewBroker(32)
		tracker := health.NewTracker(3, 2)
		sched, err := scheduler.New(st, broker, tracker, 2, []scheduler.BackendSpec{
			{
				ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping", "speed"},
				APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
				DownloadURL: "DYNAMIC:INTL", MaxDownloadDurationS: 15, MaxDownloadThreads: 4,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(east.srv.URL, "http"), Token: "east-tok"},
			},
			{
				ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping", "speed"},
				APIVersion: miaospeed.APIV2, Invoker: "1", MaxConcurrency: 1,
				DownloadURL: "DYNAMIC:INTL", MaxDownloadDurationS: 15, MaxDownloadThreads: 4,
				Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(west.srv.URL, "http"), Token: "west-tok"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()

		imp, err := importer.New(importer.Options{
			Subscription: config.SubscriptionImportConfig{
				Enabled:                   false,
				AllowedNodeDomainSuffixes: []string{"example.invalid"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := api.NewServer(api.Options{
			Store:      st,
			Authorizer: auth,
			Scheduler:  sched,
			Broker:     broker,
			HMACSecret: []byte("acceptance-v02-hmac-secret-123456"),
			Importer:   imp,
		})
		return st, sched, httptest.NewServer(srv)
	}

	callerA := &http.Client{Timeout: 5 * time.Second}
	callerB := &http.Client{Timeout: 5 * time.Second}
	call := func(c *http.Client, method, url, tok, idem, body string, hdrs map[string]string) (*http.Response, []byte) {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, url, r)
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	waitTerminal := func(c *http.Client, base, tok, id string) store.TaskSnapshot {
		deadline := time.Now().Add(5 * time.Second)
		var snap store.TaskSnapshot
		for time.Now().Before(deadline) {
			resp, b := call(c, http.MethodGet, base+"/v1/tasks/"+id, tok, "", "", nil)
			if resp.StatusCode != 200 {
				t.Fatalf("GET task %s returned %d: %s", id, resp.StatusCode, string(b))
			}
			_ = json.Unmarshal(b, &snap)
			if snap.Status.IsTerminal() {
				return snap
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("task %s did not reach terminal state (last status=%s)", id, snap.Status)
		return snap
	}

	st1, sched1, srv1 := startService()
	base1 := srv1.URL

	// --- PROOF 1 & 2: Two independent HTTP callers contending on east + parallel west, plus isolation ---
	aliceTwoBackends := `{"backend_ids":["east","west"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"a0","payload":"name: a0\ntype: trojan\nserver: a0.example.invalid\nport: 443\n"},{"name":"a1","payload":"name: a1\ntype: trojan\nserver: a1.example.invalid\nport: 443\n"}]}}`
	bobEastOnly := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"b0","payload":"name: b0\ntype: trojan\nserver: b0.example.invalid\nport: 443\n"}]}}`

	var wg sync.WaitGroup
	var aliceTaskID, bobTaskID string
	wg.Add(2)
	go func() {
		defer wg.Done()
		r, b := call(callerA, http.MethodPost, base1+"/v1/tasks", "acc-caller-a-token", "acc-p1-a", aliceTwoBackends, nil)
		if r.StatusCode != 202 {
			t.Errorf("callerA submit expected 202, got %d %s", r.StatusCode, string(b))
			return
		}
		var br store.TaskBrief
		_ = json.Unmarshal(b, &br)
		aliceTaskID = br.ID
	}()
	go func() {
		defer wg.Done()
		r, b := call(callerB, http.MethodPost, base1+"/v1/tasks", "acc-caller-b-token", "acc-p1-b", bobEastOnly, nil)
		if r.StatusCode != 202 {
			t.Errorf("callerB submit expected 202, got %d %s", r.StatusCode, string(b))
			return
		}
		var br store.TaskBrief
		_ = json.Unmarshal(b, &br)
		bobTaskID = br.ID
	}()
	wg.Wait()

	aliceSnap := waitTerminal(callerA, base1, "acc-caller-a-token", aliceTaskID)
	bobSnap := waitTerminal(callerB, base1, "acc-caller-b-token", bobTaskID)
	if aliceSnap.Status != store.TaskSucceeded || bobSnap.Status != store.TaskSucceeded {
		t.Fatalf("concurrent tasks failed: alice=%s bob=%s", aliceSnap.Status, bobSnap.Status)
	}
	if east.peakFlight.Load() > 1 || west.peakFlight.Load() > 1 || globalPeak.Load() > 2 || globalPeak.Load() < 2 {
		t.Fatalf("concurrency peak violation: east=%d west=%d global=%d (want <=1, <=1, ==2)",
			east.peakFlight.Load(), west.peakFlight.Load(), globalPeak.Load())
	}

	// Isolation: Caller B cannot see west, cannot read/cancel/stream Caller A's task.
	resp, b := call(callerB, http.MethodGet, base1+"/v1/backends", "acc-caller-b-token", "", "", nil)
	if resp.StatusCode != 200 || strings.Contains(string(b), `"west"`) {
		t.Fatalf("callerB must not see west backend: %s", string(b))
	}
	for _, tc := range []struct{ m, p string }{
		{http.MethodGet, "/v1/tasks/" + aliceTaskID},
		{http.MethodPost, "/v1/tasks/" + aliceTaskID + "/cancel"},
		{http.MethodGet, "/v1/tasks/" + aliceTaskID + "/events"},
	} {
		r, _ := call(callerB, tc.m, base1+tc.p, "acc-caller-b-token", "", "", nil)
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-principal isolation failed on %s %s: got %d, want 404", tc.m, tc.p, r.StatusCode)
		}
	}

	// --- PROOF 3: Zero-speed with valid ping is NOT usable (completed > usable -> partial / failed) ---
	mixedSpeedBody := `{"backend_ids":["east"],"mode":"speed","download":{"duration_s":3,"threads":1},"source":{"kind":"inline","nodes":[{"name":"fast-node","payload":"name: fast-node\ntype: trojan\nserver: fast.example.invalid\nport: 443\n"},{"name":"zero-speed-node","payload":"name: zero-speed-node\ntype: trojan\nserver: zero.example.invalid\nport: 443\n"}]}}`
	resp, b = call(callerA, http.MethodPost, base1+"/v1/tasks", "acc-caller-a-token", "acc-p3-mixed", mixedSpeedBody, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("mixed speed submit failed: %d %s", resp.StatusCode, string(b))
	}
	var mixedBrief store.TaskBrief
	_ = json.Unmarshal(b, &mixedBrief)
	mixedSnap := waitTerminal(callerA, base1, "acc-caller-a-token", mixedBrief.ID)
	if mixedSnap.Status != store.TaskPartial || mixedSnap.Summary.Completed != 2 || mixedSnap.Summary.Usable != 1 {
		t.Fatalf("mixed zero-speed task expected partial(completed=2,usable=1), got status=%s summary=%+v", mixedSnap.Status, mixedSnap.Summary)
	}
	if mixedSnap.Units[0].Slots[1].Usable || mixedSnap.Units[0].Slots[1].ReasonCode != "zero_download" {
		t.Fatalf("zero-speed slot must be unusable(zero_download), got %+v", mixedSnap.Units[0].Slots[1])
	}

	allZeroSpeedBody := `{"backend_ids":["east"],"mode":"speed","download":{"duration_s":3,"threads":1},"source":{"kind":"inline","nodes":[{"name":"zero-speed-only","payload":"name: zero-speed-only\ntype: trojan\nserver: zero.example.invalid\nport: 443\n"}]}}`
	resp, b = call(callerA, http.MethodPost, base1+"/v1/tasks", "acc-caller-a-token", "acc-p3-allzero", allZeroSpeedBody, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("all-zero speed submit failed: %d %s", resp.StatusCode, string(b))
	}
	var allZeroBrief store.TaskBrief
	_ = json.Unmarshal(b, &allZeroBrief)
	allZeroSnap := waitTerminal(callerA, base1, "acc-caller-a-token", allZeroBrief.ID)
	if allZeroSnap.Status != store.TaskFailed || allZeroSnap.Summary.Completed != 1 || allZeroSnap.Summary.Usable != 0 {
		t.Fatalf("all-zero speed task expected failed(completed=1,usable=0), got status=%s summary=%+v", allZeroSnap.Status, allZeroSnap.Summary)
	}

	// --- PROOF 4: SSE disconnect mid-task (does NOT cancel) + Last-Event-ID reconnect recovery ---
	slot0Sig, releaseEast := east.setHold()
	sseBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"s0","payload":"name: s0\ntype: trojan\nserver: s0.example.invalid\nport: 443\n"},{"name":"s1","payload":"name: s1\ntype: trojan\nserver: s1.example.invalid\nport: 443\n"}]}}`
	resp, b = call(callerA, http.MethodPost, base1+"/v1/tasks", "acc-caller-a-token", "acc-p4-sse", sseBody, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("sse task submit failed: %d %s", resp.StatusCode, string(b))
	}
	var sseBrief store.TaskBrief
	_ = json.Unmarshal(b, &sseBrief)
	<-slot0Sig
	time.Sleep(30 * time.Millisecond)

	ctxSSE, cancelSSE := context.WithCancel(context.Background())
	reqSSE1, _ := http.NewRequestWithContext(ctxSSE, http.MethodGet, base1+"/v1/tasks/"+sseBrief.ID+"/events", nil)
	reqSSE1.Header.Set("Authorization", "Bearer acc-caller-a-token")
	respSSE1, err := callerA.Do(reqSSE1)
	if err != nil || respSSE1.StatusCode != 200 {
		t.Fatalf("SSE open failed: err=%v resp=%v", err, respSSE1)
	}
	part1 := consumeSSE(respSSE1, 3)
	cancelSSE()
	_ = respSSE1.Body.Close()

	// Release backend after SSE client disconnects; reconnect must recover up to task.finished!
	releaseEast()
	lastID := part1[len(part1)-1].ID
	reqSSE2, _ := http.NewRequest(http.MethodGet, base1+"/v1/tasks/"+sseBrief.ID+"/events", nil)
	reqSSE2.Header.Set("Authorization", "Bearer acc-caller-a-token")
	reqSSE2.Header.Set("Last-Event-ID", strconv.FormatInt(lastID, 10))
	respSSE2, err := callerA.Do(reqSSE2)
	if err != nil || respSSE2.StatusCode != 200 {
		t.Fatalf("SSE reconnect failed: err=%v resp=%v", err, respSSE2)
	}
	part2 := consumeSSE(respSSE2, 0)
	_ = respSSE2.Body.Close()

	sseFinal := waitTerminal(callerA, base1, "acc-caller-a-token", sseBrief.ID)
	if sseFinal.Status != store.TaskSucceeded || len(part2) == 0 ||
		part2[len(part2)-1].Event != "task.finished" || part2[len(part2)-1].ID != sseFinal.Seq {
		t.Fatalf("SSE reconnect recovery mismatch: final=%+v part2=%+v", sseFinal, part2)
	}

	// --- PROOF 5: Cancellation preserves already-received slot 0 with remote_cancel_confirmed=false ---
	cancelSig, releaseCancelHold := east.setHold()
	cancelBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"c0","payload":"name: c0\ntype: trojan\nserver: c0.example.invalid\nport: 443\n"},{"name":"c1","payload":"name: c1\ntype: trojan\nserver: c1.example.invalid\nport: 443\n"}]}}`
	resp, b = call(callerA, http.MethodPost, base1+"/v1/tasks", "acc-caller-a-token", "acc-p5-cancel", cancelBody, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("cancel task submit failed: %d %s", resp.StatusCode, string(b))
	}
	var cancelBrief store.TaskBrief
	_ = json.Unmarshal(b, &cancelBrief)
	<-cancelSig
	time.Sleep(40 * time.Millisecond)

	resp, b = call(callerA, http.MethodPost, base1+"/v1/tasks/"+cancelBrief.ID+"/cancel", "acc-caller-a-token", "", "", nil)
	if resp.StatusCode != 202 {
		t.Fatalf("POST cancel expected 202, got %d %s", resp.StatusCode, string(b))
	}
	releaseCancelHold()

	cancelSnap := waitTerminal(callerA, base1, "acc-caller-a-token", cancelBrief.ID)
	if cancelSnap.Status != store.TaskCancelled || cancelSnap.Summary.Completed < 1 ||
		cancelSnap.Units[0].RemoteCancelConfirmed {
		t.Fatalf("cancel retention failed: status=%s summary=%+v remote_cancel=%v",
			cancelSnap.Status, cancelSnap.Summary, cancelSnap.Units[0].RemoteCancelConfirmed)
	}
	// Repeat cancel after terminal -> 200 without mutating state.
	resp, _ = call(callerA, http.MethodPost, base1+"/v1/tasks/"+cancelBrief.ID+"/cancel", "acc-caller-a-token", "", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("repeat terminal cancel expected 200, got %d", resp.StatusCode)
	}

	// --- PROOF 6: Simulated process restart recovers interrupted work with ZERO backend resubmits ---
	restartSig, releaseRestartHold := east.setHold()
	resp, b = call(callerA, http.MethodPost, base1+"/v1/tasks", "acc-caller-a-token", "acc-p6-restart", cancelBody, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("restart task submit failed: %d %s", resp.StatusCode, string(b))
	}
	var restartBrief store.TaskBrief
	_ = json.Unmarshal(b, &restartBrief)
	<-restartSig
	time.Sleep(30 * time.Millisecond)

	// Simulate abrupt process stop & restart against the SAME SQLite file (leaving an interrupted task).
	srv1.Close()
	_ = sched1.Shutdown(context.Background())
	_ = st1.Close()
	releaseRestartHold()

	// Also plant a freshly queued task in SQLite to simulate a queued crash before restart.
	rawSt, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	queuedAdm, err := rawSt.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID:        "bob",
		IdemHash:       "queued-crash-idem",
		RequestHash:    "queued-crash-req",
		Mode:           "ping",
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"q0"},
		PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "inline"},
		Limits:         store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rawSt.Close()

	eastDialsBeforeRestart := east.dials.Load()
	westDialsBeforeRestart := west.dials.Load()

	st2, sched2, srv2 := startService()
	defer func() {
		srv2.Close()
		_ = sched2.Shutdown(context.Background())
		_ = st2.Close()
	}()
	base2 := srv2.URL

	// Allow scheduler loop time to tick — MUST produce ZERO backend dials!
	time.Sleep(120 * time.Millisecond)
	if east.dials.Load() != eastDialsBeforeRestart || west.dials.Load() != westDialsBeforeRestart {
		t.Fatalf("process restart triggered unexpected backend resubmission: east %d->%d west %d->%d",
			eastDialsBeforeRestart, east.dials.Load(), westDialsBeforeRestart, west.dials.Load())
	}

	// Previously completed tasks remain unchanged after restart.
	afterAlice := waitTerminal(callerA, base2, "acc-caller-a-token", aliceTaskID)
	if afterAlice.Status != store.TaskSucceeded || afterAlice.Summary.Usable != 4 {
		t.Fatalf("completed task mutated across restart: %+v", afterAlice)
	}
	// Pre-crash queued task is recovered cleanly to interrupted.
	afterQueued := waitTerminal(callerB, base2, "acc-caller-b-token", queuedAdm.Task.ID)
	if afterQueued.Status != store.TaskInterrupted || afterQueued.ReasonCode != "process_restarted" {
		t.Fatalf("queued task not recovered to interrupted: status=%s reason=%s", afterQueued.Status, afterQueued.ReasonCode)
	}
	// Pre-crash running task is also terminal (interrupted) after shutdown/restart.
	afterRunning := waitTerminal(callerA, base2, "acc-caller-a-token", restartBrief.ID)
	if afterRunning.Status != store.TaskInterrupted {
		t.Fatalf("running task expected interrupted across shutdown/restart, got %s", afterRunning.Status)
	}
}

func TestSyntheticServeConfigExampleParsesCleanly(t *testing.T) {
	t.Setenv("KOIGO_HMAC_SECRET", "synthetic-only-hmac-secret-at-least-16-chars")
	t.Setenv("KOIGO_ALICE_TOKEN", "synthetic-only-alice-token")
	t.Setenv("KOIGO_BOB_TOKEN", "synthetic-only-bob-token")
	t.Setenv("KOIGO_BACKEND_EAST_TOKEN", "synthetic-only-east-token")
	t.Setenv("KOIGO_BACKEND_WEST_TOKEN", "synthetic-only-west-token")

	examplePath := filepath.Join("..", "..", "examples", "serve.synthetic.yaml")
	cfg, err := config.LoadServeFile(examplePath)
	if err != nil {
		t.Fatalf("examples/serve.synthetic.yaml failed to load: %v", err)
	}
	if _, err := access.NewAuthorizer(cfg.Principals); err != nil {
		t.Fatalf("examples/serve.synthetic.yaml principals invalid: %v", err)
	}
	if _, err := importer.New(importer.Options{
		Subscription:      cfg.SubscriptionImport,
		SubStore:          cfg.SubStore,
		SubStoreAuthToken: cfg.SubStoreAuthToken,
	}); err != nil {
		t.Fatalf("examples/serve.synthetic.yaml importer invalid: %v", err)
	}
}
