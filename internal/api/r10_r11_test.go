package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/gorilla/websocket"
)

// TestCanonicalIdempotencyDigestUnambiguousR10 verifies R10:
// Length-prefixed encoding prevents collisions across embedded NUL bytes, commas in backend IDs,
// node split boundaries, and reordering, while returning 200 on exact replay and 409 on conflict.
func TestCanonicalIdempotencyDigestUnambiguousR10(t *testing.T) {
	secret := []byte("r10-hmac-secret-at-least-16-bytes")

	// 1. store.HMACHash must distinguish embedded NUL bytes and arity boundaries.
	h1 := store.HMACHash(secret, "a\x00b", "c")
	h2 := store.HMACHash(secret, "a", "b\x00c")
	if h1 == h2 {
		t.Fatalf("HMACHash collided across NUL boundary: %s", h1)
	}
	h3 := store.HMACHash(secret, "a,b")
	h4 := store.HMACHash(secret, "a", "b")
	if h3 == h4 {
		t.Fatalf("HMACHash collided across comma vs multi-arg: %s", h3)
	}

	// 2. computeCanonicalRequestHash must distinguish backend comma boundaries, ordering, and node field boundaries.
	srcA := &taskSource{Kind: "inline", Nodes: []inlineNode{{Name: "a\x00b", Payload: "c"}}}
	srcB := &taskSource{Kind: "inline", Nodes: []inlineNode{{Name: "a", Payload: "b\x00c"}}}
	r1 := computeCanonicalRequestHash(secret, "alice", "ping", []string{"east,west"}, 0, 0, srcA)
	r2 := computeCanonicalRequestHash(secret, "alice", "ping", []string{"east", "west"}, 0, 0, srcA)
	if r1 == r2 {
		t.Fatalf("request hash collided for backend [east,west] vs [east, west]")
	}
	r3 := computeCanonicalRequestHash(secret, "alice", "ping", []string{"east", "west"}, 0, 0, srcA)
	r4 := computeCanonicalRequestHash(secret, "alice", "ping", []string{"west", "east"}, 0, 0, srcA)
	if r3 == r4 {
		t.Fatalf("request hash failed to preserve backend order")
	}
	r5 := computeCanonicalRequestHash(secret, "alice", "ping", []string{"east"}, 0, 0, srcA)
	r6 := computeCanonicalRequestHash(secret, "alice", "ping", []string{"east"}, 0, 0, srcB)
	if r5 == r6 {
		t.Fatalf("request hash collided for node name/payload NUL boundary")
	}

	// 3. End-to-end HTTP verification: exact replay -> 200 (quota charged once), reordered backend_ids -> 409!
	env := newAPITestEnv(t, 16, 15*time.Second, false)
	defer env.Close()
	base := env.httpServer.URL

	bodyEW := `{"backend_ids":["east","west"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"n0","payload":"name: n0\ntype: trojan\nserver: n0.example.invalid\nport: 443\n"}]}}`
	bodyWE := `{"backend_ids":["west","east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"n0","payload":"name: n0\ntype: trojan\nserver: n0.example.invalid\nport: 443\n"}]}}`

	resp1, _ := doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "r10-idem", bodyEW, nil)
	if resp1.StatusCode != http.StatusAccepted {
		t.Fatalf("initial submit expected 202, got %d", resp1.StatusCode)
	}
	resp2, _ := doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "r10-idem", bodyEW, nil)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("exact replay expected 200, got %d", resp2.StatusCode)
	}
	resp3, _ := doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "r10-idem", bodyWE, nil)
	if resp3.StatusCode != http.StatusConflict {
		t.Fatalf("reordered backend_ids with same Idempotency-Key expected 409, got %d", resp3.StatusCode)
	}
}

// blockingSSEWriter simulates a stalled TCP socket whose Write blocks until SetWriteDeadline expires,
// proving R11 bounded handler exit and goroutine reclamation under actual write blocking.
type blockingSSEWriter struct {
	mu           sync.Mutex
	hdr          http.Header
	status       int
	writeCalls   int
	blockAfterN  int
	deadline     time.Time
	writtenBytes int
}

func newBlockingSSEWriter(blockAfterN int) *blockingSSEWriter {
	return &blockingSSEWriter{
		hdr:         make(http.Header),
		blockAfterN: blockAfterN,
	}
}

func (b *blockingSSEWriter) Header() http.Header { return b.hdr }

func (b *blockingSSEWriter) WriteHeader(code int) {
	b.mu.Lock()
	b.status = code
	b.mu.Unlock()
}

func (b *blockingSSEWriter) Flush() {}

func (b *blockingSSEWriter) SetWriteDeadline(t time.Time) error {
	b.mu.Lock()
	b.deadline = t
	b.mu.Unlock()
	return nil
}

func (b *blockingSSEWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.writeCalls++
	callNum := b.writeCalls
	dl := b.deadline
	b.mu.Unlock()

	if callNum > b.blockAfterN {
		if dl.IsZero() {
			// No deadline set -> would block forever! Wait up to 3s and fail clearly.
			time.Sleep(3 * time.Second)
			return 0, errors.New("write blocked without deadline")
		}
		wait := time.Until(dl)
		if wait > 0 {
			time.Sleep(wait)
		}
		return 0, context.DeadlineExceeded
	}
	b.mu.Lock()
	b.writtenBytes += len(p)
	b.mu.Unlock()
	return len(p), nil
}

// TestSSEBlockedWriteExitsWithinBoundedDeadlineAndHealthyStreamOutlivesWriteTimeoutR11 verifies R11:
//  1. When an SSE write actually blocks on a stalled socket, the handler exits within sseWriteTimeout,
//     reclaims its goroutine, does NOT cancel the task, and a reconnect recovers the full stream.
//  2. A healthy long-lived SSE stream lasting longer than sseWriteTimeout stays open across heartbeats
//     because the write deadline is cleared after each flush (no fixed total stream lifetime).
func TestSSEBlockedWriteExitsWithinBoundedDeadlineAndHealthyStreamOutlivesWriteTimeoutR11(t *testing.T) {
	t.Setenv("R11_ALICE", "r11-alice-token")
	holdWS := make(chan struct{})
	firstSent := make(chan struct{})
	var firstOnce sync.Once
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		slots := make([]miaospeed.SlaveEntrySlot, 0, len(req.Nodes))
		for i, n := range req.Nodes {
			sl := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: n.Name, Type: "Trojan"},
				InvokeDuration: 20,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":20}`}},
			}
			slots = append(slots, sl)
			_ = conn.WriteJSON(map[string]any{"ID": "r-" + req.Basics.ID, "Progress": map[string]any{"Index": i, "Queuing": 0, "Record": sl}})
			if i == 0 {
				firstOnce.Do(func() { close(firstSent) })
				<-holdWS
			}
		}
		_ = conn.WriteJSON(map[string]any{"ID": "r-" + req.Basics.ID, "Result": map[string]any{"Results": slots}})
	}))
	defer wsSrv.Close()

	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "db", "r11.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	auth, err := access.NewAuthorizer([]access.PrincipalConfig{{
		ID: "alice", Role: "user", TokenEnv: "R11_ALICE",
		AllowedBackends: []string{"east"}, AllowedModes: []string{"ping"},
		MaxConcurrency: 2, MaxQueueDepth: 10, MaxNodesPerTask: 10, DailyNodeUnitLimit: 100,
	}})
	if err != nil {
		t.Fatal(err)
	}
	broker := events.NewBroker(16)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, 2, []scheduler.BackendSpec{{
		ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
		APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
		Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsSrv.URL, "http"), Token: "tok"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer func() { _ = sched.Shutdown(context.Background()) }()

	// Small SSEWriteTimeout (90ms) + fast SSEHeartbeat (40ms) to test BOTH bounded write exit AND long-lived stream survival!
	srv := NewServer(Options{
		Store:           st,
		Authorizer:      auth,
		Scheduler:       sched,
		Broker:          broker,
		HMACSecret:      []byte("r11-hmac-secret-at-least-16-bytes"),
		SSEHeartbeat:    40 * time.Millisecond,
		SSEWriteTimeout: 90 * time.Millisecond,
	})
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()

	body := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"n0","payload":"name: n0\ntype: trojan\nserver: n0.example.invalid\nport: 443\n"},{"name":"n1","payload":"name: n1\ntype: trojan\nserver: n1.example.invalid\nport: 443\n"}]}}`
	resp, b := doReq(t, http.MethodPost, httpSrv.URL+"/v1/tasks", "r11-alice-token", "r11-t1", body, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("submit failed: %d %s", resp.StatusCode, string(b))
	}
	var brief store.TaskBrief
	_ = json.Unmarshal(b, &brief)

	<-firstSent
	time.Sleep(30 * time.Millisecond)

	// 1. Stalled writer: allow 1 write (task.created), then block on the 2nd write -> MUST exit within bounded deadline!
	bw := newBlockingSSEWriter(1)
	reqBlocked := httptest.NewRequest(http.MethodGet, "/v1/tasks/"+brief.ID+"/events", nil)
	reqBlocked.Header.Set("Authorization", "Bearer r11-alice-token")

	handlerDone := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(handlerDone)
		srv.ServeHTTP(bw, reqBlocked)
	}()
	select {
	case <-handlerDone:
		elapsed := time.Since(start)
		if elapsed > 1*time.Second {
			t.Fatalf("blocked SSE handler took too long to exit: %v", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("R11 failure: blocked SSE handler goroutine did not exit within bounded write deadline")
	}

	// 2. Healthy long-lived SSE stream open for > 220ms (> 2.4x SSEWriteTimeout=90ms) across heartbeats MUST stay alive!
	reqHealthy, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/v1/tasks/"+brief.ID+"/events", nil)
	reqHealthy.Header.Set("Authorization", "Bearer r11-alice-token")
	reqHealthy.Header.Set("Last-Event-ID", "1")
	respHealthy, err := http.DefaultClient.Do(reqHealthy)
	if err != nil || respHealthy.StatusCode != 200 {
		t.Fatalf("healthy SSE reconnect failed: err=%v resp=%v", err, respHealthy)
	}
	// Hold backend open for 240ms (> 2.5x SSEWriteTimeout) so multiple keepalive heartbeats flow cleanly!
	go func() {
		time.Sleep(240 * time.Millisecond)
		close(holdWS)
	}()
	msgs, comments := readSSEStream(respHealthy, 0)
	_ = respHealthy.Body.Close()

	if comments < 2 {
		t.Fatalf("expected healthy SSE stream to survive across >=2 keepalive heartbeats beyond single write timeout, got comments=%d", comments)
	}
	if len(msgs) == 0 || msgs[len(msgs)-1].Event != "task.finished" {
		t.Fatalf("healthy SSE stream did not reach task.finished after outliving write timeout: msgs=%+v", msgs)
	}
	// Verify task was NOT cancelled by the stalled reader disconnecting, and reconnect seq matches final snapshot!
	snap, err := st.GetTaskSnapshot(context.Background(), "alice", brief.ID)
	if err != nil || snap.Status != store.TaskSucceeded || msgs[len(msgs)-1].ID != snap.Seq {
		t.Fatalf("final task snapshot mismatch: err=%v snap=%+v lastID=%s", err, snap, strconv.FormatInt(msgs[len(msgs)-1].ID, 10))
	}
}
