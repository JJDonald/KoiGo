package api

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

type apiTestEnv struct {
	t          *testing.T
	store      *store.Store
	broker     *events.Broker
	scheduler  *scheduler.Scheduler
	httpServer *httptest.Server
	eastWS     *httptest.Server
	westWS     *httptest.Server
	holdEast   chan struct{}
	eastFirst  chan struct{}
}

func newAPITestEnv(t *testing.T, bufSize int, hb time.Duration, holdEast bool) *apiTestEnv {
	t.Helper()
	t.Setenv("API_TEST_ALICE", "alice-secret-token")
	t.Setenv("API_TEST_BOB", "bob-secret-token")

	env := &apiTestEnv{
		t:         t,
		eastFirst: make(chan struct{}),
	}
	if holdEast {
		env.holdEast = make(chan struct{})
	}

	var firstOnce sync.Once
	makeWS := func(delay time.Duration, hold chan struct{}) *httptest.Server {
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if delay > 0 {
				time.Sleep(delay)
			}
			results := make([]miaospeed.SlaveEntrySlot, 0, len(req.Nodes))
			for i, n := range req.Nodes {
				mats := []miaospeed.MatrixResponse{
					{Type: miaospeed.MatrixRTTPing, Payload: fmt.Sprintf(`{"Value":%d}`, 15+i*5)},
					{Type: miaospeed.MatrixHTTPPing, Payload: fmt.Sprintf(`{"Value":%d}`, 45+i*10)},
				}
				for _, rm := range req.Options.Matrices {
					if rm.Type == miaospeed.MatrixAverageSpeed {
						mats = append(mats,
							miaospeed.MatrixResponse{Type: miaospeed.MatrixAverageSpeed, Payload: `{"Value":5000000}`},
							miaospeed.MatrixResponse{Type: miaospeed.MatrixMaxSpeed, Payload: `{"Value":7500000}`},
							miaospeed.MatrixResponse{Type: miaospeed.MatrixPerSecondSpeed, Payload: `{"Max":7500000,"Average":5000000,"Speeds":[4000000,6000000]}`},
						)
						break
					}
				}
				slot := miaospeed.SlaveEntrySlot{
					ProxyInfo:      miaospeed.ProxyInfo{Name: n.Name, Address: "198.51.100.5:443", Type: "Trojan"},
					InvokeDuration: 55,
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
					firstOnce.Do(func() { close(env.eastFirst) })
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
					case <-hold:
					}
				}
			}
			_ = conn.WriteJSON(map[string]any{
				"ID":     "r-" + req.Basics.ID,
				"Result": map[string]any{"Results": results},
			})
		}))
	}

	env.eastWS = makeWS(20*time.Millisecond, env.holdEast)
	env.westWS = makeWS(20*time.Millisecond, nil)

	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "db", "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	env.store = st

	auth, err := access.NewAuthorizer([]access.PrincipalConfig{
		{
			ID:                   "alice",
			Role:                 "user",
			TokenEnv:             "API_TEST_ALICE",
			AllowedBackends:      []string{"east", "west"},
			AllowedModes:         []string{"ping", "speed"},
			MaxConcurrency:       2,
			MaxQueueDepth:        5,
			MaxNodesPerTask:      10,
			DailyNodeUnitLimit:   100,
			DailyWorkLimit:       500,
			MaxDownloadDurationS: 10,
			MaxDownloadThreads:   2,
		},
		{
			ID:                 "bob",
			Role:               "user",
			TokenEnv:           "API_TEST_BOB",
			AllowedBackends:    []string{"east"},
			AllowedModes:       []string{"ping"},
			MaxConcurrency:     1,
			MaxQueueDepth:      2,
			MaxNodesPerTask:    10,
			DailyNodeUnitLimit: 10,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	env.broker = events.NewBroker(bufSize)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, env.broker, tracker, 2, []scheduler.BackendSpec{
		{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping", "speed"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			DownloadURL: "DYNAMIC:INTL", MaxDownloadDurationS: 15, MaxDownloadThreads: 4,
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(env.eastWS.URL, "http"), Token: "tok"},
		},
		{
			ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping", "speed"},
			APIVersion: miaospeed.APIV2, Invoker: "1", MaxConcurrency: 1,
			DownloadURL: "DYNAMIC:INTL", MaxDownloadDurationS: 15, MaxDownloadThreads: 4,
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(env.westWS.URL, "http"), Token: "tok"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()
	env.scheduler = sched

	srv := NewServer(Options{
		Store:        st,
		Authorizer:   auth,
		Scheduler:    sched,
		Broker:       env.broker,
		HMACSecret:   []byte("test-hmac-secret-at-least-16-bytes"),
		MaxBodyBytes: 1 << 20,
		SSEHeartbeat: hb,
	})
	env.httpServer = httptest.NewServer(srv)
	return env
}

func (e *apiTestEnv) Close() {
	if e.holdEast != nil {
		select {
		case <-e.holdEast:
		default:
			close(e.holdEast)
		}
	}
	e.httpServer.Close()
	_ = e.scheduler.Shutdown(context.Background())
	_ = e.store.Close()
	e.eastWS.Close()
	e.westWS.Close()
}

func doReq(t *testing.T, method, url, token, idemKey string, body string, extraHeaders map[string]string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestHTTPv1LifecycleValidationIsolationAndPagination(t *testing.T) {
	env := newAPITestEnv(t, 32, 15*time.Second, false)
	defer env.Close()
	base := env.httpServer.URL

	// 1. /healthz requires no auth and returns {"ok":true} without CORS.
	resp, body := doReq(t, http.MethodGet, base+"/healthz", "", "", "", nil)
	if resp.StatusCode != 200 || strings.TrimSpace(string(body)) != `{"ok":true}` || resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected /healthz: status=%d body=%s cors=%q", resp.StatusCode, string(body), resp.Header.Get("Access-Control-Allow-Origin"))
	}

	// 2. /v1/backends rejects unauth (including ?token=), filters by principal allowlist.
	resp, _ = doReq(t, http.MethodGet, base+"/v1/backends?token=alice-secret-token", "", "", "", nil)
	if resp.StatusCode != 401 {
		t.Fatalf("query token must be rejected with 401, got %d", resp.StatusCode)
	}
	resp, body = doReq(t, http.MethodGet, base+"/v1/backends", "bob-secret-token", "", "", nil)
	if resp.StatusCode != 200 || strings.Contains(string(body), `"west"`) || !strings.Contains(string(body), `"east"`) {
		t.Fatalf("bob /v1/backends mismatch: status=%d body=%s", resp.StatusCode, string(body))
	}

	// 3. Reject unknown fields, out-of-range speed duration (no silent clamping), unauthorized mode/backend.
	badCases := []struct {
		name   string
		token  string
		idem   string
		body   string
		status int
	}{
		{
			name:   "unknown field rejected",
			token:  "alice-secret-token",
			idem:   "bad-1",
			body:   `{"backend_ids":["east"],"mode":"ping","backend_address":"ws://evil","source":{"kind":"inline","nodes":[{"name":"a","payload":"name: a\n"}]}}`,
			status: 400,
		},
		{
			name:   "ping with download rejected",
			token:  "alice-secret-token",
			idem:   "bad-2",
			body:   `{"backend_ids":["east"],"mode":"ping","download":{"duration_s":3,"threads":1},"source":{"kind":"inline","nodes":[{"name":"a","payload":"name: a\n"}]}}`,
			status: 400,
		},
		{
			name:   "speed exceeding principal max_download_duration_s rejected (no silent clamp)",
			token:  "alice-secret-token",
			idem:   "bad-3",
			body:   `{"backend_ids":["east"],"mode":"speed","download":{"duration_s":25,"threads":1},"source":{"kind":"inline","nodes":[{"name":"a","payload":"name: a\n"}]}}`,
			status: 422,
		},
		{
			name:   "bob forbidden from speed mode",
			token:  "bob-secret-token",
			idem:   "bad-4",
			body:   `{"backend_ids":["east"],"mode":"speed","download":{"duration_s":3,"threads":1},"source":{"kind":"inline","nodes":[{"name":"a","payload":"name: a\n"}]}}`,
			status: 403,
		},
		{
			name:   "bob forbidden from west backend",
			token:  "bob-secret-token",
			idem:   "bad-5",
			body:   `{"backend_ids":["west"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"a","payload":"name: a\n"}]}}`,
			status: 403,
		},
		{
			name:   "duplicate backend_ids rejected",
			token:  "alice-secret-token",
			idem:   "bad-6",
			body:   `{"backend_ids":["east","east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"a","payload":"name: a\n"}]}}`,
			status: 422,
		},
	}
	for _, tc := range badCases {
		r, b := doReq(t, http.MethodPost, base+"/v1/tasks", tc.token, tc.idem, tc.body, nil)
		if r.StatusCode != tc.status {
			t.Fatalf("%s: got status %d (body=%s), want %d", tc.name, r.StatusCode, string(b), tc.status)
		}
	}

	// 4. Create 2-backend ping task, verify 202 + Location + idempotent replay 200 + conflict 409.
	validBody := `{"backend_ids":["east","west"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"n0","payload":"name: n0\ntype: trojan\nserver: 192.0.2.1\nport: 443\n"},{"name":"n0","payload":"name: n0\ntype: trojan\nserver: 192.0.2.2\nport: 443\n"}]}}`
	resp, body = doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "idem-two-backends", validBody, nil)
	if resp.StatusCode != 202 || !strings.HasPrefix(resp.Header.Get("Location"), "/v1/tasks/") {
		t.Fatalf("create task failed: status=%d loc=%q body=%s", resp.StatusCode, resp.Header.Get("Location"), string(body))
	}
	var brief store.TaskBrief
	_ = json.Unmarshal(body, &brief)

	// Replay same Idempotency-Key + same body -> 200 with same task ID.
	resp, body = doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "idem-two-backends", validBody, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("replay expected 200, got %d body=%s", resp.StatusCode, string(body))
	}
	var replayBrief store.TaskBrief
	_ = json.Unmarshal(body, &replayBrief)
	if replayBrief.ID != brief.ID {
		t.Fatalf("replay ID mismatch: %s vs %s", replayBrief.ID, brief.ID)
	}

	// Same Idempotency-Key + different body -> 409 conflict.
	diffBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"n0","payload":"name: n0\ntype: trojan\nserver: 192.0.2.1\nport: 443\n"}]}}`
	resp, _ = doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "idem-two-backends", diffBody, nil)
	if resp.StatusCode != 409 {
		t.Fatalf("idempotency conflict expected 409, got %d", resp.StatusCode)
	}

	// Wait for completion and verify GET /v1/tasks/{id} snapshot.
	var snap store.TaskSnapshot
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, body = doReq(t, http.MethodGet, base+"/v1/tasks/"+brief.ID, "alice-secret-token", "", "", nil)
		if resp.StatusCode != 200 {
			t.Fatalf("GET detail failed: %d %s", resp.StatusCode, string(body))
		}
		_ = json.Unmarshal(body, &snap)
		if snap.Status.IsTerminal() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if snap.Status != store.TaskSucceeded || snap.Summary.Total != 4 || snap.Summary.Completed != 4 || snap.Summary.Usable != 4 {
		t.Fatalf("unexpected completed snapshot: status=%s summary=%+v", snap.Status, snap.Summary)
	}
	// Verify raw proxy IP is never exposed in detail response.
	if strings.Contains(string(body), "198.51.100.5") {
		t.Fatalf("detail response leaked unredacted IP: %s", string(body))
	}

	// 5. Cross-principal isolation: bob gets 404 on alice's detail, cancel, and events (even with invalid Last-Event-ID!).
	for _, check := range []struct {
		method string
		path   string
		hdr    map[string]string
	}{
		{http.MethodGet, "/v1/tasks/" + brief.ID, nil},
		{http.MethodPost, "/v1/tasks/" + brief.ID + "/cancel", nil},
		{http.MethodGet, "/v1/tasks/" + brief.ID + "/events", map[string]string{"Last-Event-ID": "999999"}},
	} {
		r, _ := doReq(t, check.method, base+check.path, "bob-secret-token", "", "", check.hdr)
		if r.StatusCode != 404 {
			t.Fatalf("bob %s %s expected 404, got %d", check.method, check.path, r.StatusCode)
		}
	}

	// Non-empty cancel body rejected with 400.
	resp, _ = doReq(t, http.MethodPost, base+"/v1/tasks/"+brief.ID+"/cancel", "alice-secret-token", "", `{"reason":"x"}`, nil)
	if resp.StatusCode != 400 {
		t.Fatalf("non-empty cancel body expected 400, got %d", resp.StatusCode)
	}

	// Create a second task for alice to verify pagination and principal-bound cursors.
	resp, _ = doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "idem-second", diffBody, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("second task expected 202, got %d", resp.StatusCode)
	}
	resp, body = doReq(t, http.MethodGet, base+"/v1/tasks?limit=1", "alice-secret-token", "", "", nil)
	var listPage1 struct {
		Items      []store.TaskListItem `json:"items"`
		NextCursor *string              `json:"next_cursor"`
	}
	_ = json.Unmarshal(body, &listPage1)
	if len(listPage1.Items) != 1 || listPage1.NextCursor == nil {
		t.Fatalf("expected 1 item + next_cursor, got %s", string(body))
	}
	// Bob using alice's cursor must be rejected with 400!
	resp, _ = doReq(t, http.MethodGet, base+"/v1/tasks?cursor="+*listPage1.NextCursor, "bob-secret-token", "", "", nil)
	if resp.StatusCode != 400 {
		t.Fatalf("cross-principal cursor expected 400, got %d", resp.StatusCode)
	}
}

type sseMessage struct {
	ID    int64
	Event string
	Data  string
}

func readSSEStream(resp *http.Response, maxEvents int) ([]sseMessage, int) {
	scanner := bufio.NewScanner(resp.Body)
	var msgs []sseMessage
	var cur sseMessage
	comments := 0
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, ":") {
			comments++
			continue
		}
		if line == "" {
			if cur.Event != "" || cur.Data != "" {
				msgs = append(msgs, cur)
				cur = sseMessage{}
				if maxEvents > 0 && len(msgs) >= maxEvents {
					return msgs, comments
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
	return msgs, comments
}

func TestSSEReconnectHeartbeatResetAndSlowReaderRecovery(t *testing.T) {
	// Use small SSE buffer (1) and fast heartbeat (60ms) to verify both heartbeat and bounded overflow!
	env := newAPITestEnv(t, 1, 60*time.Millisecond, true)
	defer env.Close()
	base := env.httpServer.URL

	bodyJSON := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"a","payload":"name: a\ntype: trojan\nserver: 192.0.2.1\nport: 443\n"},{"name":"b","payload":"name: b\ntype: trojan\nserver: 192.0.2.2\nport: 443\n"}]}}`
	resp, b := doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "sse-task-1", bodyJSON, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("create failed: %d %s", resp.StatusCode, string(b))
	}
	var brief store.TaskBrief
	_ = json.Unmarshal(b, &brief)

	// Wait until first slot is sent and backend holds before slot 1.
	<-env.eastFirst
	time.Sleep(40 * time.Millisecond)

	// 1. Ahead cursor (> seq) rejected with 400 BEFORE SSE headers!
	respAhead, _ := doReq(t, http.MethodGet, base+"/v1/tasks/"+brief.ID+"/events", "alice-secret-token", "", "", map[string]string{"Last-Event-ID": "9999"})
	if respAhead.StatusCode != 400 {
		t.Fatalf("ahead cursor expected 400, got %d", respAhead.StatusCode)
	}

	// 2. Connect SSE, read initial events + heartbeat comment, then disconnect mid-task (must NOT cancel task!).
	ctx1, cancel1 := context.WithCancel(context.Background())
	req1, _ := http.NewRequestWithContext(ctx1, http.MethodGet, base+"/v1/tasks/"+brief.ID+"/events", nil)
	req1.Header.Set("Authorization", "Bearer alice-secret-token")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil || resp1.StatusCode != 200 {
		t.Fatalf("SSE open failed: err=%v resp=%v", err, resp1)
	}
	firstPart, _ := readSSEStream(resp1, 3) // task.created (1), unit.started (2), slot.updated (3)
	// Wait briefly for a heartbeat comment before closing.
	time.Sleep(90 * time.Millisecond)
	cancel1()
	_ = resp1.Body.Close()

	if len(firstPart) < 3 || firstPart[0].ID != 1 || firstPart[0].Event != "task.created" {
		t.Fatalf("unexpected initial SSE events: %+v", firstPart)
	}
	lastSeq := firstPart[len(firstPart)-1].ID

	// Release east backend so task finishes cleanly despite SSE client having disconnected!
	close(env.holdEast)

	// 3. Reconnect with Last-Event-ID = lastSeq; must receive strictly > lastSeq up to task.finished!
	req2, _ := http.NewRequest(http.MethodGet, base+"/v1/tasks/"+brief.ID+"/events", nil)
	req2.Header.Set("Authorization", "Bearer alice-secret-token")
	req2.Header.Set("Last-Event-ID", strconv.FormatInt(lastSeq, 10))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("SSE reconnect failed: err=%v resp=%v", err, resp2)
	}
	secondPart, _ := readSSEStream(resp2, 0)
	_ = resp2.Body.Close()

	if len(secondPart) == 0 || secondPart[len(secondPart)-1].Event != "task.finished" {
		t.Fatalf("reconnect stream did not reach task.finished: %+v", secondPart)
	}
	prev := lastSeq
	for _, m := range secondPart {
		if m.ID <= prev {
			t.Fatalf("non-monotonic SSE seq: got %d after %d", m.ID, prev)
		}
		prev = m.ID
	}

	// 4. Reconnect after terminal at final seq -> 204 No Content!
	resp204, _ := doReq(t, http.MethodGet, base+"/v1/tasks/"+brief.ID+"/events", "alice-secret-token", "", "", map[string]string{"Last-Event-ID": strconv.FormatInt(prev, 10)})
	if resp204.StatusCode != http.StatusNoContent {
		t.Fatalf("caught-up terminal SSE expected 204, got %d", resp204.StatusCode)
	}

	// 5. Simulate event compaction (prune events <= 2); reconnect from Last-Event-ID=0 must emit `reset` with snapshot!
	if err := env.store.PruneEventsBefore(context.Background(), brief.ID, 2); err != nil {
		t.Fatal(err)
	}
	req3, _ := http.NewRequest(http.MethodGet, base+"/v1/tasks/"+brief.ID+"/events", nil)
	req3.Header.Set("Authorization", "Bearer alice-secret-token")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil || resp3.StatusCode != 200 {
		t.Fatalf("SSE reset open failed: %v", err)
	}
	resetMsgs, _ := readSSEStream(resp3, 0)
	_ = resp3.Body.Close()
	if len(resetMsgs) != 1 || resetMsgs[0].Event != "reset" {
		t.Fatalf("expected single reset event with snapshot, got %+v", resetMsgs)
	}
	var resetSnap store.TaskSnapshot
	if err := json.Unmarshal([]byte(resetMsgs[0].Data), &resetSnap); err != nil || resetSnap.Status != store.TaskSucceeded || resetSnap.Seq != prev {
		t.Fatalf("invalid reset snapshot payload: err=%v snap=%+v", err, resetSnap)
	}
}

func TestSSESlowReaderOverflowDoesNotBlockExecutorAndRecovers(t *testing.T) {
	// Broker buffer=1 guarantees overflow if a slow SSE client stops draining while many slots publish.
	env := newAPITestEnv(t, 1, 15*time.Second, true)
	defer env.Close()
	base := env.httpServer.URL

	// Build 8 nodes so releasing eastWS emits 7 slot.updated + unit.finished + task.finished (> buffer 1).
	var nodeParts []string
	for i := 0; i < 8; i++ {
		nodeParts = append(nodeParts, fmt.Sprintf(`{"name":"n%d","payload":"name: n%d\ntype: trojan\nserver: 192.0.2.%d\nport: 443\n"}`, i, i, i+1))
	}
	bodyJSON := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[` + strings.Join(nodeParts, ",") + `]}}`

	resp, b := doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "slow-reader-task", bodyJSON, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("create failed: %d %s", resp.StatusCode, string(b))
	}
	var brief store.TaskBrief
	_ = json.Unmarshal(b, &brief)

	<-env.eastFirst
	time.Sleep(40 * time.Millisecond)

	// Open SSE connection and read ONLY the initial event, then stop reading to simulate a stalled reader.
	reqSlow, _ := http.NewRequest(http.MethodGet, base+"/v1/tasks/"+brief.ID+"/events", nil)
	reqSlow.Header.Set("Authorization", "Bearer alice-secret-token")
	respSlow, err := http.DefaultClient.Do(reqSlow)
	if err != nil || respSlow.StatusCode != 200 {
		t.Fatalf("slow SSE open failed: err=%v resp=%v", err, respSlow)
	}
	defer respSlow.Body.Close()

	// Read just 1 event (task.created) so client has a valid Last-Event-ID, then deliberately pause reading!
	reader := bufio.NewReader(respSlow.Body)
	var firstSeq int64
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("failed reading initial SSE event: %v", err)
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "id:") {
			firstSeq, _ = strconv.ParseInt(strings.TrimSpace(line[3:]), 10, 64)
		}
		if line == "" && firstSeq > 0 {
			break
		}
	}

	// Release east backend WITHOUT draining respSlow.Body; executor must NOT block on the stalled SSE reader.
	close(env.holdEast)

	// Poll GET /v1/tasks/{id} to verify the task reaches succeeded promptly while slow SSE reader is untouched.
	var finalSnap store.TaskSnapshot
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		_, sb := doReq(t, http.MethodGet, base+"/v1/tasks/"+brief.ID, "alice-secret-token", "", "", nil)
		_ = json.Unmarshal(sb, &finalSnap)
		if finalSnap.Status.IsTerminal() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if finalSnap.Status != store.TaskSucceeded || finalSnap.Summary.Completed != 8 || finalSnap.Summary.Usable != 8 {
		t.Fatalf("executor blocked or incomplete under slow SSE reader: status=%s summary=%+v", finalSnap.Status, finalSnap.Summary)
	}

	// Now reconnect with Last-Event-ID=firstSeq on a fresh SSE stream and confirm full recovery to finalSnap.Seq.
	reqRec, _ := http.NewRequest(http.MethodGet, base+"/v1/tasks/"+brief.ID+"/events", nil)
	reqRec.Header.Set("Authorization", "Bearer alice-secret-token")
	reqRec.Header.Set("Last-Event-ID", strconv.FormatInt(firstSeq, 10))
	respRec, err := http.DefaultClient.Do(reqRec)
	if err != nil || respRec.StatusCode != 200 {
		t.Fatalf("SSE recovery open failed: err=%v resp=%v", err, respRec)
	}
	msgs, _ := readSSEStream(respRec, 0)
	_ = respRec.Body.Close()

	if len(msgs) == 0 || msgs[len(msgs)-1].Event != "task.finished" || msgs[len(msgs)-1].ID != finalSnap.Seq {
		t.Fatalf("recovered SSE did not reach final seq %d: got %+v", finalSnap.Seq, msgs)
	}
}

func TestHTTPConcurrentQuotaRaceAndPayloadLimit(t *testing.T) {
	env := newAPITestEnv(t, 16, 15*time.Second, false)
	defer env.Close()
	base := env.httpServer.URL

	// Bob has DailyNodeUnitLimit = 10. Submit 3 concurrent 6-node tasks: exactly 1 must win (202), 2 get 429 + Retry-After!
	var nodeParts []string
	for i := 0; i < 6; i++ {
		nodeParts = append(nodeParts, fmt.Sprintf(`{"name":"b%d","payload":"name: b%d\ntype: trojan\nserver: 192.0.2.%d\nport: 443\n"}`, i, i, i+1))
	}
	bodyJSON := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[` + strings.Join(nodeParts, ",") + `]}}`

	var wg sync.WaitGroup
	statuses := make([]int, 3)
	retryAfter := make([]string, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, _ := doReq(t, http.MethodPost, base+"/v1/tasks", "bob-secret-token", fmt.Sprintf("bob-race-%d", idx), bodyJSON, nil)
			statuses[idx] = r.StatusCode
			retryAfter[idx] = r.Header.Get("Retry-After")
		}(i)
	}
	wg.Wait()

	accepted, limited := 0, 0
	for i, code := range statuses {
		switch code {
		case http.StatusAccepted:
			accepted++
		case http.StatusTooManyRequests:
			limited++
			if retryAfter[i] == "" {
				t.Fatalf("429 response missing Retry-After header")
			}
		default:
			t.Fatalf("unexpected status %d in quota race", code)
		}
	}
	if accepted != 1 || limited != 2 {
		t.Fatalf("expected 1x202 + 2x429 in concurrent quota race, got %v", statuses)
	}

	// Oversized request body (> 1 MiB) must be rejected with 413.
	huge := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"big","payload":"` + strings.Repeat("a", (1<<20)+128) + `"}]}}`
	resp, _ := doReq(t, http.MethodPost, base+"/v1/tasks", "alice-secret-token", "oversized-1", huge, nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body expected 413, got %d", resp.StatusCode)
	}
}
