package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/gorilla/websocket"
)

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestServeCommandLifecycleAndRestartRecoveryZeroResubmit(t *testing.T) {
	var wsDials atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mockWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wsDials.Add(1)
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
		slot := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: req.Nodes[0].Name, Address: "198.51.100.9:443", Type: "Trojan"},
			InvokeDuration: 30,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":20}`},
				{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":50}`},
			},
		}
		_ = conn.WriteJSON(map[string]any{
			"ID":       "r-" + req.Basics.ID,
			"Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot},
		})
		_ = conn.WriteJSON(map[string]any{
			"ID":     "r-" + req.Basics.ID,
			"Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}},
		})
	}))
	defer mockWS.Close()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")

	// Pre-seed a non-terminal queued task in SQLite to verify startup recovery before HTTP listen and ZERO auto-resubmit!
	preStore, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := preStore.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID:        "alice",
		IdemHash:       "pre-idem",
		RequestHash:    "pre-req",
		Mode:           "ping",
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"old-node"},
		PublicOptions: store.PublicTaskOptions{
			BackendIDs: []string{"east"},
			NodeCount:  1,
			SourceKind: "inline",
		},
		Limits: store.QuotaLimits{
			MaxQueueDepth:      10,
			DailyNodeUnitLimit: 100,
			DailyWorkLimit:     100,
		},
		Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	staleTaskID := admitted.Task.ID
	if err := preStore.Close(); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CMD_SERVE_HMAC", "cmd-serve-hmac-secret-1234567890")
	t.Setenv("CMD_SERVE_ALICE", "cmd-alice-bearer-token")
	t.Setenv("CMD_SERVE_BE_TOK", "cmd-backend-secret-token")

	listenAddr := reserveFreeLoopbackAddr(t)
	cfgPath := filepath.Join(dir, "serve.yaml")
	cfgYAML := fmt.Sprintf(`
listen: %s
db_path: %s
hmac_secret_env: CMD_SERVE_HMAC
global_concurrency: 2
subscription_import:
  enabled: false
  allowed_node_domain_suffixes: ["example.invalid"]
substore:
  enabled: false
principals:
  - id: alice
    role: user
    token_env: CMD_SERVE_ALICE
    allowed_backends: ["east"]
    allowed_modes: ["ping"]
    max_concurrency: 1
    max_queue_depth: 5
    max_nodes_per_task: 10
    daily_node_unit_limit: 50
backends:
  - id: east
    name: East
    address: %s
    token_env: CMD_SERVE_BE_TOK
    invoker: "1"
    allowed_modes: ["ping"]
    api_version: 1
`, listenAddr, filepath.ToSlash(dbPath), "ws"+strings.TrimPrefix(mockWS.URL, "http"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- serveCommand(ctx, []string{"--config", cfgPath}, &stdout, &stderr)
	}()
	stopped := false
	defer func() {
		if !stopped {
			cancel()
			<-exitCh
		}
	}()

	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()

	base := "http://" + listenAddr
	// Wait for /healthz to respond.
	ready := false
	for i := 0; i < 100; i++ {
		resp, err := client.Get(base + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		cancel()
		t.Fatalf("serve failed to become ready; stderr=%s", stderr.String())
	}

	// Verify pre-existing queued task was recovered to failed(interrupted) and ZERO WS dials occurred!
	if wsDials.Load() != 0 {
		t.Fatalf("restart recovery must never auto-resubmit tasks: wsDials=%d", wsDials.Load())
	}
	reqGet, _ := http.NewRequest(http.MethodGet, base+"/v1/tasks/"+staleTaskID, nil)
	reqGet.Header.Set("Authorization", "Bearer cmd-alice-bearer-token")
	respGet, err := client.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	bodyGet, _ := io.ReadAll(respGet.Body)
	_ = respGet.Body.Close()
	var staleSnap store.TaskSnapshot
	_ = json.Unmarshal(bodyGet, &staleSnap)
	if staleSnap.Status != store.TaskInterrupted || staleSnap.ReasonCode != "process_restarted" {
		t.Fatalf("stale task not recovered cleanly: status=%s reason=%s body=%s", staleSnap.Status, staleSnap.ReasonCode, string(bodyGet))
	}

	// Inline node targeting loopback must be rejected with 422 by unified node policy even when P1 adapters are disabled.
	badInlineBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"bad","payload":"name: bad\ntype: trojan\nserver: 127.0.0.1\nport: 443\n"}]}}`
	reqBad, _ := http.NewRequest(http.MethodPost, base+"/v1/tasks", strings.NewReader(badInlineBody))
	reqBad.Header.Set("Authorization", "Bearer cmd-alice-bearer-token")
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.Header.Set("Idempotency-Key", "cmd-bad-inline-1")
	respBad, err := client.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respBad.Body)
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("inline loopback node expected 422, got %d", respBad.StatusCode)
	}

	// Submit one fresh valid inline task over HTTP (while P1 adapters are disabled) and wait for it to succeed.
	postBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"fresh","payload":"name: fresh\ntype: trojan\nserver: fresh.example.invalid\nport: 443\n"}]}}`
	reqPost, _ := http.NewRequest(http.MethodPost, base+"/v1/tasks", strings.NewReader(postBody))
	reqPost.Header.Set("Authorization", "Bearer cmd-alice-bearer-token")
	reqPost.Header.Set("Content-Type", "application/json")
	reqPost.Header.Set("Idempotency-Key", "cmd-fresh-1")
	respPost, err := client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	postRespBytes, _ := io.ReadAll(respPost.Body)
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /v1/tasks expected 202, got %d body=%s", respPost.StatusCode, string(postRespBytes))
	}
	var brief store.TaskBrief
	_ = json.Unmarshal(postRespBytes, &brief)

	deadline := time.Now().Add(4 * time.Second)
	var freshSnap store.TaskSnapshot
	for time.Now().Before(deadline) {
		r, _ := http.NewRequest(http.MethodGet, base+"/v1/tasks/"+brief.ID, nil)
		r.Header.Set("Authorization", "Bearer cmd-alice-bearer-token")
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		_ = json.Unmarshal(b, &freshSnap)
		if freshSnap.Status.IsTerminal() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if freshSnap.Status != store.TaskSucceeded || freshSnap.Summary.Usable != 1 || wsDials.Load() != 1 {
		t.Fatalf("fresh task failed: status=%s summary=%+v wsDials=%d", freshSnap.Status, freshSnap.Summary, wsDials.Load())
	}

	// Trigger graceful shutdown and ensure clean exit 0.
	client.CloseIdleConnections()
	cancel()
	select {
	case code := <-exitCh:
		stopped = true
		if code != exitOK {
			t.Fatalf("serveCommand exit=%d, want 0; stderr=%s", code, stderr.String())
		}
	case <-time.After(3 * time.Second):
		buf := make([]byte, 64*1024)
		n := runtime.Stack(buf, true)
		t.Fatalf("serveCommand did not shut down cleanly; stderr=%s\nSTACKS:\n%s", stderr.String(), string(buf[:n]))
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// TestServeShutdownHaltsQueuedDispatchWithOpenSSEAndHeldUpgrade replicates Astra R01 verbatim:
//   - Backend east (concurrency 1) accepts TCP and holds WITHOUT returning HTTP 101.
//   - Task A connects and blocks on Upgrade; SSE client stays open on A.
//   - Task B is admitted and queued for east.
//   - SIGTERM (ctx cancel) fires -> stderr prints "shutting down gracefully..." -> THEN A's TCP socket is closed.
//   - Asserts: B receives ZERO dials (total TCP accepts == 1), process exits cleanly WITHOUT disconnecting SSE first,
//     both A and B are interrupted with consistent unit stats/slots/summary, and B's reserved quota is released.
func TestServeShutdownHaltsQueuedDispatchWithOpenSSEAndHeldUpgrade(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	var tcpAccepts atomic.Int32
	firstAccepted := make(chan struct{})
	releaseFirstConn := make(chan struct{})
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			conn, err := rawLn.Accept()
			if err != nil {
				return
			}
			n := tcpAccepts.Add(1)
			acceptWG.Add(1)
			go func(c net.Conn, seq int32) {
				defer acceptWG.Done()
				defer c.Close()
				// Read the HTTP Upgrade header so we know the client genuinely sent Upgrade.
				buf := make([]byte, 1024)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Read(buf)
				if seq == 1 {
					close(firstAccepted)
					<-releaseFirstConn
				}
			}(conn, n)
		}
	}()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "r01.db")
	listenAddr := reserveFreeLoopbackAddr(t)

	t.Setenv("R01_HMAC", "r01-hmac-secret-at-least-16-bytes")
	t.Setenv("R01_ALICE", "r01-alice-bearer-token")
	t.Setenv("R01_BE_TOK", "r01-backend-secret-token")

	cfgPath := filepath.Join(dir, "serve.yaml")
	cfgYAML := fmt.Sprintf(`
listen: %s
db_path: %s
hmac_secret_env: R01_HMAC
global_concurrency: 2
subscription_import:
  enabled: false
  allowed_node_domain_suffixes: ["example.invalid"]
principals:
  - id: alice
    role: user
    token_env: R01_ALICE
    allowed_backends: ["east"]
    allowed_modes: ["ping"]
    max_concurrency: 2
    max_queue_depth: 5
    max_nodes_per_task: 10
    daily_node_unit_limit: 50
backends:
  - id: east
    name: East
    address: ws://%s/ws
    token_env: R01_BE_TOK
    invoker: "1"
    allowed_modes: ["ping"]
    api_version: 1
    max_concurrency: 1
    dial_timeout: "20s"
`, listenAddr, filepath.ToSlash(dbPath), rawLn.Addr().String())
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var stdout syncBuffer
	var stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- serveCommand(ctx, []string{"--config", cfgPath}, &stdout, &stderr)
	}()

	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()

	base := "http://" + listenAddr
	for i := 0; i < 100; i++ {
		if resp, err := client.Get(base + "/healthz"); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	postTask := func(idem string) string {
		body := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"demo-node","payload":"name: demo-node\ntype: trojan\nserver: node1.example.invalid\nport: 443\n"}]}}`
		req, _ := http.NewRequest(http.MethodPost, base+"/v1/tasks", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer r01-alice-bearer-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idem)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST %s expected 202, got %d body=%s", idem, resp.StatusCode, string(b))
		}
		var br store.TaskBrief
		_ = json.Unmarshal(b, &br)
		return br.ID
	}

	// 1. Submit A and wait until A has opened TCP and sent Upgrade.
	taskA := postTask("r01-task-a")
	select {
	case <-firstAccepted:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatalf("backend never received Task A Upgrade")
	}

	// 2. Keep an active SSE connection open on A (must NOT disconnect it before shutdown!).
	sseClient := &http.Client{Transport: &http.Transport{}}
	defer sseClient.CloseIdleConnections()
	sseReq, _ := http.NewRequest(http.MethodGet, base+"/v1/tasks/"+taskA+"/events", nil)
	sseReq.Header.Set("Authorization", "Bearer r01-alice-bearer-token")
	sseResp, err := sseClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != 200 {
		cancel()
		t.Fatalf("failed to open SSE on A: err=%v resp=%v", err, sseResp)
	}
	defer sseResp.Body.Close()
	// Read first event header bytes to verify stream is active.
	firstLine := make([]byte, 16)
	_, _ = sseResp.Body.Read(firstLine)

	// 3. Submit B (queued waiting on east).
	taskB := postTask("r01-task-b")
	time.Sleep(50 * time.Millisecond)

	// 4. Signal SIGTERM (ctx cancel), wait for shutdown log on stderr, THEN close A's TCP socket!
	cancel()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stderr.String(), "shutting down gracefully...") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(stderr.String(), "shutting down gracefully...") {
		t.Fatalf("did not observe shutdown log on stderr: %s", stderr.String())
	}
	close(releaseFirstConn)

	// 5. Process MUST exit cleanly WITHOUT test closing sseResp first!
	select {
	case code := <-exitCh:
		if code != exitOK {
			t.Fatalf("serveCommand exit=%d, want 0; stderr=%s", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("serveCommand hung during shutdown with open SSE; stderr=%s", stderr.String())
	}

	_ = rawLn.Close()
	acceptWG.Wait()

	// 6. CRITICAL R01 ASSERTION: B must have triggered ZERO TCP dials!
	if got := tcpAccepts.Load(); got != 1 {
		t.Fatalf("R01 regression: backend received %d TCP connections after SIGTERM, want exactly 1 (Task B must never dial!)", got)
	}

	// 7. Reopen SQLite and verify A and B are both interrupted with consistent unit stats + B's reserved quota released!
	verifySt, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer verifySt.Close()

	snapA, err := verifySt.GetTaskSnapshot(context.Background(), "alice", taskA)
	if err != nil {
		t.Fatal(err)
	}
	snapB, err := verifySt.GetTaskSnapshot(context.Background(), "alice", taskB)
	if err != nil {
		t.Fatal(err)
	}
	if snapA.Status != store.TaskInterrupted || snapA.Summary.Missing != 1 || snapA.Units[0].Stats.MissingSlots != 1 {
		t.Fatalf("Task A state/stats inconsistent after shutdown: status=%s summary=%+v unitStats=%+v", snapA.Status, snapA.Summary, snapA.Units[0].Stats)
	}
	if snapB.Status != store.TaskInterrupted || snapB.Summary.Missing != 1 || snapB.Units[0].Stats.MissingSlots != 1 {
		t.Fatalf("Task B state/stats inconsistent after shutdown: status=%s summary=%+v unitStats=%+v", snapB.Status, snapB.Summary, snapB.Units[0].Stats)
	}

	q, err := verifySt.GetQuotaDaily(context.Background(), "alice", time.Now().UTC().Format("2006-01-02"))
	if err != nil {
		t.Fatal(err)
	}
	if q.NodesUsed != 1 || q.NodesReserved != 0 {
		t.Fatalf("quota mismatch after shutdown (A used=1, B released reserved=0): got %+v", q)
	}
}
