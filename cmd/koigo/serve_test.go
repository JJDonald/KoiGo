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
	"strings"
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
	var stdout, stderr bytes.Buffer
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

	base := "http://" + listenAddr
	// Wait for /healthz to respond.
	ready := false
	for i := 0; i < 100; i++ {
		resp, err := http.Get(base + "/healthz")
		if err == nil {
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
	respGet, err := http.DefaultClient.Do(reqGet)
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
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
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
	respPost, err := http.DefaultClient.Do(reqPost)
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
		res, err := http.DefaultClient.Do(r)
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
	cancel()
	select {
	case code := <-exitCh:
		stopped = true
		if code != exitOK {
			t.Fatalf("serveCommand exit=%d, want 0; stderr=%s", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("serveCommand did not shut down cleanly")
	}
}
