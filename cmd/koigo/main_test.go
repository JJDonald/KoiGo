package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/task"
	"github.com/gorilla/websocket"
)

func TestCLIValidateOfflineAndBlocksUnsupportedAPIs(t *testing.T) {
	dir := t.TempDir()
	nodesFile := filepath.Join(dir, "nodes.yaml")
	if err := os.WriteFile(nodesFile, []byte(`
proxies:
  - name: 同名节点
    type: trojan
    server: 192.0.2.10
    port: 443
    password: synthetic-node-secret
  - name: 同名节点
    type: trojan
    server: 192.0.2.11
    port: 443
    password: synthetic-node-secret-2
`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte(`
backend:
  id: test-slave
  name: Test Slave
  address: 127.0.0.1:8765
  path: /ws
  tls: false
  api_version: 2
  invoker: "1000"
  token: VERY_SECRET_TOKEN_999
  build_token: SECRET_BUILD_SEG_A|SECRET_BUILD_SEG_B
`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runMain(context.Background(), []string{"validate", "--config", cfgFile, "--nodes", nodesFile}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("validate exit code = %d, stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}

	// Ensure stdout is pure valid JSON and contains ZERO secrets or node passwords.
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("validate stdout is not valid JSON: %v\n%s", err, stdout.String())
	}
	if okVal, _ := parsed["ok"].(bool); !okVal {
		t.Fatalf("expected ok=true, got %s", stdout.String())
	}
	for _, secret := range []string{"VERY_SECRET_TOKEN_999", "SECRET_BUILD_SEG_A", "synthetic-node-secret"} {
		if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
			t.Fatalf("validate output leaked secret %q", secret)
		}
	}

	// API v4 override must fail preflight cleanly without network calls.
	stdout.Reset()
	stderr.Reset()
	code = runMain(context.Background(), []string{"validate", "--config", cfgFile, "--nodes", nodesFile, "--api-version", "4"}, &stdout, &stderr)
	if code != exitFailed {
		t.Fatalf("expected exitFailed for API v4, got %d", code)
	}
}

func TestCLIRunStdoutJSONStderrProgressAndCancellation(t *testing.T) {
	const (
		token      = "CLI_TOP_SECRET_TOKEN"
		buildToken = "CLI_BUILD_1|CLI_BUILD_2"
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	t.Run("happy path API v2 ping + speed with stdout/stderr separation", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			expected, _, err := miaospeed.SignRequest(req, token, buildToken)
			if err != nil || req.Challenge != expected {
				_ = conn.WriteJSON(map[string]any{"Error": "token verification failed"})
				return
			}

			// Emit queuing frame first (API v2).
			_ = conn.WriteJSON(map[string]any{
				"ID":               "cli-remote-1",
				"MiaoSpeedVersion": "4.8.0-mock",
				"Progress": map[string]any{
					"Index":   0,
					"Queuing": 1,
					"Record": map[string]any{
						"Grouping":       "",
						"ProxyInfo":      map[string]any{"Name": "", "Address": "", "Type": ""},
						"InvokeDuration": 0,
						"Matrices":       nil,
					},
				},
			})

			results := make([]miaospeed.SlaveEntrySlot, 0, len(req.Nodes))
			for i := len(req.Nodes) - 1; i >= 0; i-- {
				slot := miaospeed.SlaveEntrySlot{
					ProxyInfo:      miaospeed.ProxyInfo{Name: req.Nodes[i].Name, Address: "198.51.100.5", Type: "Trojan"},
					InvokeDuration: int64(100 + i*25),
					Matrices: []miaospeed.MatrixResponse{
						{Type: miaospeed.MatrixRTTPing, Payload: fmt.Sprintf(`{"Value":%d}`, 20+i*10)},
						{Type: miaospeed.MatrixHTTPPing, Payload: fmt.Sprintf(`{"Value":%d}`, 80+i*15)},
					},
				}
				results = append(results, slot)
				_ = conn.WriteJSON(map[string]any{
					"ID":               "cli-remote-1",
					"MiaoSpeedVersion": "4.8.0-mock",
					"Progress":         map[string]any{"Index": i, "Queuing": 0, "Record": slot},
				})
			}

			_ = conn.WriteJSON(map[string]any{
				"ID":               "cli-remote-1",
				"MiaoSpeedVersion": "4.8.0-mock",
				"Result":           map[string]any{"Request": req, "Results": results},
			})
		}))
		defer srv.Close()

		dir := t.TempDir()
		nodesFile := filepath.Join(dir, "nodes.yaml")
		if err := os.WriteFile(nodesFile, []byte(`
proxies:
  - name: 同名节点
    type: trojan
    server: 192.0.2.1
    port: 443
    password: secret-node-pass
  - name: 同名节点
    type: trojan
    server: 192.0.2.2
    port: 443
    password: secret-node-pass-2
`), 0o600); err != nil {
			t.Fatal(err)
		}

		wsAddr := "ws" + strings.TrimPrefix(srv.URL, "http")
		cfgFile := filepath.Join(dir, "config.yaml")
		cfgContent := fmt.Sprintf(`
backend:
  id: mock-slave
  name: Mock Slave
  address: %s
  path: /ws
  api_version: 2
  invoker: "42"
  token: %s
  build_token: %s
`, wsAddr, token, buildToken)
		if err := os.WriteFile(cfgFile, []byte(cfgContent), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{
			"run", "--config", cfgFile, "--nodes", nodesFile, "--mode", "ping", "--progress", "jsonl",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("run exit code = %d, stderr=%s stdout=%s", code, stderr.String(), stdout.String())
		}

		// stdout must decode cleanly as a single task.Report JSON.
		var rep task.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("stdout is not valid Report JSON: %v\n%s", err, stdout.String())
		}
		if rep.Status != task.StatusSucceeded || rep.Stats.CompletedSlots != 2 || rep.Stats.QueuingFrames != 1 {
			t.Fatalf("unexpected report: status=%s stats=%+v", rep.Status, rep.Stats)
		}
		// Default IP redaction must mask ObservedProxy.Address.
		if rep.Slots[0].ObservedProxy.Address != "198.51.*.*" {
			t.Fatalf("expected redacted proxy IP by default, got %q", rep.Slots[0].ObservedProxy.Address)
		}
		// Verify secrets never appear on stdout or stderr.
		for _, secret := range []string{token, "CLI_BUILD_1", "secret-node-pass"} {
			if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
				t.Fatalf("CLI output leaked secret %q", secret)
			}
		}
		// stderr must contain JSONL progress events including queue_update and slot_completed.
		if !strings.Contains(stderr.String(), `"queue_update"`) || !strings.Contains(stderr.String(), `"slot_completed"`) {
			t.Fatalf("expected JSONL progress events on stderr, got:\n%s", stderr.String())
		}
	})

	t.Run("mid-run cancellation returns exitCancelled and preserves completed slot", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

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
			slot0 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "N0", Type: "Trojan"},
				InvokeDuration: 50,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":15}`}},
			}
			_ = conn.WriteJSON(map[string]any{
				"ID":       "cli-cancel-remote",
				"Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot0},
			})
			// Trigger cancellation shortly after first node arrives.
			time.Sleep(40 * time.Millisecond)
			cancel()
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		}))
		defer srv.Close()

		dir := t.TempDir()
		cfgFile := filepath.Join(dir, "config.yaml")
		cfgContent := fmt.Sprintf(`
backend:
  id: mock-cancel
  address: %s
  api_version: 1
  invoker: "42"
  token: %s
nodes:
  - name: N0
    payload: "name: N0\ntype: trojan\n"
  - name: N1
    payload: "name: N1\ntype: trojan\n"
`, "ws"+strings.TrimPrefix(srv.URL, "http"), token)
		if err := os.WriteFile(cfgFile, []byte(cfgContent), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := runMain(ctx, []string{"run", "--config", cfgFile}, &stdout, &stderr)
		if code != exitCancelled {
			t.Fatalf("expected exitCancelled (130), got %d; stderr=%s", code, stderr.String())
		}
		var rep task.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("cancelled stdout is not valid JSON: %v\n%s", err, stdout.String())
		}
		if rep.Status != task.StatusCancelled || rep.RemoteCancelConfirmed {
			t.Fatalf("unexpected cancelled report: status=%s confirmed=%v", rep.Status, rep.RemoteCancelConfirmed)
		}
		if rep.Slots[0].Status != task.SlotCompleted || rep.Slots[1].Status != task.SlotMissing {
			t.Fatalf("expected slot 0 completed and slot 1 missing, got %s / %s", rep.Slots[0].Status, rep.Slots[1].Status)
		}
		if !strings.Contains(stderr.String(), "remote_cancel_confirmed=false") {
			t.Fatalf("stderr should note unconfirmed remote cancel, got:\n%s", stderr.String())
		}
	})
}
