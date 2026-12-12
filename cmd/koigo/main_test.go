package main

import (
	"bufio"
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
	"sync"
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

func TestCLIReviewRegressions01To08(t *testing.T) {
	dir := t.TempDir()
	nodesFile := filepath.Join(dir, "nodes.yaml")
	if err := os.WriteFile(nodesFile, []byte(`
proxies:
  - name: N0
    type: trojan
    server: 192.0.2.1
    port: 443
    password: fake-node-password
  - name: N1
    type: trojan
    server: 192.0.2.2
    port: 443
    password: fake-node-password-2
`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("P1-01 short token '1' and key-colliding token 'status' never corrupt JSON keys or numbers", func(t *testing.T) {
		for _, tok := range []string{"1", "status"} {
			cfgFile := filepath.Join(dir, "cfg-tok-"+tok+".yaml")
			cfgYAML := fmt.Sprintf(`
backend:
  id: b1
  name: Test
  address: 127.0.0.1:1
  tls: false
  api_version: 2
  invoker: "1"
  token: %q
  build_token: "one|two"
  http_proxy: "http://status:PROX_SECRET@127.0.0.1:1"
`, tok)
			if err := os.WriteFile(cfgFile, []byte(cfgYAML), 0o600); err != nil {
				t.Fatal(err)
			}

			var stdout, stderr bytes.Buffer
			code := runMain(context.Background(), []string{
				"run", "--config", cfgFile, "--nodes", nodesFile, "--api-version", "4",
			}, &stdout, &stderr)
			if code != exitFailed {
				t.Fatalf("token=%q: expected exitFailed (1), got %d", tok, code)
			}

			// Must decode cleanly as valid JSON with intact keys and numeric fields!
			var rawMap map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &rawMap); err != nil {
				t.Fatalf("token=%q: stdout JSON corrupted: %v\n%s", tok, err, stdout.String())
			}
			if rawMap["status"] != string(task.StatusFailed) {
				t.Fatalf("token=%q: top-level 'status' key corrupted: %#v", tok, rawMap["status"])
			}
			var rep task.Report
			if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
				t.Fatalf("token=%q: decode Report failed: %v", tok, err)
			}
			if rep.ConfigAudit.APIVersion != 4 || rep.Stats.TotalNodes != 2 || rep.ConfigAudit.TaskRetry != 1 {
				t.Fatalf("token=%q: numeric fields corrupted: audit=%+v stats=%+v", tok, rep.ConfigAudit, rep.Stats)
			}
			if strings.Contains(stdout.String(), "PROX_SECRET") || strings.Contains(stderr.String(), "PROX_SECRET") {
				t.Fatalf("token=%q: proxy password leaked", tok)
			}
		}
	})

	t.Run("P1-02 URL query credentials and fragments stripped from validate and run outputs", func(t *testing.T) {
		cfgFile := filepath.Join(dir, "cfg-query.yaml")
		if err := os.WriteFile(cfgFile, []byte(`
backend:
  id: q-slave
  address: wss://127.0.0.1:1/?token=DEMO_QUERY#frag_secret
  path: /miaospeed/ws
  api_version: 2
  invoker: "1"
  token: DIFFERENT_BACKEND_TOKEN
defaults:
  download_url: https://cdn.example.invalid/file.bin?sig=DL_QUERY_SECRET#dlfrag
  ping_address: http://ping.example.invalid/204?key=PING_QUERY_SECRET#pfrag
`), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, cmdArgs := range [][]string{
			{"validate", "--config", cfgFile, "--nodes", nodesFile},
			{"run", "--config", cfgFile, "--nodes", nodesFile, "--api-version", "4"},
		} {
			var stdout, stderr bytes.Buffer
			_ = runMain(context.Background(), cmdArgs, &stdout, &stderr)
			combined := stdout.String() + "\n" + stderr.String()
			for _, secret := range []string{"DEMO_QUERY", "frag_secret", "DL_QUERY_SECRET", "dlfrag", "PING_QUERY_SECRET", "pfrag", "DIFFERENT_BACKEND_TOKEN"} {
				if strings.Contains(combined, secret) {
					t.Fatalf("cmd %v leaked %q:\nstdout=%s\nstderr=%s", cmdArgs, secret, stdout.String(), stderr.String())
				}
			}
		}
	})

	t.Run("P1-03 explicit unset http_proxy_env and build_token_env fail before dialing", func(t *testing.T) {
		cfgProxy := filepath.Join(dir, "cfg-missing-proxy-env.yaml")
		if err := os.WriteFile(cfgProxy, []byte(`
backend:
  address: 127.0.0.1:8765
  tls: false
  invoker: "1"
  token: tok
  http_proxy_env: KOIGO_DEFINITELY_UNSET_PROXY_ENV
`), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		if code := runMain(context.Background(), []string{"validate", "--config", cfgProxy, "--nodes", nodesFile}, &stdout, &stderr); code != exitFailed {
			t.Fatalf("expected validate exitFailed on unset http_proxy_env, got %d", code)
		}
		stdout.Reset()
		stderr.Reset()
		if code := runMain(context.Background(), []string{"run", "--config", cfgProxy, "--nodes", nodesFile}, &stdout, &stderr); code != exitFailed {
			t.Fatalf("expected run exitFailed on unset http_proxy_env, got %d", code)
		}

		cfgBuild := filepath.Join(dir, "cfg-missing-build-env.yaml")
		if err := os.WriteFile(cfgBuild, []byte(`
backend:
  address: 127.0.0.1:8765
  tls: false
  invoker: "1"
  token: tok
  build_token_env: KOIGO_DEFINITELY_UNSET_BUILD_ENV
`), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout.Reset()
		stderr.Reset()
		if code := runMain(context.Background(), []string{"validate", "--config", cfgBuild, "--nodes", nodesFile}, &stdout, &stderr); code != exitFailed {
			t.Fatalf("expected validate exitFailed on unset build_token_env, got %d", code)
		}
	})

	t.Run("P1-04 short final Result frame exits 2 (partial) with FinalFrameIncomplete=true", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			_, _, _ = conn.ReadMessage()
			slot0 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "N0", Type: "Trojan"},
				InvokeDuration: 40,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":10}`}},
			}
			slot1 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "N1", Type: "Trojan"},
				InvokeDuration: 55,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":20}`}},
			}
			_ = conn.WriteJSON(map[string]any{"ID": "short-r", "Progress": map[string]any{"Index": 0, "Record": slot0}})
			_ = conn.WriteJSON(map[string]any{"ID": "short-r", "Progress": map[string]any{"Index": 1, "Record": slot1}})
			// Short final frame: only 1 of 2 records!
			_ = conn.WriteJSON(map[string]any{"ID": "short-r", "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot0}}})
		}))
		defer srv.Close()

		cfgFile := filepath.Join(dir, "cfg-short-final.yaml")
		if err := os.WriteFile(cfgFile, []byte(fmt.Sprintf(`
backend:
  address: %s
  api_version: 2
  invoker: "1"
  token: tok
`, "ws"+strings.TrimPrefix(srv.URL, "http"))), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{"run", "--config", cfgFile, "--nodes", nodesFile}, &stdout, &stderr)
		if code != exitPartial {
			t.Fatalf("expected exitPartial (2) for incomplete final frame, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var rep task.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("decode Report: %v", err)
		}
		if rep.Status != task.StatusPartial || !rep.FinalFrameIncomplete || rep.FinalFrameMissing || rep.Stats.MissingFinalRecords != 1 || rep.Stats.CompletedSlots != 2 {
			t.Fatalf("unexpected report: status=%s incomplete=%v missing=%v stats=%+v", rep.Status, rep.FinalFrameIncomplete, rep.FinalFrameMissing, rep.Stats)
		}
	})

	t.Run("P2-06 HTTPS proxy rejected during validate", func(t *testing.T) {
		cfgFile := filepath.Join(dir, "cfg-https-proxy.yaml")
		if err := os.WriteFile(cfgFile, []byte(`
backend:
  address: wss://127.0.0.1:1/ws
  invoker: "1"
  token: tok
  http_proxy: https://127.0.0.1:1
`), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{"validate", "--config", cfgFile, "--nodes", nodesFile}, &stdout, &stderr)
		if code != exitFailed {
			t.Fatalf("expected validate exitFailed for https proxy, got %d\nstdout=%s", code, stdout.String())
		}
		if !strings.Contains(stdout.String(), "https://") {
			t.Fatalf("expected clear https proxy diagnostic in validate stdout: %s", stdout.String())
		}
	})

	t.Run("P2-07 --ping-average-over 65537 rejected instead of silently truncating to 1", func(t *testing.T) {
		cfgFile := filepath.Join(dir, "cfg-overflow.yaml")
		if err := os.WriteFile(cfgFile, []byte(`
backend:
  address: 127.0.0.1:1
  tls: false
  invoker: "1"
  token: tok
`), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, sub := range []string{"validate", "run"} {
			var stdout, stderr bytes.Buffer
			code := runMain(context.Background(), []string{
				sub, "--config", cfgFile, "--nodes", nodesFile, "--ping-average-over", "65537",
			}, &stdout, &stderr)
			if code != exitFailed {
				t.Fatalf("%s --ping-average-over 65537 expected exitFailed, got %d", sub, code)
			}
			if !strings.Contains(stderr.String(), "overflows uint16") {
				t.Fatalf("%s expected overflow message on stderr, got: %s", sub, stderr.String())
			}
		}
	})

	t.Run("P2-08 preflight boundary warnings emitted before submission for text/jsonl and silent for none", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			_, _, _ = conn.ReadMessage()
			slot0 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "N0", Type: "Trojan"},
				InvokeDuration: 40,
				Matrices:       []miaospeed.MatrixResponse{{Type: miaospeed.MatrixAverageSpeed, Payload: `{"Value":1000}`}},
			}
			_ = conn.WriteJSON(map[string]any{"ID": "w1", "Progress": map[string]any{"Index": 0, "Record": slot0}})
			_ = conn.WriteJSON(map[string]any{"ID": "w1", "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot0}}})
		}))
		defer srv.Close()

		cfgFile := filepath.Join(dir, "cfg-warn.yaml")
		if err := os.WriteFile(cfgFile, []byte(fmt.Sprintf(`
backend:
  address: %s
  api_version: 2
  invoker: "1"
  token: tok
nodes:
  - name: N0
    payload: "name: N0\ntype: trojan\n"
`, "ws"+strings.TrimPrefix(srv.URL, "http"))), 0o600); err != nil {
			t.Fatal(err)
		}

		// text mode: [warn] must precede [running].
		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{
			"run", "--config", cfgFile, "--mode", "speed", "--duration", "45", "--progress", "text",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("text mode exit=%d stderr=%s", code, stderr.String())
		}
		warnIdx := strings.Index(stderr.String(), "[warn] DOWNLOAD_DURATION_OUT_OF_CHECK_BOUNDS")
		runIdx := strings.Index(stderr.String(), "[running]")
		if warnIdx < 0 || runIdx < 0 || warnIdx > runIdx {
			t.Fatalf("text warning must appear BEFORE [running], got stderr:\n%s", stderr.String())
		}

		// jsonl mode: preflight_warning must precede started.
		stdout.Reset()
		stderr.Reset()
		code = runMain(context.Background(), []string{
			"run", "--config", cfgFile, "--mode", "speed", "--duration", "45", "--progress", "jsonl",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("jsonl mode exit=%d stderr=%s", code, stderr.String())
		}
		pwIdx := strings.Index(stderr.String(), `"type":"preflight_warning"`)
		stIdx := strings.Index(stderr.String(), `"type":"started"`)
		if pwIdx < 0 || stIdx < 0 || pwIdx > stIdx {
			t.Fatalf("jsonl preflight_warning must appear BEFORE started, got stderr:\n%s", stderr.String())
		}

		// none mode: stderr must be completely silent while audit report keeps warning.
		stdout.Reset()
		stderr.Reset()
		code = runMain(context.Background(), []string{
			"run", "--config", cfgFile, "--mode", "speed", "--duration", "45", "--progress", "none",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("none mode exit=%d", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("none mode must be silent on stderr, got:\n%s", stderr.String())
		}
		var rep task.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("decode none mode report: %v", err)
		}
		if len(rep.ConfigAudit.Warnings) == 0 {
			t.Fatal("expected ConfigAudit.Warnings to retain boundary warning in none mode")
		}
	})

	t.Run("R2-#02 malformed schemeless address with query secret never leaks in validate or run", func(t *testing.T) {
		cfgFile := filepath.Join(dir, "cfg-bad-escape.yaml")
		if err := os.WriteFile(cfgFile, []byte(`
backend:
  id: bad-addr
  address: 127.0.0.1:1/%zz?token=DEMO_QUERY
  path: /miaospeed/ws
  tls: true
  api_version: 2
  invoker: "10000"
  token: example
  build_token: one|two
`), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, sub := range []string{"validate", "run"} {
			var stdout, stderr bytes.Buffer
			code := runMain(context.Background(), []string{sub, "--config", cfgFile, "--nodes", nodesFile}, &stdout, &stderr)
			if code != exitFailed {
				t.Fatalf("%s expected exitFailed (1), got %d", sub, code)
			}
			combined := stdout.String() + "\n" + stderr.String()
			if !strings.Contains(combined, "backend.address") {
				t.Fatalf("%s error should identify backend.address:\nstdout=%s\nstderr=%s", sub, stdout.String(), stderr.String())
			}
			if strings.Contains(combined, "DEMO_QUERY") {
				t.Fatalf("%s leaked DEMO_QUERY:\nstdout=%s\nstderr=%s", sub, stdout.String(), stderr.String())
			}
		}
	})

	t.Run("R2-#05 CLI cancel while waiting for HTTP 101 exits 130 under 1s with zero task frames and no retry", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		upgradeReceived := make(chan struct{})
		extraBytes := make(chan int, 1)
		var acceptCount int
		var mu sync.Mutex

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				acceptCount++
				mu.Unlock()
				go func(conn net.Conn) {
					defer conn.Close()
					br := bufio.NewReader(conn)
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						if line == "\r\n" || line == "\n" {
							break
						}
					}
					close(upgradeReceived)
					n, _ := io.Copy(io.Discard, br)
					extraBytes <- int(n)
				}(c)
			}
		}()

		cfgFile := filepath.Join(dir, "cfg-hung-101.yaml")
		if err := os.WriteFile(cfgFile, []byte(fmt.Sprintf(`
backend:
  id: hung-101
  address: ws://%s
  path: /ws
  tls: false
  api_version: 2
  invoker: "10000"
  token: example
  build_token: one|two
`, ln.Addr().String())), 0o600); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		cancelAtCh := make(chan time.Time, 1)
		go func() {
			<-upgradeReceived
			cancelAtCh <- time.Now()
			cancel()
		}()

		var stdout, stderr bytes.Buffer
		code := runMain(ctx, []string{
			"run", "--config", cfgFile, "--nodes", nodesFile, "--dial-timeout", "5s", "--timeout", "10s",
		}, &stdout, &stderr)
		cancelAt := <-cancelAtCh
		elapsed := time.Since(cancelAt)

		if code != exitCancelled {
			t.Fatalf("expected exitCancelled (130), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if elapsed >= 1*time.Second {
			t.Fatalf("CLI cancel while awaiting 101 took %v, want < 1s (dial-timeout=5s)", elapsed)
		}

		var rep task.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("stdout JSON invalid: %v\n%s", err, stdout.String())
		}
		if rep.Status != task.StatusCancelled || rep.RemoteCancelConfirmed {
			t.Fatalf("unexpected report: status=%s remote_cancel_confirmed=%v", rep.Status, rep.RemoteCancelConfirmed)
		}

		select {
		case extra := <-extraBytes:
			if extra != 0 {
				t.Fatalf("server received %d extra bytes after Upgrade, want 0", extra)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("server did not see connection close after CLI cancel")
		}

		mu.Lock()
		gotAccepts := acceptCount
		mu.Unlock()
		if gotAccepts != 1 {
			t.Fatalf("accepted %d connections (unexpected retry), want 1", gotAccepts)
		}
	})

	t.Run("T10 CLI preserves exit 0 while reporting completed=3 usable=2 for normal/dual-zero/normal", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			_, _, _ = conn.ReadMessage()
			s0 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "N0", Type: "Trojan"},
				InvokeDuration: 50,
				Matrices: []miaospeed.MatrixResponse{
					{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":20}`},
					{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":60}`},
				},
			}
			s1 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{},
				InvokeDuration: 0,
				Matrices: []miaospeed.MatrixResponse{
					{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":0}`},
					{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":0}`},
				},
			}
			s2 := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: "N2", Type: "Trojan"},
				InvokeDuration: 60,
				Matrices: []miaospeed.MatrixResponse{
					{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":40}`},
					{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":100}`},
				},
			}
			_ = conn.WriteJSON(map[string]any{"ID": "t10-cli", "Progress": map[string]any{"Index": 0, "Record": s0}})
			_ = conn.WriteJSON(map[string]any{"ID": "t10-cli", "Progress": map[string]any{"Index": 1, "Record": s1}})
			_ = conn.WriteJSON(map[string]any{"ID": "t10-cli", "Progress": map[string]any{"Index": 2, "Record": s2}})
			_ = conn.WriteJSON(map[string]any{"ID": "t10-cli", "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{s0, s1, s2}}})
		}))
		defer srv.Close()

		nodes3 := filepath.Join(dir, "nodes3.yaml")
		if err := os.WriteFile(nodes3, []byte("proxies:\n  - name: N0\n    type: trojan\n    server: 192.0.2.1\n    port: 443\n  - name: N1\n    type: trojan\n    server: 192.0.2.2\n    port: 443\n  - name: N2\n    type: trojan\n    server: 192.0.2.3\n    port: 443\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg3 := filepath.Join(dir, "cfg-t10.yaml")
		if err := os.WriteFile(cfg3, []byte(fmt.Sprintf("backend:\n  address: %s\n  api_version: 1\n  invoker: '1'\n  token: tok\n", "ws"+strings.TrimPrefix(srv.URL, "http"))), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{"run", "--config", cfg3, "--nodes", nodes3, "--mode", "ping"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected v0.1 compatible exitOK (0), got %d; stderr=%s", code, stderr.String())
		}
		var rep task.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if rep.Stats.CompletedSlots != 3 || rep.Stats.UsableSlots != 2 || rep.EffectiveMetrics.RTT.ValidCount != 2 || *rep.EffectiveMetrics.RTT.MeanMs != 30 {
			t.Fatalf("unexpected T10 CLI report: stats=%+v eff=%+v", rep.Stats, rep.EffectiveMetrics)
		}
		if rep.Slots[1].Status != task.SlotCompleted || rep.Slots[1].Usable || rep.Slots[1].ReasonCode != miaospeed.ReasonZeroLatency {
			t.Fatalf("slot 1 mismatch: %+v", rep.Slots[1])
		}
	})
}
