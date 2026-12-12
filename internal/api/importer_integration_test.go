package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestHTTPSubStoreImportEndToEndIdempotencyNoSideEffectsAndZeroLeak(t *testing.T) {
	const ssSecret = "E2E_SUBSTORE_SECRET_TOKEN_9944"
	const nodePass = "E2E_SYNTHETIC_NODE_PASSWORD_3322"

	var ssFetches atomic.Int32
	ssMux := http.NewServeMux()
	ssMux.HandleFunc("/sub/ok", func(w http.ResponseWriter, r *http.Request) {
		ssFetches.Add(1)
		_, _ = w.Write([]byte(`proxies:
  - name: dup-ss
    type: trojan
    server: ss1.example.invalid
    port: 443
    password: ` + nodePass + `
  - name: dup-ss
    type: ss
    server: ss2.example.invalid
    port: 8388
    cipher: aes-128-gcm
    password: ` + nodePass + `
`))
	})
	ssMux.HandleFunc("/sub/bad", func(w http.ResponseWriter, r *http.Request) {
		ssFetches.Add(1)
		_, _ = w.Write([]byte("not-valid-clash-html-with-" + ssSecret + "-" + nodePass))
	})
	ssSrv := httptest.NewServer(ssMux)
	defer ssSrv.Close()

	var wsDials atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		slots := make([]miaospeed.SlaveEntrySlot, 0, len(req.Nodes))
		for i, n := range req.Nodes {
			slot := miaospeed.SlaveEntrySlot{
				ProxyInfo:      miaospeed.ProxyInfo{Name: n.Name, Address: "198.51.100.77:443", Type: "Trojan"},
				InvokeDuration: 25,
				Matrices: []miaospeed.MatrixResponse{
					{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":18}`},
					{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":42}`},
				},
			}
			slots = append(slots, slot)
			_ = conn.WriteJSON(map[string]any{
				"ID":       "r-" + req.Basics.ID,
				"Progress": map[string]any{"Index": i, "Queuing": 0, "Record": slot},
			})
		}
		_ = conn.WriteJSON(map[string]any{
			"ID":     "r-" + req.Basics.ID,
			"Result": map[string]any{"Results": slots},
		})
	}))
	defer wsSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "importer_e2e.db")
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t.Setenv("IMP_E2E_ALICE", "imp-alice-token")
	auth, err := access.NewAuthorizer([]access.PrincipalConfig{
		{
			ID:                       "alice",
			Role:                     "user",
			TokenEnv:                 "IMP_E2E_ALICE",
			AllowedBackends:          []string{"east"},
			AllowedModes:             []string{"ping"},
			MaxConcurrency:           1,
			MaxQueueDepth:            5,
			MaxNodesPerTask:          10,
			DailyNodeUnitLimit:       4, // tightly capped to verify failed imports consume ZERO quota!
			AllowedSubStoreResources: []string{"ok", "bad"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	broker := events.NewBroker(16)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, 2, []scheduler.BackendSpec{
		{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsSrv.URL, "http"), Token: "be-tok"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer func() { _ = sched.Shutdown(context.Background()) }()

	imp, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{
			Enabled:                   false,
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
		},
		SubStore: config.SubStoreConfig{
			Enabled:        true,
			BaseURL:        ssSrv.URL,
			AuthHeaderName: "Authorization",
			Timeout:        "2s",
			MaxBytes:       1 << 20,
			MaxNodes:       10,
			Resources: []config.SubStoreResourceConfig{
				{ID: "ok", Path: "/sub/ok", AllowedPrincipals: []string{"alice"}},
				{ID: "bad", Path: "/sub/bad", AllowedPrincipals: []string{"alice"}},
			},
		},
		SubStoreAuthToken: ssSecret,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := api.NewServer(api.Options{
		Store:      st,
		Authorizer: auth,
		Scheduler:  sched,
		Broker:     broker,
		HMACSecret: []byte("importer-e2e-hmac-secret-123456"),
		Importer:   imp,
	})
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()

	postTask := func(idem, body string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/v1/tasks", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer imp-alice-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idem)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// 1. Disabled subscription source -> 403, zero side effects.
	resp, b := postTask("sub-disabled", `{"backend_ids":["east"],"mode":"ping","source":{"kind":"subscription","url":"https://sub.example.invalid/list"}}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled subscription expected 403, got %d body=%s", resp.StatusCode, string(b))
	}

	// 2. Failed Sub-Store import (malformed payload) -> 422, zero secret leakage, zero DB tasks, zero quota consumed!
	resp, b = postTask("ss-bad-1", `{"backend_ids":["east"],"mode":"ping","source":{"kind":"substore","resource_id":"bad"}}`)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("bad substore expected 422, got %d body=%s", resp.StatusCode, string(b))
	}
	if strings.Contains(string(b), ssSecret) || strings.Contains(string(b), nodePass) {
		t.Fatalf("failed import response leaked secret: %s", string(b))
	}
	items, _, _, _, err := st.ListTasks(context.Background(), "alice", 10, false, 0, "")
	if err != nil || len(items) != 0 {
		t.Fatalf("failed import must leave zero tasks, got %+v err=%v", items, err)
	}
	q, err := st.GetQuotaDaily(context.Background(), "alice", time.Now().UTC().Format("2006-01-02"))
	if err != nil || q.NodesReserved != 0 || q.NodesUsed != 0 {
		t.Fatalf("failed import must consume zero quota, got %+v err=%v", q, err)
	}

	// 3. Valid Sub-Store import -> 202, fetches once, completes both duplicate-named slots!
	okBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"substore","resource_id":"ok"}}`
	fetchesBefore := ssFetches.Load()
	resp, b = postTask("ss-ok-1", okBody)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("valid substore expected 202, got %d body=%s", resp.StatusCode, string(b))
	}
	var brief store.TaskBrief
	_ = json.Unmarshal(b, &brief)
	if ssFetches.Load() != fetchesBefore+1 {
		t.Fatalf("expected exactly 1 substore fetch, got delta %d", ssFetches.Load()-fetchesBefore)
	}

	// 4. Idempotent replay with SAME Idempotency-Key -> 200 WITHOUT re-fetching Sub-Store!
	resp, b = postTask("ss-ok-1", okBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent replay expected 200, got %d body=%s", resp.StatusCode, string(b))
	}
	if ssFetches.Load() != fetchesBefore+1 {
		t.Fatalf("idempotent replay must NOT re-fetch upstream substore: fetches=%d", ssFetches.Load()-fetchesBefore)
	}

	// Wait for task completion and check detail snapshot.
	var snap store.TaskSnapshot
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/v1/tasks/"+brief.ID, nil)
		req.Header.Set("Authorization", "Bearer imp-alice-token")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		sb, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		_ = json.Unmarshal(sb, &snap)
		if snap.Status.IsTerminal() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if snap.Status != store.TaskSucceeded || snap.Summary.Completed != 2 || snap.Summary.Usable != 2 || wsDials.Load() != 1 {
		t.Fatalf("substore task did not finish cleanly: status=%s summary=%+v wsDials=%d", snap.Status, snap.Summary, wsDials.Load())
	}
	if len(snap.Units) != 1 || len(snap.Units[0].Slots) != 2 ||
		snap.Units[0].Slots[0].Name != "dup-ss" || snap.Units[0].Slots[1].Name != "dup-ss" {
		t.Fatalf("duplicate node names / order not preserved: %+v", snap.Units)
	}

	// 5. Verify raw SQLite DB and WAL bytes contain ZERO auth token or node password markers!
	_ = sched.Shutdown(context.Background())
	_ = st.Close()
	for _, p := range []string{dbPath, dbPath + "-wal"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if bytes.Contains(raw, []byte(ssSecret)) || bytes.Contains(raw, []byte(nodePass)) {
			t.Fatalf("SQLite file %s leaked secret marker!", p)
		}
	}
}
