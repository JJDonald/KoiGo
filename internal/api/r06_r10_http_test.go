package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	_ "modernc.org/sqlite"
)

func execSQLTrigger(t *testing.T, dbPath, stmt string) {
	t.Helper()
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(stmt); err != nil {
		t.Fatalf("exec trigger %q: %v", stmt, err)
	}
}

// TestR10CrossVersionLegacyIdempotencyUpgradeCompatibility verifies cross-version replay from
// pre-R10 (commit 937d122) legacy v1 HMAC digests on an upgraded SQLite DB without clearing data:
//   - Same legacy key + same body (inline & substore, including failed terminal task) -> 200 original ID, zero import/dial/quota
//   - Same legacy key + different body -> 409 conflict, zero import/dial/quota
//   - Same legacy key + ambiguous NUL body -> conservative 409 conflict
//   - New key on upgraded DB -> 202 (v2 hash), replay -> 200, diff body -> 409
//   - Direct AdmitTask write-tx race check also detects legacy keys cleanly
func TestR10CrossVersionLegacyIdempotencyUpgradeCompatibility(t *testing.T) {
	hmacSecret := []byte("r10-upgrade-hmac-secret-12345678")
	nodePayload := "name: demo-node\ntype: trojan\nserver: node1.example.invalid\nport: 443\npassword: synthetic-only\n"

	var ssFetches atomic.Int32
	ssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ssFetches.Add(1)
		_, _ = w.Write([]byte("proxies:\n  - name: demo-node\n    type: trojan\n    server: node1.example.invalid\n    port: 443\n    password: synthetic-only\n"))
	}))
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
		_ = json.Unmarshal(raw, &req)
		slot := miaospeed.SlaveEntrySlot{
			ProxyInfo:      miaospeed.ProxyInfo{Name: "demo-node", Type: "Trojan"},
			InvokeDuration: 20,
			Matrices: []miaospeed.MatrixResponse{
				{Type: miaospeed.MatrixRTTPing, Payload: `{"Value":18}`},
				{Type: miaospeed.MatrixHTTPPing, Payload: `{"Value":42}`},
			},
		}
		_ = conn.WriteJSON(map[string]any{"ID": "r1", "Progress": map[string]any{"Index": 0, "Queuing": 0, "Record": slot}})
		_ = conn.WriteJSON(map[string]any{"ID": "r1", "Result": map[string]any{"Results": []miaospeed.SlaveEntrySlot{slot}}})
	}))
	defer wsSrv.Close()

	// Dedicated non-existent subdir for N01 compatibility.
	dbPath := filepath.Join(t.TempDir(), "r10-db", "koigo.db")
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}

	// Seed two tasks using EXACT 937d122 legacy v1 HMAC hashes (simulating pre-upgrade DB).
	now := time.Now().UTC()
	legacyInlineIdem := store.HMACHashLegacyV1(hmacSecret, "idem", "alice", "legacy-inline-key")
	legacyInlineReq := store.HMACHashLegacyV1(hmacSecret, "req", "alice", "ping", "east", "0", "0", "inline", "1", "demo-node", nodePayload)
	admLegacyInline, err := st.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID:        "alice",
		IdemHash:       legacyInlineIdem,
		RequestHash:    legacyInlineReq,
		Mode:           "ping",
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"demo-node"},
		PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "inline"},
		Limits:         store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Transition legacy inline task to failed terminal (Astra explicitly checks failed terminal idempotency!).
	if _, err := st.ClaimUnit(context.Background(), admLegacyInline.UnitIDs[0], now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.FinishUnit(context.Background(), store.FinishUnitInput{
		TaskID: admLegacyInline.Task.ID, UnitID: admLegacyInline.UnitIDs[0],
		Status: store.TaskFailed, ReasonCode: "no_usable_results", Now: now,
	}); err != nil {
		t.Fatal(err)
	}

	legacySubStoreIdem := store.HMACHashLegacyV1(hmacSecret, "idem", "alice", "legacy-substore-key")
	legacySubStoreReq := store.HMACHashLegacyV1(hmacSecret, "req", "alice", "ping", "east", "0", "0", "substore", "demo")
	admLegacySubStore, err := st.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID:        "alice",
		IdemHash:       legacySubStoreIdem,
		RequestHash:    legacySubStoreReq,
		Mode:           "ping",
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"demo-node"},
		PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "substore"},
		Limits:         store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimUnit(context.Background(), admLegacySubStore.UnitIDs[0], now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.FinishUnit(context.Background(), store.FinishUnitInput{
		TaskID: admLegacySubStore.Task.ID, UnitID: admLegacySubStore.UnitIDs[0],
		Status: store.TaskSucceeded, FinalFrameReceived: true, Now: now,
	}); err != nil {
		t.Fatal(err)
	}

	// R10 round-3 edge cases:
	// (A) Legacy single comma-containing backend ["east,west"] (inline + substore)
	// (B) Legacy real dual backends ["east", "west"]
	// Notice both compute the EXACT SAME legacy v1 strings.Join(backendIDs, ",") == "east,west"!
	legacyCommaIdem := store.HMACHashLegacyV1(hmacSecret, "idem", "alice", "legacy-comma-single")
	legacyCommaReq := store.HMACHashLegacyV1(hmacSecret, "req", "alice", "ping", "east,west", "0", "0", "inline", "1", "demo-node", nodePayload)
	admLegacyComma, err := st.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID:        "alice",
		IdemHash:       legacyCommaIdem,
		RequestHash:    legacyCommaReq,
		Mode:           "ping",
		BackendIDs:     []string{"east,west"},
		DisplayAliases: []string{"demo-node"},
		PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"east,west"}, NodeCount: 1, SourceKind: "inline"},
		Limits:         store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimUnit(context.Background(), admLegacyComma.UnitIDs[0], now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.FinishUnit(context.Background(), store.FinishUnitInput{
		TaskID: admLegacyComma.Task.ID, UnitID: admLegacyComma.UnitIDs[0],
		Status: store.TaskFailed, ReasonCode: "no_usable_results", Now: now,
	}); err != nil {
		t.Fatal(err)
	}

	legacyDualIdem := store.HMACHashLegacyV1(hmacSecret, "idem", "alice", "legacy-dual-ew")
	legacyDualReq := store.HMACHashLegacyV1(hmacSecret, "req", "alice", "ping", "east,west", "0", "0", "inline", "1", "demo-node", nodePayload)
	admLegacyDual, err := st.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID:        "alice",
		IdemHash:       legacyDualIdem,
		RequestHash:    legacyDualReq,
		Mode:           "ping",
		BackendIDs:     []string{"east", "west"},
		DisplayAliases: []string{"demo-node"},
		PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"east", "west"}, NodeCount: 1, SourceKind: "inline"},
		Limits:         store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, uid := range admLegacyDual.UnitIDs {
		if _, err := st.ClaimUnit(context.Background(), uid, now); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.FinishUnit(context.Background(), store.FinishUnitInput{
			TaskID: admLegacyDual.Task.ID, UnitID: uid,
			Status: store.TaskSucceeded, FinalFrameReceived: true, Now: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	legacySubStoreCommaIdem := store.HMACHashLegacyV1(hmacSecret, "idem", "alice", "legacy-substore-comma")
	legacySubStoreCommaReq := store.HMACHashLegacyV1(hmacSecret, "req", "alice", "ping", "east,west", "0", "0", "substore", "demo")
	admLegacySSComma, err := st.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID:        "alice",
		IdemHash:       legacySubStoreCommaIdem,
		RequestHash:    legacySubStoreCommaReq,
		Mode:           "ping",
		BackendIDs:     []string{"east,west"},
		DisplayAliases: []string{"demo-node"},
		PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"east,west"}, NodeCount: 1, SourceKind: "substore"},
		Limits:         store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimUnit(context.Background(), admLegacySSComma.UnitIDs[0], now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.FinishUnit(context.Background(), store.FinishUnitInput{
		TaskID: admLegacySSComma.Task.ID, UnitID: admLegacySSComma.UnitIDs[0],
		Status: store.TaskSucceeded, FinalFrameReceived: true, Now: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen the SAME upgraded database with the new server!
	st2, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	t.Setenv("R10_UPG_ALICE", "r10-upg-alice-token")
	auth, err := access.NewAuthorizer([]access.PrincipalConfig{{
		ID: "alice", Role: "user", TokenEnv: "R10_UPG_ALICE",
		AllowedBackends: []string{"east", "west", "east,west"}, AllowedModes: []string{"ping"},
		MaxConcurrency: 2, MaxQueueDepth: 10, MaxNodesPerTask: 10, DailyNodeUnitLimit: 100,
		AllowedSubStoreResources: []string{"demo", "other"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	broker := events.NewBroker(16)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st2, broker, tracker, 2, []scheduler.BackendSpec{
		{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsSrv.URL, "http"), Token: "tok"},
		},
		{
			ID: "west", Name: "West", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsSrv.URL, "http"), Token: "tok"},
		},
		{
			ID: "east,west", Name: "EastCommaWest", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws" + strings.TrimPrefix(wsSrv.URL, "http"), Token: "tok"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer func() { _ = sched.Shutdown(context.Background()) }()

	imp, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{AllowedNodeDomainSuffixes: []string{"example.invalid"}},
		SubStore: config.SubStoreConfig{
			Enabled: true, BaseURL: ssSrv.URL, Timeout: "2s",
			Resources: []config.SubStoreResourceConfig{
				{ID: "demo", Path: "/demo", AllowedPrincipals: []string{"alice"}},
				{ID: "other", Path: "/other", AllowedPrincipals: []string{"alice"}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(api.NewServer(api.Options{
		Store: st2, Authorizer: auth, Scheduler: sched, Broker: broker,
		HMACSecret: hmacSecret, Importer: imp,
	}))
	defer httpSrv.Close()

	post := func(idem, body string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/v1/tasks", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer r10-upg-alice-token")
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

	utcDay := now.Format("2006-01-02")
	qBefore, err := st2.GetQuotaDaily(context.Background(), "alice", utcDay)
	if err != nil {
		t.Fatal(err)
	}

	inlinePayloadJSON, _ := json.Marshal(nodePayload)
	sameInlineBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"demo-node","payload":` + string(inlinePayloadJSON) + `}]}}`
	diffInlineBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"other-node","payload":` + string(inlinePayloadJSON) + `}]}}`
	ambigInlineBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"demo\u0000node","payload":` + string(inlinePayloadJSON) + `}]}}`

	// 1. Legacy inline replay (same key + same body on failed legacy task) -> 200 original task ID, ZERO dial, ZERO quota!
	resp, b := post("legacy-inline-key", sameInlineBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy inline replay expected 200, got %d body=%s", resp.StatusCode, string(b))
	}
	var br store.TaskBrief
	_ = json.Unmarshal(b, &br)
	if br.ID != admLegacyInline.Task.ID || br.Status != store.TaskFailed {
		t.Fatalf("legacy inline replay returned wrong task: got %+v want id=%s status=failed", br, admLegacyInline.Task.ID)
	}

	// 2. Legacy inline conflict (same key + different body) -> 409, ZERO dial, ZERO quota!
	resp, _ = post("legacy-inline-key", diffInlineBody)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("legacy inline diff body expected 409, got %d", resp.StatusCode)
	}

	// 3. Legacy inline ambiguous delimiter body -> conservative 409!
	resp, _ = post("legacy-inline-key", ambigInlineBody)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("legacy inline ambiguous body expected 409, got %d", resp.StatusCode)
	}

	// 4. Legacy substore replay & conflict -> 200 / 409 BEFORE any Sub-Store HTTP fetch!
	resp, b = post("legacy-substore-key", `{"backend_ids":["east"],"mode":"ping","source":{"kind":"substore","resource_id":"demo"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy substore replay expected 200, got %d body=%s", resp.StatusCode, string(b))
	}
	_ = json.Unmarshal(b, &br)
	if br.ID != admLegacySubStore.Task.ID {
		t.Fatalf("legacy substore replay returned wrong task: got %s want %s", br.ID, admLegacySubStore.Task.ID)
	}
	resp, _ = post("legacy-substore-key", `{"backend_ids":["east"],"mode":"ping","source":{"kind":"substore","resource_id":"other"}}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("legacy substore conflict expected 409, got %d", resp.StatusCode)
	}
	// 4b. R10 round-3 comma-backend & dual-backend ordering checks!
	dualEWBody := `{"backend_ids":["east","west"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"demo-node","payload":` + string(inlinePayloadJSON) + `}]}}`
	dualWEBody := `{"backend_ids":["west","east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"demo-node","payload":` + string(inlinePayloadJSON) + `}]}}`
	singleCommaBody := `{"backend_ids":["east,west"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"demo-node","payload":` + string(inlinePayloadJSON) + `}]}}`

	// Old single ["east,west"] replayed as new dual ["east","west"] MUST return 409!
	resp, b = post("legacy-comma-single", dualEWBody)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("R10 regression: legacy single [east,west] replayed as dual [east, west] expected 409, got %d body=%s", resp.StatusCode, string(b))
	}
	// Old single ["east,west"] replayed as exact same single ["east,west"] returns 200 original ID!
	resp, b = post("legacy-comma-single", singleCommaBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy single [east,west] exact replay expected 200, got %d body=%s", resp.StatusCode, string(b))
	}
	_ = json.Unmarshal(b, &br)
	if br.ID != admLegacyComma.Task.ID {
		t.Fatalf("legacy single [east,west] replay returned wrong ID: got %s want %s", br.ID, admLegacyComma.Task.ID)
	}
	// Old dual ["east","west"] replayed in SAME order ["east","west"] returns 200 original ID!
	resp, b = post("legacy-dual-ew", dualEWBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy dual [east, west] same-order replay expected 200, got %d body=%s", resp.StatusCode, string(b))
	}
	_ = json.Unmarshal(b, &br)
	if br.ID != admLegacyDual.Task.ID {
		t.Fatalf("legacy dual [east, west] replay returned wrong ID: got %s want %s", br.ID, admLegacyDual.Task.ID)
	}
	// Old dual ["east","west"] replayed in REVERSED order ["west","east"] MUST return 409!
	resp, _ = post("legacy-dual-ew", dualWEBody)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("legacy dual [east, west] reversed order expected 409, got %d", resp.StatusCode)
	}
	// Old dual ["east","west"] replayed as single ["east,west"] MUST return 409!
	resp, _ = post("legacy-dual-ew", singleCommaBody)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("legacy dual [east, west] replayed as single [east,west] expected 409, got %d", resp.StatusCode)
	}
	// Old substore single ["east,west"] replayed as dual ["east","west"] MUST return 409 BEFORE any Sub-Store fetch!
	resp, _ = post("legacy-substore-comma", `{"backend_ids":["east","west"],"mode":"ping","source":{"kind":"substore","resource_id":"demo"}}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("legacy substore single [east,west] vs dual [east, west] expected 409, got %d", resp.StatusCode)
	}

	if ssFetches.Load() != 0 || wsDials.Load() != 0 {
		t.Fatalf("legacy replay/conflict must cause ZERO substore fetches and ZERO dials: ss=%d ws=%d", ssFetches.Load(), wsDials.Load())
	}
	qAfterLegacy, _ := st2.GetQuotaDaily(context.Background(), "alice", utcDay)
	if qAfterLegacy != qBefore {
		t.Fatalf("legacy replay/conflict mutated quota: before=%+v after=%+v", qBefore, qAfterLegacy)
	}

	// 5. Direct AdmitTask (simulating concurrent race bypassing pre-import check) also enforces structural legacy checks!
	v2Idem := store.HMACHash(hmacSecret, "idem", "alice", "legacy-inline-key")
	directReplay, err := st2.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID: "alice", IdemHash: v2Idem, RequestHash: "v2-req",
		LegacyIdem: &store.LegacyIdemCheck{
			IdemHash: legacyInlineIdem, RequestHash: legacyInlineReq,
			Mode: "ping", BackendIDs: []string{"east"}, SourceKind: "inline", NodeCount: 1,
		},
		Mode: "ping", BackendIDs: []string{"east"}, DisplayAliases: []string{"demo-node"},
		Limits: store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100}, Now: now,
	})
	if err != nil || !directReplay.Replayed || directReplay.Task.ID != admLegacyInline.Task.ID {
		t.Fatalf("AdmitTask write-tx legacy replay failed: res=%+v err=%v", directReplay, err)
	}
	if _, err := st2.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID: "alice", IdemHash: v2Idem, RequestHash: "v2-req",
		LegacyIdem: &store.LegacyIdemCheck{
			IdemHash: legacyInlineIdem, RequestHash: "different-legacy-req",
			Mode: "ping", BackendIDs: []string{"east"}, SourceKind: "inline", NodeCount: 1,
		},
		Mode: "ping", BackendIDs: []string{"east"}, DisplayAliases: []string{"demo-node"},
		Limits: store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100}, Now: now,
	}); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("AdmitTask write-tx legacy conflict expected ErrIdempotencyConflict, got %v", err)
	}
	// Direct AdmitTask write-tx MUST ALSO reject legacy single ["east,west"] vs incoming dual ["east","west"]!
	v2CommaIdem := store.HMACHash(hmacSecret, "idem", "alice", "legacy-comma-single")
	if _, err := st2.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID: "alice", IdemHash: v2CommaIdem, RequestHash: "v2-req-dual",
		LegacyIdem: &store.LegacyIdemCheck{
			IdemHash: legacyCommaIdem, RequestHash: legacyCommaReq,
			Mode: "ping", BackendIDs: []string{"east", "west"}, SourceKind: "inline", NodeCount: 1,
		},
		Mode: "ping", BackendIDs: []string{"east", "west"}, DisplayAliases: []string{"demo-node"},
		Limits: store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100}, Now: now,
	}); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("AdmitTask write-tx legacy single [east,west] vs dual [east, west] expected ErrIdempotencyConflict, got %v", err)
	}

	// 6. Brand new key on upgraded DB -> 202 (v2 hash), replay -> 200, diff -> 409!
	resp, b = post("new-v2-key", sameInlineBody)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("new v2 key expected 202, got %d body=%s", resp.StatusCode, string(b))
	}
	var v2Brief store.TaskBrief
	_ = json.Unmarshal(b, &v2Brief)
	resp, b = post("new-v2-key", sameInlineBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("v2 replay expected 200, got %d body=%s", resp.StatusCode, string(b))
	}
	var v2Replay store.TaskBrief
	_ = json.Unmarshal(b, &v2Replay)
	if v2Replay.ID != v2Brief.ID {
		t.Fatalf("v2 replay ID mismatch: %s vs %s", v2Replay.ID, v2Brief.ID)
	}
	resp, _ = post("new-v2-key", diffInlineBody)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("v2 conflict expected 409, got %d", resp.StatusCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap, _ := st2.GetTaskSnapshot(context.Background(), "alice", v2Brief.ID)
		if snap != nil && snap.Status.IsTerminal() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if wsDials.Load() != 1 {
		t.Fatalf("expected exactly 1 WS dial for the single new v2 task, got %d", wsDials.Load())
	}
}

// TestR06HTTPToSchedulerToStoreCancelAndAdmitStorageFaultDegradation replicates Astra's exact R06 scenario:
//   - Ordinary 404/409/429 and caller request cancellation do NOT trip storage degradation (/healthz stays 200).
//   - Task A holds mid-Upgrade on single-concurrency east; Task B is queued.
//   - Trigger makes quota_units state='released' fail during POST /v1/tasks/{B}/cancel -> HTTP 500 (not faked cancelled).
//   - Immediately after: GET /healthz returns 503 {"ok":false}, new POST /v1/tasks returns 503,
//     and releasing A causes ZERO Upgrade/dials for B (tcpAccepts == 1).
//   - After dropping trigger and running RecoverOnStartup: B's reserved quota is released once, zero duplicate runs.
func TestR06HTTPToSchedulerToStoreCancelAndAdmitStorageFaultDegradation(t *testing.T) {
	t.Run("cancel_quota_release_write_fault_halts_dispatch_and_exposes_healthz_503", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer rawLn.Close()

		var tcpAccepts atomic.Int32
		firstAccepted := make(chan struct{})
		releaseFirst := make(chan struct{})
		var firstOnce sync.Once
		go func() {
			for {
				conn, err := rawLn.Accept()
				if err != nil {
					return
				}
				n := tcpAccepts.Add(1)
				go func(c net.Conn, seq int32) {
					defer c.Close()
					buf := make([]byte, 512)
					_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
					_, _ = c.Read(buf)
					if seq == 1 {
						firstOnce.Do(func() { close(firstAccepted) })
						<-releaseFirst
					}
				}(conn, n)
			}
		}()

		dbPath := filepath.Join(t.TempDir(), "r06-http-cancel", "koigo.db")
		st, err := store.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatal(err)
		}

		t.Setenv("R06_HTTP_ALICE", "r06-http-alice-tok")
		auth, err := access.NewAuthorizer([]access.PrincipalConfig{{
			ID: "alice", Role: "user", TokenEnv: "R06_HTTP_ALICE",
			AllowedBackends: []string{"east"}, AllowedModes: []string{"ping"},
			MaxConcurrency: 2, MaxQueueDepth: 2, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}})
		if err != nil {
			t.Fatal(err)
		}
		broker := events.NewBroker(16)
		tracker := health.NewTracker(3, 2)
		sched, err := scheduler.New(st, broker, tracker, 2, []scheduler.BackendSpec{{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{
				Address: "ws://" + rawLn.Addr().String() + "/ws", Token: "tok", DialTimeout: 20 * time.Second,
			},
		}})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()

		imp, err := importer.New(importer.Options{
			Subscription: config.SubscriptionImportConfig{AllowedNodeDomainSuffixes: []string{"example.invalid"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		httpSrv := httptest.NewServer(api.NewServer(api.Options{
			Store: st, Authorizer: auth, Scheduler: sched, Broker: broker,
			HMACSecret: []byte("r06-http-hmac-secret-1234567890"), Importer: imp,
		}))

		do := func(method, path, idem, body string) (*http.Response, []byte) {
			var r io.Reader
			if body != "" {
				r = strings.NewReader(body)
			}
			req, _ := http.NewRequest(method, httpSrv.URL+path, r)
			if path != "/healthz" {
				req.Header.Set("Authorization", "Bearer r06-http-alice-tok")
			}
			if idem != "" {
				req.Header.Set("Idempotency-Key", idem)
			}
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp, b
		}

		nodeBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"demo-node","payload":"name: demo-node\ntype: trojan\nserver: node1.example.invalid\nport: 443\n"}]}}`

		// 1. Ordinary 404 cancel MUST NOT trip degradation.
		resp, _ := do(http.MethodPost, "/v1/tasks/nonexistent/cancel", "", "")
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown cancel expected 404, got %d", resp.StatusCode)
		}
		resp, b := do(http.MethodGet, "/healthz", "", "")
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), `"ok":true`) {
			t.Fatalf("ordinary 404 must not degrade /healthz: %d %s", resp.StatusCode, string(b))
		}

		// 2. Submit A (running, held mid-upgrade) and B (queued).
		resp, b = do(http.MethodPost, "/v1/tasks", "r06-a", nodeBody)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("submit A expected 202, got %d %s", resp.StatusCode, string(b))
		}
		var brA, brB store.TaskBrief
		_ = json.Unmarshal(b, &brA)
		select {
		case <-firstAccepted:
		case <-time.After(3 * time.Second):
			t.Fatal("Task A never reached raw TCP backend")
		}

		resp, b = do(http.MethodPost, "/v1/tasks", "r06-b", nodeBody)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("submit B expected 202, got %d %s", resp.StatusCode, string(b))
		}
		_ = json.Unmarshal(b, &brB)

		// Ordinary 409 conflict and 429 queue full MUST NOT trip degradation!
		diffBody := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"other-node","payload":"name: other-node\ntype: trojan\nserver: node1.example.invalid\nport: 443\n"}]}}`
		resp, _ = do(http.MethodPost, "/v1/tasks", "r06-b", diffBody)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 conflict, got %d", resp.StatusCode)
		}
		resp, _ = do(http.MethodPost, "/v1/tasks", "r06-queue-full", nodeBody)
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 queue_full, got %d", resp.StatusCode)
		}
		resp, b = do(http.MethodGet, "/healthz", "", "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("ordinary 409/429 must not degrade /healthz: %d %s", resp.StatusCode, string(b))
		}

		// 3. Inject SQLite trigger causing quota_units -> released to roll back during CancelTask(B)!
		execSQLTrigger(t, dbPath, `CREATE TRIGGER fail_quota_release BEFORE UPDATE ON quota_units WHEN NEW.state = 'released' BEGIN SELECT RAISE(ABORT, 'injected_disk_fault'); END;`)

		resp, b = do(http.MethodPost, "/v1/tasks/"+brB.ID+"/cancel", "", "")
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("cancel under storage write fault expected 500, got %d body=%s", resp.StatusCode, string(b))
		}
		// Task B must NOT be falsely reported cancelled in DB!
		snapB, err := st.GetTaskSnapshot(context.Background(), "alice", brB.ID)
		if err != nil || snapB.Status != store.TaskQueued {
			t.Fatalf("rolled-back cancel must leave B queued (not fake cancelled), got err=%v snap=%+v", err, snapB)
		}

		// 4. Immediately verify /healthz exposes 503 {"ok":false} and new submissions are rejected with 503!
		resp, b = do(http.MethodGet, "/healthz", "", "")
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(b), `"ok":false`) {
			t.Fatalf("storage fault during cancel must degrade /healthz to 503 ok=false, got %d %s", resp.StatusCode, string(b))
		}
		resp, _ = do(http.MethodPost, "/v1/tasks", "r06-after-fault", nodeBody)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("new POST after storage fault expected 503, got %d", resp.StatusCode)
		}

		// 5. Release Task A's TCP connection -> Task B MUST NEVER be dialed!
		close(releaseFirst)
		time.Sleep(150 * time.Millisecond)
		if got := tcpAccepts.Load(); got != 1 {
			t.Fatalf("R06 regression: Task B dialed backend after cancel storage fault! tcpAccepts=%d, want 1", got)
		}

		// 6. Drop trigger, stop server, reopen DB + RecoverOnStartup -> reserved quota released ONCE, zero duplicate dials!
		execSQLTrigger(t, dbPath, `DROP TRIGGER fail_quota_release;`)
		httpSrv.Close()
		_ = sched.Shutdown(context.Background())
		_ = st.Close()

		st2, err := store.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()
		if _, err := st2.RecoverOnStartup(context.Background(), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		q, err := st2.GetQuotaDaily(context.Background(), "alice", time.Now().UTC().Format("2006-01-02"))
		if err != nil {
			t.Fatal(err)
		}
		if q.NodesUsed != 1 || q.NodesReserved != 0 {
			t.Fatalf("after recovery expected A used=1 and B reserved=0 released once, got %+v", q)
		}
		if got := tcpAccepts.Load(); got != 1 {
			t.Fatalf("recovery caused unexpected re-dial: tcpAccepts=%d", got)
		}
	})

	t.Run("admit_write_fault_trips_degradation_and_healthz_503", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "r06-http-admit", "koigo.db")
		st, err := store.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		t.Setenv("R06_ADM_ALICE", "r06-adm-alice-tok")
		auth, err := access.NewAuthorizer([]access.PrincipalConfig{{
			ID: "alice", Role: "user", TokenEnv: "R06_ADM_ALICE",
			AllowedBackends: []string{"east"}, AllowedModes: []string{"ping"},
			MaxConcurrency: 1, MaxQueueDepth: 5, MaxNodesPerTask: 10, DailyNodeUnitLimit: 10,
		}})
		if err != nil {
			t.Fatal(err)
		}
		broker := events.NewBroker(16)
		tracker := health.NewTracker(3, 2)
		sched, err := scheduler.New(st, broker, tracker, 2, []scheduler.BackendSpec{{
			ID: "east", Name: "East", AdminEnabled: true, AllowedModes: []string{"ping"},
			APIVersion: miaospeed.APIV1, Invoker: "1", MaxConcurrency: 1,
			Endpoint: miaospeed.EndpointConfig{Address: "ws://127.0.0.1:1/ws", Token: "tok"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		sched.Start()
		defer func() { _ = sched.Shutdown(context.Background()) }()

		imp, _ := importer.New(importer.Options{
			Subscription: config.SubscriptionImportConfig{AllowedNodeDomainSuffixes: []string{"example.invalid"}},
		})
		httpSrv := httptest.NewServer(api.NewServer(api.Options{
			Store: st, Authorizer: auth, Scheduler: sched, Broker: broker,
			HMACSecret: []byte("r06-adm-hmac-secret-1234567890"), Importer: imp,
		}))
		defer httpSrv.Close()

		execSQLTrigger(t, dbPath, `CREATE TRIGGER fail_admit_insert BEFORE INSERT ON tasks BEGIN SELECT RAISE(ABORT, 'disk_readonly'); END;`)
		defer execSQLTrigger(t, dbPath, `DROP TRIGGER fail_admit_insert;`)

		body := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"demo-node","payload":"name: demo-node\ntype: trojan\nserver: node1.example.invalid\nport: 443\n"}]}}`
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/v1/tasks", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer r06-adm-alice-tok")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "admit-fault-1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("admit storage fault expected 500, got %d", resp.StatusCode)
		}

		// /healthz MUST now return 503 {"ok":false}!
		hResp, err := http.Get(httpSrv.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		hb, _ := io.ReadAll(hResp.Body)
		_ = hResp.Body.Close()
		if hResp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(hb), `"ok":false`) {
			t.Fatalf("admit storage fault must degrade /healthz to 503 ok=false, got %d %s", hResp.StatusCode, string(hb))
		}
	})
}
