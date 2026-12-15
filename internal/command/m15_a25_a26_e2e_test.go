package command

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

type m15CapturedWS struct {
	BackendID      string
	APIVersion     miaospeed.APIVersion
	SignatureValid bool
	Request        miaospeed.Request
	RawJSON        []byte
}

type m15StrictScriptWS struct {
	id         string
	apiVersion miaospeed.APIVersion
	token      string
	buildToken string
	srv        *httptest.Server
	wsAddr     string

	mu       sync.Mutex
	captured []m15CapturedWS
	handler  func(conn *websocket.Conn, req miaospeed.Request)
}

func newM15StrictScriptWS(t *testing.T, id string, apiVer miaospeed.APIVersion, token, buildToken string) *m15StrictScriptWS {
	t.Helper()
	b := &m15StrictScriptWS{
		id:         id,
		apiVersion: apiVer,
		token:      token,
		buildToken: buildToken,
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var wireReq miaospeed.Request
		if err := json.Unmarshal(msg, &wireReq); err != nil {
			_ = conn.WriteJSON(map[string]any{"Error": "invalid json request"})
			return
		}
		// Ensure V1 requests that omit ApiVersion on wire still sign with backend's configured version.
		if wireReq.Configs.ApiVersion == 0 {
			wireReq.Configs.ApiVersion = b.apiVersion
		}
		expectedSig, _, sigErr := miaospeed.SignRequest(wireReq, b.token, b.buildToken)
		sigOK := sigErr == nil && wireReq.Challenge != "" && wireReq.Challenge == expectedSig

		b.mu.Lock()
		b.captured = append(b.captured, m15CapturedWS{
			BackendID:      b.id,
			APIVersion:     wireReq.Configs.ApiVersion,
			SignatureValid: sigOK,
			Request:        wireReq,
			RawJSON:        append([]byte(nil), msg...),
		})
		fn := b.handler
		b.mu.Unlock()

		// STRICT signature enforcement including Configs.Scripts and Options.Matrices Params!
		if !sigOK {
			_ = conn.WriteJSON(map[string]any{"Error": "challenge signature mismatch"})
			return
		}
		if fn != nil {
			fn(conn, wireReq)
		}
	}))
	b.wsAddr = strings.TrimPrefix(b.srv.URL, "http://")
	t.Cleanup(func() { b.srv.Close() })
	return b
}

func (b *m15StrictScriptWS) setHandler(fn func(conn *websocket.Conn, req miaospeed.Request)) {
	b.mu.Lock()
	b.handler = fn
	b.mu.Unlock()
}

func (b *m15StrictScriptWS) requests() []m15CapturedWS {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]m15CapturedWS, len(b.captured))
	copy(out, b.captured)
	return out
}

type m15CountableReader struct {
	imp        *importer.Service
	nodes      []miaospeed.RequestNode
	fetchCalls atomic.Int64
}

func (r *m15CountableReader) FetchHTTPS(_ context.Context, _ *access.Principal, _ string, _ int) ([]miaospeed.RequestNode, error) {
	r.fetchCalls.Add(1)
	return append([]miaospeed.RequestNode(nil), r.nodes...), nil
}

func (r *m15CountableReader) FetchConvertedHTTPS(_ context.Context, _ *access.Principal, _ importer.SubconverterPolicy, _ string, _ bool, _ string, _ string, _ int) ([]miaospeed.RequestNode, error) {
	r.fetchCalls.Add(1)
	return append([]miaospeed.RequestNode(nil), r.nodes...), nil
}

func (r *m15CountableReader) FetchSubStore(_ context.Context, _ *access.Principal, _ string, _ int) ([]miaospeed.RequestNode, error) {
	r.fetchCalls.Add(1)
	return append([]miaospeed.RequestNode(nil), r.nodes...), nil
}

func (r *m15CountableReader) ValidateDocument(body []byte, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.imp.ParseAndValidateDocument(body, hardMaxNodes)
}

func (r *m15CountableReader) ValidateLocalNodes(nodes []miaospeed.RequestNode, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.imp.ValidateLocalNodes(nodes, hardMaxNodes)
}

func (r *m15CountableReader) MaxBodyBytes() int64    { return 2 << 20 }
func (r *m15CountableReader) InputHardMaxNodes() int { return 200 }

func randomTestKey32(t *testing.T) []byte {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return buf
}

func waitM15TaskTerminal(t *testing.T, st *store.Store, ownerID, taskID string) *store.TaskSnapshot {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		snap, err := st.GetTaskSnapshot(context.Background(), ownerID, taskID)
		if err == nil && snap != nil && snap.Status.IsTerminal() {
			return snap
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("task %s did not reach terminal state in time", taskID)
	return nil
}

func TestM15_A25_A26_DualBackendSignedScriptsMergeGeoAndFailClosed(t *testing.T) {
	ctx := context.Background()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	repoResRoot := filepath.Join(repoRoot, "resources")

	// Prepare an isolated temp resources_root containing copies of synced builtin scripts + attack fixtures.
	base := t.TempDir()
	resRoot := filepath.Join(base, "resources")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(resRoot, "scripts", "builtin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	ytBytes, err := os.ReadFile(filepath.Join(repoResRoot, "scripts", "builtin", "youtube.js"))
	if err != nil {
		t.Fatalf("read synced youtube.js: %v", err)
	}
	nfBytes, err := os.ReadFile(filepath.Join(repoResRoot, "scripts", "builtin", "netflix.js"))
	if err != nil {
		t.Fatalf("read synced netflix.js: %v", err)
	}
	if err := os.WriteFile(filepath.Join(resRoot, "scripts", "builtin", "youtube.js"), ytBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resRoot, "scripts", "builtin", "netflix.js"), nfBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	oversizedJS := "const big = '" + strings.Repeat("X", int(migrate.DefaultMaxSingleScriptBytes)+128) + "';"
	if err := os.WriteFile(filepath.Join(resRoot, "scripts", "oversized.js"), []byte(oversizedJS), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "SECRET_OUTSIDE_999.js")
	if err := os.WriteFile(outsideFile, []byte("function handler(){return {text:'SECRET_LEAK'};}"), 0o600); err != nil {
		t.Fatal(err)
	}
	symCreated := os.Symlink(outsideFile, filepath.Join(resRoot, "scripts", "sym_escape.js")) == nil
	hlCreated := os.Link(outsideFile, filepath.Join(resRoot, "scripts", "hl_escape.js")) == nil

	// Spin up TWO real loopback Miaospeed Mock WS backends: API v1 (beV1) and API v2 (beV2).
	const (
		tokV1      = "SYNTH_M15_TOK_V1"
		tokV2      = "SYNTH_M15_TOK_V2"
		buildTokV2 = "SYNTH_M15_BUILD_V2"
		inlineJS   = "function handler(){ const SECRET_INLINE_JS_CANARY_M15 = 1; return { text: 'ok' }; }"
		geoInJS    = "function handler(){ const SECRET_GEO_IN_CANARY_M15 = 1; return { country_code: 'US' }; }"
		geoOutJS   = "function handler(){ const SECRET_GEO_OUT_CANARY_M15 = 1; return { country_code: 'JP' }; }"
	)
	beV1 := newM15StrictScriptWS(t, "beV1", miaospeed.APIV1, tokV1, "")
	beV2 := newM15StrictScriptWS(t, "beV2", miaospeed.APIV2, tokV2, buildTokV2)

	// Negative signature tamper verification: prove tampered Configs.Scripts content fails Mock WS verification!
	t.Run("tampered_script_signature_rejected_by_mock_ws", func(t *testing.T) {
		goodReq := miaospeed.Request{
			Basics:         miaospeed.RequestBasics{ID: "tamper-1", Slave: "beV2", Invoker: "100001"},
			Options:        miaospeed.RequestOptions{Matrices: []miaospeed.MatrixEntry{{Type: miaospeed.MatrixScriptTest, Params: "script#0"}}},
			Configs:        miaospeed.RequestConfigs{ApiVersion: miaospeed.APIV2, Scripts: []miaospeed.Script{{ID: "script#0", Type: miaospeed.ScriptTypeMedia, Content: inlineJS, TimeoutMillis: 5000}}},
			Vendor:         miaospeed.VendorClash,
			Nodes:          []miaospeed.RequestNode{{Name: "N0", Payload: "name: N0\ntype: ss\n"}},
			RandomSequence: "rand-tamper",
		}
		wireBytes, _, err := miaospeed.MarshalWireRequest(goodReq, tokV2, buildTokV2, miaospeed.MarshalOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(wireBytes), "return { text: 'ok' }", "return { text: 'EVIL' }", 1)
		wsURL := "ws://" + beV2.wsAddr
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.WriteMessage(websocket.TextMessage, []byte(tampered)); err != nil {
			t.Fatal(err)
		}
		_, respMsg, err := conn.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(respMsg), "challenge signature mismatch") {
			t.Fatalf("expected signature rejection for tampered script content, got: %s", string(respMsg))
		}
		reqs := beV2.requests()
		if len(reqs) == 0 || reqs[len(reqs)-1].SignatureValid {
			t.Fatalf("expected SignatureValid=false on tampered request")
		}
	})

	// Build Koipy synthetic catalog with inline, relative, /app/resources mapped, GEO overrides, and Fail-Closed bad scripts.
	var extraBadScripts strings.Builder
	if symCreated {
		extraBadScripts.WriteString("\n    - name: bad_sym\n      type: gojajs\n      content: scripts/sym_escape.js\n")
	}
	if hlCreated {
		extraBadScripts.WriteString("\n    - name: bad_hl\n      type: gojajs\n      content: scripts/hl_escape.js\n")
	}
	koipyYAML := `
admin: [9007199254740993]
user: [9007199254740993]
slaveConfig:
  speedScheduling: concurrent
  slaves:
    - id: beV1
      type: miaospeed
      address: "` + beV1.wsAddr + `"
      tls: false
      invoker: "100001"
      token: "` + tokV1 + `"
      option:
        apiVersion: 1
    - id: beV2
      type: miaospeed
      address: "` + beV2.wsAddr + `"
      tls: false
      invoker: "100001"
      token: "` + tokV2 + `"
      buildtoken: "` + buildTokV2 + `"
      option:
        apiVersion: 2
scriptConfig:
  scripts:
    - name: InlineUnlock
      type: gojajs
      rank: -10
      timeout: 4500
      content: "` + inlineJS + `"
    - name: YouTube
      type: gojajs
      rank: 5
      content: "resources/scripts/builtin/youtube.js"
    - name: Netflix
      type: gojajs
      rank: 10
      content: "/app/resources/scripts/builtin/netflix.js"
    - name: GEOIP_INBOUND
      type: gojajs
      rank: -100
      content: "` + geoInJS + `"
    - name: GEOIP_OUTBOUND
      type: gojajs
      rank: -99
      content: "` + geoOutJS + `"
    - name: bad_missing
      type: gojajs
      content: "scripts/does_not_exist.js"
    - name: bad_dotdot
      type: gojajs
      content: "../outside/SECRET_OUTSIDE_999.js"
    - name: bad_oversized
      type: gojajs
      content: "scripts/oversized.js"
    - name: bad_py
      type: cpython
      content: "scripts/x.py"
    - name: bad_gofunc_unknown
      type: gofunc` + extraBadScripts.String()

	cat, err := migrate.LoadStaticCatalogBytes([]byte(koipyYAML), resRoot)
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes: %v", err)
	}

	// Setup isolated SQLite store (schema v9), M07 authorizer, Scheduler, Resolver, Admitter.
	dbDir := filepath.Join(base, "db")
	if err := os.Mkdir(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dbDir, 0o700)
	dbPath := filepath.Join(dbDir, "koigo.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	keys, err := store.NewCryptoKeyRing(randomTestKey32(t), randomTestKey32(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureIdentityKeyMetadata(ctx, keys, "m15_test"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID: "test", IdempotencyKey: "seed-user-use",
		TelegramUID: 9007199254740993, Permission: store.PermissionUse, Enabled: true,
		Now: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	tgAuth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
		AllowedBackends:         []string{"beV1", "beV2"},
		AllowedModes:            []string{"ping", "speed"},
		MaxConcurrency:          4,
		MaxQueueDepth:           10,
		MaxNodesPerTask:         50,
		DailyNodeUnitLimit:      500,
		DailyWorkLimit:          5000,
		MaxDownloadDurationS:    15,
		MaxDownloadThreads:      4,
		AllowSubscriptionImport: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	broker := events.NewBroker(64)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, 4, []scheduler.BackendSpec{
		{
			ID: "beV1", Name: "Backend V1", Invoker: "100001", APIVersion: miaospeed.APIV1,
			AdminEnabled: true, AllowedModes: []string{"ping", "speed"}, SupportsUDP: true,
			Endpoint: miaospeed.EndpointConfig{Address: beV1.wsAddr, Token: tokV1},
		},
		{
			ID: "beV2", Name: "Backend V2", Invoker: "100001", APIVersion: miaospeed.APIV2,
			AdminEnabled: true, AllowedModes: []string{"ping", "speed"}, SupportsUDP: true,
			Endpoint: miaospeed.EndpointConfig{Address: beV2.wsAddr, Token: tokV2, BuildToken: buildTokV2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sched.Shutdown(shutCtx)
	}()

	admitPol := AdmitPolicy{ResourcesRoot: resRoot}
	idemSecret := []byte("0123456789abcdef0123456789abcdef")
	res, err := NewResolver(cat, tgAuth)
	if err != nil {
		t.Fatal(err)
	}
	res.BindExecutionRuntime(sched, st, idemSecret, admitPol)
	admitter, err := NewAdmitter(cat, tgAuth, keys, sched, st, idemSecret, admitPol)
	if err != nil {
		t.Fatal(err)
	}

	imp, err := importer.New(importer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	reader := &m15CountableReader{
		imp: imp,
		nodes: []miaospeed.RequestNode{
			{Name: "HK Relay", Payload: "name: HK Relay\ntype: ss\nserver: hk.example.invalid\nport: 443\ncipher: aes-128-gcm\npassword: p1\n"},
			{Name: "JP Node", Payload: "name: JP Node\ntype: ss\nserver: jp.example.invalid\nport: 443\ncipher: aes-128-gcm\npassword: p2\n"},
			{Name: "US Node", Payload: "name: US Node\ntype: ss\nserver: us.example.invalid\nport: 443\ncipher: aes-128-gcm\npassword: p3\n"},
		},
	}
	actor := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   9007199254740993,
		ChatID:   9007199254740993,
		ChatType: access.ChatPrivate,
	}

	// 1. A25 Fail-Closed matrix: zero external fetch, zero quota deduction!
	t.Run("A25_fail_closed_zero_fetch_and_zero_quota", func(t *testing.T) {
		badCases := []struct {
			script   string
			wantStat ResolveStatus
			wantCode string
		}{
			{"bad_missing", StatusBlocked, "script_file_missing"},
			{"bad_dotdot", StatusBlocked, "script_path_escape"},
			{"bad_oversized", StatusBlocked, "script_size_exceeded"},
			{"bad_py", StatusBlocked, "script_cpython_unsupported"},
			{"bad_gofunc_unknown", StatusBlocked, "script_gofunc_unknown_name"},
			{"USPEED_AVERAGE", StatusUnsupported, "upload_api_v3_unsupported"},
			{"TEST_PING_MAX_CONN", StatusUnsupported, "builtin_check_unsupported_execution"},
		}
		if symCreated {
			badCases = append(badCases, struct {
				script   string
				wantStat ResolveStatus
				wantCode string
			}{"bad_sym", StatusBlocked, "script_symlink_escape"})
		}
		if hlCreated {
			badCases = append(badCases, struct {
				script   string
				wantStat ResolveStatus
				wantCode string
			}{"bad_hl", StatusBlocked, "script_hardlink_forbidden"})
		}

		for _, tc := range badCases {
			p := res.Resolve(ctx, ResolveInput{
				Actor:   actor,
				RawText: "/test?s=beV1&script=" + tc.script + "&sort=o https://sub.example.invalid/m15",
			})
			pv := p.Preview()
			if p.Status() != tc.wantStat || pv.Capabilities.Executable || !hasDiagCode(pv.Diagnostics, tc.wantCode) {
				t.Fatalf("bad script %q: got status=%s exec=%v diags=%+v, want %s/%s",
					tc.script, p.Status(), pv.Capabilities.Executable, pv.Diagnostics, tc.wantStat, tc.wantCode)
			}
			// Attempting Prepare MUST fail-closed with zero external source fetch.
			pp := admitter.Prepare(ctx, res, PrepareInput{Plan: p, Actor: actor, Reader: reader})
			if pp.Status() == StatusReady {
				t.Fatalf("bad script %q must never reach StatusReady", tc.script)
			}
		}
		if reader.fetchCalls.Load() != 0 {
			t.Fatalf("Fail-Closed bad scripts triggered %d external fetches, want 0", reader.fetchCalls.Load())
		}
		subj, err := tgAuth.ResolveSubject(ctx, actor, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		q, err := st.GetQuotaDaily(ctx, subj.OwnerID, time.Now().UTC().Format("2006-01-02"))
		if err == nil && (q.NodesReserved != 0 || q.NodesUsed != 0 || q.WorkReserved != 0 || q.WorkUsed != 0) {
			t.Fatalf("Fail-Closed bad scripts deducted quota: %+v", q)
		}
	})

	// 2. A26 Dual-backend API v1 + v2 pure-script signed dispatch, merging ("解锁" & "不解锁" usable, timeout/error/unknown-extra distinguished).
	t.Run("A26_dual_backend_v1_v2_signed_pure_script_dispatch_and_merge", func(t *testing.T) {
		respondScripts := func(conn *websocket.Conn, req miaospeed.Request) {
			// For API v2 send queuing progress first, then per-node records, then final result.
			if req.Configs.ApiVersion == miaospeed.APIV2 {
				_ = conn.WriteJSON(map[string]any{
					"ID": req.Basics.ID, "MiaoSpeedVersion": "4.8.0-mock",
					"Progress": map[string]any{"Index": 0, "Queuing": 1},
				})
			}
			// Find script IDs in exact requested order (3 scripts: InlineUnlock, YouTube, Netflix).
			var ids []string
			for _, m := range req.Options.Matrices {
				if m.Type == miaospeed.MatrixScriptTest {
					ids = append(ids, m.Params)
				}
			}
			records := make([]map[string]any, len(req.Nodes))
			for idx, n := range req.Nodes {
				var mats []map[string]any
				switch idx {
				case 0:
					// Valid "解锁(US)" + "不解锁" + malicious control/BiDi + unknown extra key!
					mats = []map[string]any{
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[2] + `","Text":"不解锁","TimeElapsed":45}`},
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"evil_injected","Text":"SPOOFED","TimeElapsed":1}`},
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[0] + `","Text":"解锁(US)\u0007\r\n\u202e","TimeElapsed":50}`},
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[1] + `","Text":"送中(CN)","TimeElapsed":55}`},
					}
				case 1:
					// All scripts return explicit "不解锁" -> MUST STILL BE USABLE!
					for _, id := range ids {
						mats = append(mats, map[string]any{
							"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + id + `","Text":"不解锁","TimeElapsed":40}`,
						})
					}
				case 2:
					// On beV1: all scripts return valid region codes -> beV1 reaches TaskSucceeded (3/3 usable)!
					// On beV2: all scripts time out -> beV2 reaches TaskPartial (2/3 usable, slot 2 unusable script_timeout)!
					if req.Configs.ApiVersion == miaospeed.APIV1 {
						for _, id := range ids {
							mats = append(mats, map[string]any{
								"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + id + `","Text":"JP","TimeElapsed":35}`,
							})
						}
					} else {
						// M15-R2: Real upstream 5-field empty-Text timeout payloads matching each script's effective timeout
						// (InlineUnlock=4500ms, YouTube/Netflix default=10000ms).
						timeoutsByID := make(map[string]uint64, len(req.Configs.Scripts))
						for _, sc := range req.Configs.Scripts {
							timeoutsByID[sc.ID] = sc.TimeoutMillis
						}
						for _, id := range ids {
							elapsed := int64(miaospeed.ClampScriptTimeoutMs(timeoutsByID[id])) + 5
							mats = append(mats, map[string]any{
								"Type": "TEST_SCRIPT",
								"Payload": func() string {
									b, _ := json.Marshal(miaospeed.ScriptResult{
										Key:         id,
										Text:        "",
										TimeElapsed: elapsed,
									})
									return string(b)
								}(),
							})
						}
					}
				}
				rec := map[string]any{
					"ProxyInfo":      map[string]any{"Name": n.Name, "Type": "Shadowsocks"},
					"InvokeDuration": 120,
					"Matrices":       mats,
				}
				records[idx] = rec
				_ = conn.WriteJSON(map[string]any{
					"ID": req.Basics.ID, "MiaoSpeedVersion": "4.8.0-mock",
					"Progress": map[string]any{"Index": idx, "Queuing": 0, "Record": rec},
				})
			}
			_ = conn.WriteJSON(map[string]any{
				"ID": req.Basics.ID, "MiaoSpeedVersion": "4.8.0-mock",
				"Result": map[string]any{"Results": records},
			})
		}
		beV1.setHandler(respondScripts)
		beV2.setHandler(respondScripts)

		// Request Netflix, YouTube, InlineUnlock (unsorted in query) -> must stably sort by rank: InlineUnlock(-10), YouTube(5), Netflix(10).
		plan := res.Resolve(ctx, ResolveInput{
			Actor:   actor,
			RawText: "/test?s=beV1,beV2&script=Netflix,YouTube,InlineUnlock&sort=o https://sub.example.invalid/m15-scripts",
		})
		if plan.Status() != StatusCandidateReady {
			t.Fatalf("Resolve expected candidate_ready, got %s diags=%+v", plan.Status(), plan.Preview().Diagnostics)
		}
		// PlanPreview MUST NOT leak raw custom script names or JS source!
		pvJSON, _ := json.Marshal(plan.Preview())
		for _, leak := range []string{"InlineUnlock", "YouTube", "Netflix", "SECRET_INLINE_JS_CANARY_M15", "SECRET_GEO_IN_CANARY_M15", resRoot} {
			if strings.Contains(string(pvJSON), leak) {
				t.Fatalf("PlanPreview JSON leaked %q:\n%s", leak, string(pvJSON))
			}
		}

		prepared := admitter.Prepare(ctx, res, PrepareInput{
			Plan: plan, Actor: actor, Reader: reader, IdempotencyKey: "m15-dual-scripts-1",
		})
		if prepared.Status() != StatusReady {
			t.Fatalf("Prepare expected ready, got %s diags=%+v", prepared.Status(), prepared.Preview().Diagnostics)
		}
		// Work cost for pure-script task MUST be 0!
		if prepared.Preview().Quota.WorkUnits == nil || *prepared.Preview().Quota.WorkUnits != 0 {
			t.Fatalf("pure-script work_units expected 0, got %+v", prepared.Preview().Quota)
		}

		admitRes, err := admitter.Admit(ctx, AdmitPlanInput{
			Prepared: prepared, Actor: actor, IdempotencyKey: "m15-dual-scripts-1",
		})
		if err != nil {
			t.Fatalf("Admit: %v", err)
		}

		subj, _ := tgAuth.ResolveSubject(ctx, actor, time.Time{})
		snap := waitM15TaskTerminal(t, st, subj.OwnerID, admitRes.Task.ID)

		// Verify BOTH API v1 and API v2 backends received valid signed requests with exact Configs.Scripts!
		r1 := beV1.requests()
		r2 := beV2.requests()
		if len(r1) == 0 || !r1[len(r1)-1].SignatureValid {
			t.Fatalf("beV1 (API v1) signature verification failed or not called: %+v", r1)
		}
		if len(r2) == 0 || !r2[len(r2)-1].SignatureValid {
			t.Fatalf("beV2 (API v2) signature verification failed or not called: %+v", r2)
		}
		for _, capReq := range []m15CapturedWS{r1[len(r1)-1], r2[len(r2)-1]} {
			if len(capReq.Request.Configs.Scripts) != 3 {
				t.Fatalf("%s expected 3 media scripts (zero GEO scripts!), got %d", capReq.BackendID, len(capReq.Request.Configs.Scripts))
			}
			if capReq.Request.Configs.Scripts[0].TimeoutMillis != 4500 ||
				capReq.Request.Configs.Scripts[0].Type != miaospeed.ScriptTypeMedia ||
				capReq.Request.Configs.Scripts[1].Content != string(ytBytes) ||
				capReq.Request.Configs.Scripts[2].Content != string(nfBytes) {
				t.Fatalf("%s received unexpected scripts: %+v", capReq.BackendID, capReq.Request.Configs.Scripts)
			}
			// Ensure GEOIP scripts were NOT injected!
			for _, sc := range capReq.Request.Configs.Scripts {
				if sc.Type == miaospeed.ScriptTypeIP {
					t.Fatalf("%s leaked ScriptTypeIP into ordinary script task", capReq.BackendID)
				}
			}
			// Verify Options.Matrices match Configs.Scripts IDs in exact rank order!
			if len(capReq.Request.Options.Matrices) != 3 {
				t.Fatalf("%s expected 3 TEST_SCRIPT matrices, got %+v", capReq.BackendID, capReq.Request.Options.Matrices)
			}
			for i := 0; i < 3; i++ {
				if capReq.Request.Options.Matrices[i].Type != miaospeed.MatrixScriptTest ||
					capReq.Request.Options.Matrices[i].Params != capReq.Request.Configs.Scripts[i].ID {
					t.Fatalf("%s matrix[%d] mismatch: mat=%+v script=%+v", capReq.BackendID, i, capReq.Request.Options.Matrices[i], capReq.Request.Configs.Scripts[i])
				}
			}
		}

		// Verify business outcomes:
		// beV1: all 3 slots valid (including "不解锁" and "JP") -> TaskSucceeded (3/3 usable)!
		// beV2: 2 slots valid ("解锁"/"不解锁") + 1 slot script_timeout -> TaskPartial (2/3 usable)!
		if len(snap.Units) != 2 {
			t.Fatalf("expected 2 units, got %d", len(snap.Units))
		}
		u1, u2 := snap.Units[0], snap.Units[1]
		if u1.Status != store.TaskSucceeded || u1.Stats.UsableSlots != 3 {
			t.Fatalf("beV1 pure-script unit expected succeeded (3/3 usable), got status=%s stats=%+v", u1.Status, u1.Stats)
		}
		if u2.Status != store.TaskPartial || u2.Stats.UsableSlots != 2 {
			t.Fatalf("beV2 unit expected partial (2/3 usable), got status=%s stats=%+v", u2.Status, u2.Stats)
		}
		if u2.Slots[2].Usable || u2.Slots[2].ReasonCode != miaospeed.ReasonScriptTimeout {
			t.Fatalf("beV2 slot 2 expected unusable script_timeout, got %+v", u2.Slots[2])
		}
		// Verify slot 0 rejected evil_injected and sanitized control/BiDi chars!
		if len(u1.Slots[0].Metrics) != 3 {
			t.Fatalf("slot 0 expected exactly 3 script metrics (evil_injected rejected), got %+v", u1.Slots[0].Metrics)
		}
		m0Map := u1.Slots[0].Metrics[0].Value.(map[string]any)
		if strings.ContainsAny(m0Map["text"].(string), "\x07\r\n\u202e") {
			t.Fatalf("slot 0 script text was not sanitized: %q", m0Map["text"])
		}

		// Verify SQLite DB + WAL bytes contain ZERO raw JS source code or host paths!
		for _, path := range []string{dbPath, dbPath + "-wal"} {
			if raw, err := os.ReadFile(path); err == nil {
				s := string(raw)
				for _, secret := range []string{"SECRET_INLINE_JS_CANARY_M15", "retryytb()", "netflix.reactContext", resRoot} {
					if strings.Contains(s, secret) {
						t.Fatalf("SQLite file %s leaked raw JS/path %q", filepath.Base(path), secret)
					}
				}
			}
		}
	})

	// 3. Directional GEO ScriptTypeIP injection + strict ordinary-command IP redaction.
	t.Run("A25_A26_directional_geo_script_ip_override_and_redaction", func(t *testing.T) {
		beV1.setHandler(func(conn *websocket.Conn, req miaospeed.Request) {
			rec := map[string]any{
				"ProxyInfo":      map[string]any{"Name": "HK Relay", "Type": "Shadowsocks"},
				"InvokeDuration": 75,
				"Matrices": []map[string]any{
					{
						"Type":    "GEOIP_INBOUND",
						"Payload": `{"Domain":"edge.example","MainStack":{"country_code":"US","asn":13335,"ip":"203.0.113.42"}}`,
					},
				},
			}
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 0, "Record": rec}})
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Result": map[string]any{"Results": []any{rec}}})
		})

		plan := res.Resolve(ctx, ResolveInput{
			Actor:   actor,
			RawText: "/test?s=beV1&script=GEOIP_INBOUND&sort=o https://sub.example.invalid/m15-geo",
		})
		if plan.Status() != StatusCandidateReady {
			t.Fatalf("GEOIP_INBOUND resolve failed: status=%s diags=%+v", plan.Status(), plan.Preview().Diagnostics)
		}
		// Ordinary /test with GEO MUST NEVER grant FullIP!
		if plan.Preview().FullIP.Eligible || plan.Preview().FullIP.ReasonCode != "ordinary_command_never_gets_full_ip" {
			t.Fatalf("ordinary /test GEO must keep FullIP.Eligible=false: %+v", plan.Preview().FullIP)
		}

		oneNodeReader := &m15CountableReader{imp: imp, nodes: reader.nodes[:1]}
		prepared := admitter.Prepare(ctx, res, PrepareInput{
			Plan: plan, Actor: actor, Reader: oneNodeReader, IdempotencyKey: "m15-geo-in-1",
		})
		if prepared.Status() != StatusReady {
			t.Fatalf("Prepare GEOIP_INBOUND failed: %+v", prepared.Preview().Diagnostics)
		}
		admitRes, err := admitter.Admit(ctx, AdmitPlanInput{
			Prepared: prepared, Actor: actor, IdempotencyKey: "m15-geo-in-1",
		})
		if err != nil {
			t.Fatalf("Admit GEOIP_INBOUND: %v", err)
		}
		subj, _ := tgAuth.ResolveSubject(ctx, actor, time.Time{})
		snap := waitM15TaskTerminal(t, st, subj.OwnerID, admitRes.Task.ID)

		// Verify wire request injected ONLY GEOIP_INBOUND with ScriptTypeIP (NOT GEOIP_OUTBOUND)!
		reqs := beV1.requests()
		last := reqs[len(reqs)-1]
		if !last.SignatureValid || len(last.Request.Configs.Scripts) != 1 ||
			last.Request.Configs.Scripts[0].ID != "GEOIP_INBOUND" ||
			last.Request.Configs.Scripts[0].Type != miaospeed.ScriptTypeIP ||
			last.Request.Configs.Scripts[0].Content != geoInJS {
			t.Fatalf("expected directional GEOIP_INBOUND ScriptTypeIP only, got %+v", last.Request.Configs.Scripts)
		}
		if snap.Units[0].Status != store.TaskSucceeded || snap.Units[0].Stats.UsableSlots != 1 {
			t.Fatalf("GEOIP_INBOUND unit expected succeeded, got %+v", snap.Units[0])
		}
		// Persisted GEO slot MUST mask 203.0.113.42 -> 203.0.*.*!
		snapJSON, _ := json.Marshal(snap)
		if strings.Contains(string(snapJSON), "203.0.113.42") || !strings.Contains(string(snapJSON), "203.0.*.*") {
			t.Fatalf("GEO snapshot did not properly redact IP: %s", string(snapJSON))
		}
	})

	// 4. M15-R1 & M15-R2 E2E: All-N/A dead slot unusable (script_no_response), "不解锁"+N/A slot usable,
	// and real upstream empty-Text short-elapsed -> script_error.
	t.Run("M15_R1_R2_all_NA_unusable_not_unlocked_plus_NA_usable_and_real_error", func(t *testing.T) {
		beV1.setHandler(func(conn *websocket.Conn, req miaospeed.Request) {
			ids := make([]string, 0, len(req.Configs.Scripts))
			for _, sc := range req.Configs.Scripts {
				if sc.Type == miaospeed.ScriptTypeMedia {
					ids = append(ids, sc.ID)
				}
			}
			records := make([]map[string]any, len(req.Nodes))
			for idx, n := range req.Nodes {
				var mats []map[string]any
				switch idx {
				case 0:
					// Dead node: all N/A / N/A1 -> unusable script_no_response!
					mats = []map[string]any{
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[0] + `","Text":"N/A","Background":"142,140,142","TimeElapsed":15000}`},
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[1] + `","Text":"N/A1","Background":"142,140,142","TimeElapsed":15000}`},
					}
				case 1:
					// Mixed: one "不解锁" + one "N/A" -> usable!
					mats = []map[string]any{
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[0] + `","Text":"不解锁","TimeElapsed":60}`},
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[1] + `","Text":"N/A","TimeElapsed":15000}`},
					}
				case 2:
					// Real upstream error: empty Text + 3ms elapsed, and real disney+.js catch text "脚本出错" -> script_error!
					mats = []map[string]any{
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[0] + `","Text":"","TimeElapsed":3}`},
						{"Type": "TEST_SCRIPT", "Payload": `{"Key":"` + ids[1] + `","Text":"脚本出错","TimeElapsed":12}`},
					}
				}
				rec := map[string]any{
					"ProxyInfo":      map[string]any{"Name": n.Name, "Type": "Shadowsocks"},
					"InvokeDuration": 120,
					"Matrices":       mats,
				}
				records[idx] = rec
				_ = conn.WriteJSON(map[string]any{
					"ID": req.Basics.ID, "MiaoSpeedVersion": "4.8.1-mock",
					"Progress": map[string]any{"Index": idx, "Queuing": 0, "Record": rec},
				})
			}
			_ = conn.WriteJSON(map[string]any{
				"ID": req.Basics.ID, "MiaoSpeedVersion": "4.8.1-mock",
				"Result": map[string]any{"Results": records},
			})
		})

		plan := res.Resolve(ctx, ResolveInput{
			Actor:   actor,
			RawText: "/test?s=beV1&script=YouTube,Netflix&sort=o https://sub.example.invalid/m15-r1-r2",
		})
		if plan.Status() != StatusCandidateReady {
			t.Fatalf("Resolve failed: %s %+v", plan.Status(), plan.Preview().Diagnostics)
		}
		prepared := admitter.Prepare(ctx, res, PrepareInput{
			Plan: plan, Actor: actor, Reader: reader, IdempotencyKey: "m15-r1-r2-1",
		})
		if prepared.Status() != StatusReady {
			t.Fatalf("Prepare failed: %s %+v", prepared.Status(), prepared.Preview().Diagnostics)
		}
		admitRes, err := admitter.Admit(ctx, AdmitPlanInput{
			Prepared: prepared, Actor: actor, IdempotencyKey: "m15-r1-r2-1",
		})
		if err != nil {
			t.Fatalf("Admit: %v", err)
		}
		subj, _ := tgAuth.ResolveSubject(ctx, actor, time.Time{})
		snap := waitM15TaskTerminal(t, st, subj.OwnerID, admitRes.Task.ID)

		u := snap.Units[0]
		if u.Status != store.TaskPartial || u.Stats.UsableSlots != 1 {
			t.Fatalf("expected partial with 1/3 usable, got status=%s stats=%+v", u.Status, u.Stats)
		}
		if u.Slots[0].Usable || u.Slots[0].ReasonCode != miaospeed.ReasonScriptNoResponse {
			t.Fatalf("slot 0 (all N/A) expected unusable script_no_response, got %+v", u.Slots[0])
		}
		if !u.Slots[1].Usable {
			t.Fatalf("slot 1 (不解锁 + N/A) expected usable, got %+v", u.Slots[1])
		}
		if u.Slots[2].Usable || u.Slots[2].ReasonCode != miaospeed.ReasonScriptError {
			t.Fatalf("slot 2 (empty Text short elapsed) expected unusable script_error, got %+v", u.Slots[2])
		}
	})

	// 5. M15-R3 E2E: Conflicting dual GEO overrides block Fail-Closed (zero fetch, zero WS dial, zero quota);
	// identical dual GEO overrides deduplicate and dispatch exactly 1 ip-type script.
	t.Run("M15_R3_geo_single_script_dedup_and_conflict_fail_closed", func(t *testing.T) {
		subj, _ := tgAuth.ResolveSubject(ctx, actor, time.Time{})
		day := time.Now().UTC().Format("2006-01-02")
		quotaBefore, err := st.GetQuotaDaily(ctx, subj.OwnerID, day)
		if err != nil {
			t.Fatal(err)
		}
		wsBefore := len(beV1.requests())
		fetchBefore := reader.fetchCalls.Load()

		// Subcase A: Conflicting inbound vs outbound overrides on `res` -> blocked at Resolve & Prepare!
		badDual := res.Resolve(ctx, ResolveInput{
			Actor:   actor,
			RawText: "/test?s=beV1&script=GEOIP_INBOUND,GEOIP_OUTBOUND&sort=o https://sub.example.invalid/m15-r3-diff",
		})
		if badDual.Status() != StatusBlocked {
			t.Fatalf("conflicting dual GEO overrides expected blocked, got %s diags=%+v", badDual.Status(), badDual.Preview().Diagnostics)
		}
		foundConflict := false
		for _, d := range badDual.Preview().Diagnostics {
			if d.Code == "script_geo_override_conflict" && strings.Contains(d.Message, "后端对入口和出口共用同一个 GEO 脚本") {
				foundConflict = true
				break
			}
		}
		if !foundConflict {
			t.Fatalf("expected script_geo_override_conflict diagnostic, got %+v", badDual.Preview().Diagnostics)
		}
		badPrep := admitter.Prepare(ctx, res, PrepareInput{Plan: badDual, Actor: actor, Reader: reader})
		if badPrep.Status() != StatusBlocked {
			t.Fatalf("Prepare on conflicting dual GEO expected blocked, got %s", badPrep.Status())
		}
		if reader.fetchCalls.Load() != fetchBefore || len(beV1.requests()) != wsBefore {
			t.Fatalf("conflicting dual GEO must perform 0 fetch and 0 WS dials")
		}
		quotaAfter, err := st.GetQuotaDaily(ctx, subj.OwnerID, day)
		if err != nil {
			t.Fatal(err)
		}
		if quotaAfter != quotaBefore {
			t.Fatalf("conflicting dual GEO must not deduct quota: before=%+v after=%+v", quotaBefore, quotaAfter)
		}

		// Subcase B: Dual GEO with IDENTICAL content SHA256 -> succeeds and dispatches strictly 1 ip-type script!
		sameGeoYAML := strings.Replace(koipyYAML, geoOutJS, geoInJS, 1)
		catSame, err := migrate.LoadStaticCatalogBytes([]byte(sameGeoYAML), resRoot)
		if err != nil {
			t.Fatal(err)
		}
		resSame, err := NewResolver(catSame, tgAuth)
		if err != nil {
			t.Fatal(err)
		}
		resSame.BindExecutionRuntime(sched, st, idemSecret, admitPol)
		admitterSame, err := NewAdmitter(catSame, tgAuth, keys, sched, st, idemSecret, admitPol)
		if err != nil {
			t.Fatal(err)
		}

		beV1.setHandler(func(conn *websocket.Conn, req miaospeed.Request) {
			rec := map[string]any{
				"ProxyInfo":      map[string]any{"Name": "HK Relay", "Type": "Shadowsocks"},
				"InvokeDuration": 75,
				"Matrices": []map[string]any{
					{"Type": "GEOIP_INBOUND", "Payload": `{"Domain":"in.example","MainStack":{"country_code":"HK","asn":45102,"ip":"198.51.100.10"}}`},
					{"Type": "GEOIP_OUTBOUND", "Payload": `{"Domain":"out.example","MainStack":{"country_code":"US","asn":13335,"ip":"203.0.113.42"}}`},
				},
			}
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Progress": map[string]any{"Index": 0, "Record": rec}})
			_ = conn.WriteJSON(map[string]any{"ID": req.Basics.ID, "Result": map[string]any{"Results": []any{rec}}})
		})

		samePlan := resSame.Resolve(ctx, ResolveInput{
			Actor:   actor,
			RawText: "/test?s=beV1&script=GEOIP_INBOUND,GEOIP_OUTBOUND&sort=o https://sub.example.invalid/m15-r3-same",
		})
		if samePlan.Status() != StatusCandidateReady {
			t.Fatalf("identical dual GEO resolve expected candidate_ready, got %s %+v", samePlan.Status(), samePlan.Preview().Diagnostics)
		}
		oneNodeReader := &m15CountableReader{imp: imp, nodes: reader.nodes[:1]}
		samePrep := admitterSame.Prepare(ctx, resSame, PrepareInput{
			Plan: samePlan, Actor: actor, Reader: oneNodeReader, IdempotencyKey: "m15-r3-same-1",
		})
		if samePrep.Status() != StatusReady {
			t.Fatalf("identical dual GEO prepare expected ready, got %s %+v", samePrep.Status(), samePrep.Preview().Diagnostics)
		}
		sameAdmit, err := admitterSame.Admit(ctx, AdmitPlanInput{
			Prepared: samePrep, Actor: actor, IdempotencyKey: "m15-r3-same-1",
		})
		if err != nil {
			t.Fatalf("identical dual GEO admit: %v", err)
		}
		sameSnap := waitM15TaskTerminal(t, st, subj.OwnerID, sameAdmit.Task.ID)
		if sameSnap.Units[0].Status != store.TaskSucceeded || sameSnap.Units[0].Stats.UsableSlots != 1 {
			t.Fatalf("identical dual GEO unit expected succeeded, got %+v", sameSnap.Units[0])
		}
		reqs := beV1.requests()
		last := reqs[len(reqs)-1]
		if !last.SignatureValid || len(last.Request.Configs.Scripts) != 1 ||
			last.Request.Configs.Scripts[0].Type != miaospeed.ScriptTypeIP ||
			last.Request.Configs.Scripts[0].Content != geoInJS {
			t.Fatalf("identical dual GEO must send strictly 1 signed ip-type script, got %+v", last.Request.Configs.Scripts)
		}

		// Subcase C: Only ONE direction (GEOIP_OUTBOUND) configured override while BOTH directions are requested
		// -> Fail-Closed script_geo_override_conflict (zero fetch, zero WS dial, zero quota change).
		partialGeoYAML := strings.Replace(koipyYAML, "    - name: GEOIP_INBOUND\n      type: gojajs\n      rank: -100\n      content: \""+geoInJS+"\"\n", "", 1)
		catPartial, err := migrate.LoadStaticCatalogBytes([]byte(partialGeoYAML), resRoot)
		if err != nil {
			t.Fatal(err)
		}
		resPartial, err := NewResolver(catPartial, tgAuth)
		if err != nil {
			t.Fatal(err)
		}
		resPartial.BindExecutionRuntime(sched, st, idemSecret, admitPol)
		admitterPartial, err := NewAdmitter(catPartial, tgAuth, keys, sched, st, idemSecret, admitPol)
		if err != nil {
			t.Fatal(err)
		}
		qBeforeC, _ := st.GetQuotaDaily(ctx, subj.OwnerID, day)
		wsBeforeC := len(beV1.requests())
		fetchBeforeC := reader.fetchCalls.Load()
		partialPlan := resPartial.Resolve(ctx, ResolveInput{
			Actor:   actor,
			RawText: "/test?s=beV1&script=GEOIP_INBOUND,GEOIP_OUTBOUND&sort=o https://sub.example.invalid/m15-r3-partial",
		})
		if partialPlan.Status() != StatusBlocked {
			t.Fatalf("partial single-direction GEO override on dual request expected blocked, got %s %+v", partialPlan.Status(), partialPlan.Preview().Diagnostics)
		}
		partialPrep := admitterPartial.Prepare(ctx, resPartial, PrepareInput{Plan: partialPlan, Actor: actor, Reader: reader})
		if partialPrep.Status() != StatusBlocked {
			t.Fatalf("Prepare on partial GEO override expected blocked, got %s", partialPrep.Status())
		}
		if reader.fetchCalls.Load() != fetchBeforeC || len(beV1.requests()) != wsBeforeC {
			t.Fatalf("partial GEO override conflict must perform 0 fetch and 0 WS dials")
		}
		if qAfterC, _ := st.GetQuotaDaily(ctx, subj.OwnerID, day); qAfterC != qBeforeC {
			t.Fatalf("partial GEO override conflict must not deduct quota: before=%+v after=%+v", qBeforeC, qAfterC)
		}
	})
}
