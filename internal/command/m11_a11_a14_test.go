package command

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

// capturedWireRequest preserves the exact raw Miaospeed JSON payload received by a loopback backend.
type capturedWireRequest struct {
	BackendID      string
	ReceivedAt     time.Time
	RawJSON        []byte
	Parsed         map[string]any
	Configs        map[string]any
	Matrices       []string
	DNSServers     []string
	SignatureValid bool
}

type mockBackendBehavior func(conn *websocket.Conn, rawReq []byte, reqObj map[string]any, nodeCount int)

// loopbackMiaospeedBackend is an in-process synthetic Miaospeed WebSocket server that verifies
// request structure/signature, captures exact wire requests, and runs deterministic channel-gated behaviors.
type loopbackMiaospeedBackend struct {
	id         string
	token      string
	apiVersion miaospeed.APIVersion
	srv        *httptest.Server
	wsAddr     string

	mu       sync.Mutex
	captured []capturedWireRequest
	dials    atomic.Int64
	behavior mockBackendBehavior
}

func startLoopbackMiaospeed(t *testing.T, id, token string, apiVer miaospeed.APIVersion, behavior mockBackendBehavior) *loopbackMiaospeedBackend {
	t.Helper()
	b := &loopbackMiaospeedBackend{
		id:         id,
		token:      token,
		apiVersion: apiVer,
		behavior:   behavior,
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.dials.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var obj map[string]any
		if err := json.Unmarshal(msg, &obj); err != nil {
			return
		}
		var wireReq miaospeed.Request
		sigOK := false
		if err := json.Unmarshal(msg, &wireReq); err == nil && wireReq.Challenge != "" {
			if expectedSig, _, sErr := miaospeed.SignRequest(wireReq, b.token, ""); sErr == nil && wireReq.Challenge == expectedSig {
				sigOK = true
			}
		}
		rec := capturedWireRequest{
			BackendID:      b.id,
			ReceivedAt:     time.Now().UTC(),
			RawJSON:        append([]byte(nil), msg...),
			Parsed:         obj,
			SignatureValid: sigOK,
		}
		if cfg, ok := obj["Configs"].(map[string]any); ok {
			rec.Configs = cfg
			if dnsRaw, ok := cfg["DNSServers"].([]any); ok {
				for _, d := range dnsRaw {
					if ds, ok := d.(string); ok {
						rec.DNSServers = append(rec.DNSServers, ds)
					}
				}
			}
		}
		if opts, ok := obj["Options"].(map[string]any); ok {
			if mats, ok := opts["Matrices"].([]any); ok {
				for _, m := range mats {
					if mm, ok := m.(map[string]any); ok {
						if mt, ok := mm["Type"].(string); ok {
							rec.Matrices = append(rec.Matrices, mt)
						}
					}
				}
			}
		}
		nodeCount := 0
		if nodes, ok := obj["Nodes"].([]any); ok {
			nodeCount = len(nodes)
		}

		b.mu.Lock()
		b.captured = append(b.captured, rec)
		beh := b.behavior
		b.mu.Unlock()

		if beh != nil {
			beh(conn, msg, obj, nodeCount)
		}
	}))
	b.wsAddr = strings.TrimPrefix(b.srv.URL, "http://")
	t.Cleanup(func() { b.srv.Close() })
	return b
}

func (b *loopbackMiaospeedBackend) setBehavior(beh mockBackendBehavior) {
	b.mu.Lock()
	b.behavior = beh
	b.mu.Unlock()
}

func (b *loopbackMiaospeedBackend) requests() []capturedWireRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]capturedWireRequest, len(b.captured))
	copy(out, b.captured)
	return out
}

func (b *loopbackMiaospeedBackend) dialCount() int64 {
	return b.dials.Load()
}

func buildSlotRecord(idx int, name string, matrices []string) map[string]any {
	resp := make([]map[string]any, 0, len(matrices))
	for _, mt := range matrices {
		switch mt {
		case "TEST_PING_RTT":
			resp = append(resp, map[string]any{"Type": mt, "Payload": `{"Value":32}`})
		case "TEST_PING_CONN":
			resp = append(resp, map[string]any{"Type": mt, "Payload": `{"Value":48}`})
		case "TEST_PING_PACKET_LOSS":
			resp = append(resp, map[string]any{"Type": mt, "Payload": `{"Value":0}`})
		case "SPEED_AVERAGE":
			resp = append(resp, map[string]any{"Type": mt, "Payload": `{"Value":12500000}`})
		case "SPEED_MAX":
			resp = append(resp, map[string]any{"Type": mt, "Payload": `{"Value":18000000}`})
		case "SPEED_PER_SECOND":
			resp = append(resp, map[string]any{"Type": mt, "Payload": `{"max":18000000,"average":12500000,"speeds":[11000000,14000000]}`})
		case "UDP_TYPE":
			resp = append(resp, map[string]any{"Type": mt, "Payload": `{"Value":"FullCone"}`})
		default:
			resp = append(resp, map[string]any{"Type": mt, "Payload": `{"Value":1}`})
		}
	}
	return map[string]any{
		"Index": idx,
		"ProxyInfo": map[string]any{
			"Name": name,
		},
		"Matrices": resp,
	}
}

func extractReqMatricesAndNames(reqObj map[string]any) ([]string, []string) {
	var mats []string
	if opts, ok := reqObj["Options"].(map[string]any); ok {
		if rawM, ok := opts["Matrices"].([]any); ok {
			for _, m := range rawM {
				if mm, ok := m.(map[string]any); ok {
					if mt, ok := mm["Type"].(string); ok {
						mats = append(mats, mt)
					}
				}
			}
		}
	}
	var names []string
	if rawN, ok := reqObj["Nodes"].([]any); ok {
		for _, n := range rawN {
			if nm, ok := n.(map[string]any); ok {
				if s, ok := nm["Name"].(string); ok {
					names = append(names, s)
				}
			}
		}
	}
	return mats, names
}

func writeProgressFrame(conn *websocket.Conn, idx int, name string, matrices []string) error {
	frame := map[string]any{
		"ID": "remote-1",
		"Progress": map[string]any{
			"Index":  idx,
			"Record": buildSlotRecord(idx, name, matrices),
		},
	}
	return conn.WriteJSON(frame)
}

func writeQueueFrame(conn *websocket.Conn, queuing int) error {
	frame := map[string]any{
		"ID": "remote-1",
		"Progress": map[string]any{
			"Index":   0,
			"Queuing": queuing,
		},
	}
	return conn.WriteJSON(frame)
}

func writeFinalFrame(conn *websocket.Conn, names []string, matrices []string) error {
	recs := make([]map[string]any, len(names))
	for i, name := range names {
		recs[i] = buildSlotRecord(i, name, matrices)
	}
	frame := map[string]any{
		"ID": "remote-1",
		"Result": map[string]any{
			"Results": recs,
		},
	}
	return conn.WriteJSON(frame)
}

func standardSuccessBehavior(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
	mats, names := extractReqMatricesAndNames(reqObj)
	for i, name := range names {
		_ = writeProgressFrame(conn, i, name, mats)
	}
	_ = writeFinalFrame(conn, names, mats)
}

func waitForTaskTerminal(t *testing.T, st *store.Store, ownerID, taskID string, timeout time.Duration) store.TaskSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snap, err := st.GetTaskSnapshot(context.Background(), ownerID, taskID)
		if err == nil && snap != nil && snap.Status.IsTerminal() {
			return *snap
		}
		time.Sleep(15 * time.Millisecond)
	}
	snap, _ := st.GetTaskSnapshot(context.Background(), ownerID, taskID)
	t.Fatalf("timed out waiting for task %s to reach terminal state; last=%+v", taskID, snap)
	return store.TaskSnapshot{}
}

func threeSampleNodesYAML() []byte {
	return []byte(`dns:
  nameserver:
    - "9.9.9.9"
proxies:
  - name: "HK Node 1"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_M11_NODE_PASS_1"
  - name: "HK Node 2"
    type: ss
    server: 1.0.0.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_M11_NODE_PASS_2"
  - name: "HK Node 3"
    type: vmess
    server: 8.8.8.8
    port: 443
    uuid: "00000000-0000-4000-8000-000000000003"
    alterId: 0
    cipher: auto
`)
}

type m11Harness struct {
	st       *store.Store
	keys     *store.CryptoKeyRing
	catalog  *migrate.StaticCatalog
	tgAuth   *access.TelegramAuthorizer
	resolver *Resolver
	broker   *events.Broker
	tracker  *health.Tracker
	sched    *scheduler.Scheduler
	admitter *Admitter
	reader   *ImporterSourceReader
	beA      *loopbackMiaospeedBackend
	beB      *loopbackMiaospeedBackend
	beC      *loopbackMiaospeedBackend
	dbPath   string
}

func newM11Harness(
	t *testing.T,
	dispatchMode string,
	globalMax int,
	principalMax int,
	beABeh, beBBeh, beCBeh mockBackendBehavior,
	extraPolicy func(*access.TelegramPolicy),
) *m11Harness {
	t.Helper()
	ctx := context.Background()

	beA := startLoopbackMiaospeed(t, "beA", "tok-a", miaospeed.APIV1, beABeh)
	beB := startLoopbackMiaospeed(t, "beB", "tok-b", miaospeed.APIV2, beBBeh)
	beC := startLoopbackMiaospeed(t, "beC", "tok-c", miaospeed.APIV1, beCBeh)

	dk := make([]byte, 32)
	ik := make([]byte, 32)
	idemSec := make([]byte, 32)
	_, _ = rand.Read(dk)
	_, _ = rand.Read(ik)
	_, _ = rand.Read(idemSec)
	t.Setenv("TEST_M11_DK", base64.StdEncoding.EncodeToString(dk))
	t.Setenv("TEST_M11_IK", base64.StdEncoding.EncodeToString(ik))
	keys, err := store.LoadCryptoKeyRingFromEnv("TEST_M11_DK", "TEST_M11_IK")
	if err != nil {
		t.Fatal(err)
	}

	staticYAML := fmt.Sprintf(`log-level: info
bot:
  bot-token: "9988776655:SYNTH_M11_TOKEN"
  commands:
    - name: speed_ab
      rule: SpeedAB
      enable: true
    - name: ping_dns_inj
      rule: PingDNSInj
      enable: true
    - name: ping_dns_empty
      rule: PingDNSEmpty
      enable: true
    - name: dyn_v2
      rule: DynV2Tpl
      enable: true
    - name: ping_abc
      rule: PingABC
      enable: true
rules:
  - name: SpeedAB
    slaveid: ["beA", "beB"]
    script:
      - TEST_PING_RTT
      - TEST_PING_CONN
      - SPEED_AVERAGE
      - SPEED_MAX
      - SPEED_PER_SECOND
      - UDP_TYPE
    runtime:
      sort: "ras"
      speedFiles:
        - "https://dl.example.invalid/from-speedfiles.bin"
  - name: PingDNSInj
    slaveid: ["beA", "beB"]
    script: ["TEST_PING_RTT", "TEST_PING_CONN"]
    runtime:
      sort: "rtt"
      enableDNSInject: true
  - name: PingDNSEmpty
    slaveid: ["beA"]
    script: ["TEST_PING_RTT", "TEST_PING_CONN"]
    runtime:
      sort: "rtt"
      dnsServer: []
  - name: DynV2Tpl
    slaveid: ["beB"]
    script: ["TEST_PING_RTT", "SPEED_AVERAGE"]
    runtime:
      sort: "ras"
      downloadURL: "DYNAMIC:ALL"
  - name: PingABC
    slaveid: ["beA", "beB", "beC"]
    script: ["TEST_PING_RTT", "TEST_PING_CONN"]
    runtime:
      sort: "rtt"
runtime:
  pingURL: "https://ping.example.invalid/generate_204"
  pingAverageOver: 3
  taskRetry: 2
  taskTimeout: 4500
  stunURL: "stun://stun.example.invalid:3478"
  userMaxThreads: 4
  adminMaxThreads: 8
slaveConfig:
  speedScheduling: %s
  slaves:
    - id: "beA"
      type: miaospeed
      address: "bea.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "tok-a"
      option:
        apiVersion: 1
        downloadDuration: 8
        downloadThreading: 1
        dnsServer:
          - "1.1.1.1:53"
    - id: "beB"
      type: miaospeed
      address: "beb.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "tok-b"
      option:
        apiVersion: 2
        downloadDuration: 5
        downloadThreading: 2
        dnsServer:
          - "8.8.8.8:53"
          - "8.8.4.4:53"
    - id: "beC"
      type: miaospeed
      address: "bec.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "tok-c"
      option:
        apiVersion: 1
        downloadDuration: 6
        downloadThreading: 1
        dnsServer:
          - "1.0.0.1:53"
`, dispatchMode)

	cat, err := migrate.LoadStaticCatalogBytes([]byte(staticYAML), "")
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes: %v", err)
	}

	tmpDir := t.TempDir()
	privDir := filepath.Join(tmpDir, "private")
	_ = os.MkdirAll(privDir, 0o700)
	_ = os.Chmod(privDir, 0o700)
	dbPath := filepath.Join(privDir, "m11.db")
	dummyCfg := filepath.Join(tmpDir, "src.yaml")
	if _, err := store.ApplyTrialMigration(ctx, dbPath, dummyCfg, keys, store.TrialMigrationBatch{
		PlanID:        "mp1_m11_seed_0001",
		PolicyVersion: "m06-v2",
		SourceSHA256:  "m11-seed",
		CountsJSON:    `{"identities":3,"private_rules":1}`,
		BuildReceipt: func(runID string, appliedAt time.Time, auditOps int) (string, error) {
			b, err := json.Marshal(map[string]any{"run_id": runID, "audit_ops": auditOps})
			return string(b), err
		},
		Identities: []store.TrialIdentityInput{
			{
				Key: "userA", Kind: store.IdentityKindTelegramUID, LookupValue: m09UserAUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: m09UserAUIDStr},
				Source:  "koipy_yaml",
				Grants:  []store.TrialGrantInput{{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"}},
			},
			{
				Key: "userB", Kind: store.IdentityKindTelegramUID, LookupValue: m09UserBUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: m09UserBUIDStr},
				Source:  "koipy_yaml",
				Grants:  []store.TrialGrantInput{{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"}},
			},
			{
				Key: "admin", Kind: store.IdentityKindTelegramUID, LookupValue: m09AdminUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: m09AdminUIDStr},
				Source:  "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionAdmin, Enabled: true, Source: "koipy_yaml:admin", ReasonCode: "seed"},
					{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"},
				},
			},
		},
		PrivateRules: []store.TrialPrivateRuleInput{
			{
				OwnerKey: "userA", ExactName: "probe", Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "probe",
					URL:            "https://sub.example.invalid/m11-priv?tok=M11_PRIV_SECRET_999",
				},
			},
		},
	}); err != nil {
		t.Fatalf("ApplyTrialMigration: %v", err)
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	pol := access.TelegramPolicy{
		AllowedBackends:      []string{"beA", "beB", "beC"},
		AllowedModes:         []string{"ping", "speed"},
		MaxConcurrency:       principalMax,
		MaxQueueDepth:        8,
		MaxNodesPerTask:      50,
		DailyNodeUnitLimit:   1000,
		DailyWorkLimit:       10000,
		MaxDownloadDurationS: 30,
		MaxDownloadThreads:   8,
	}
	if extraPolicy != nil {
		extraPolicy(&pol)
	}
	tgAuth, err := access.NewTelegramAuthorizer(st, keys, pol)
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewResolver(cat, tgAuth)
	if err != nil {
		t.Fatal(err)
	}

	broker := events.NewBroker(64)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, globalMax, []scheduler.BackendSpec{
		{
			ID:                   "beA",
			Name:                 "Backend A (API v1)",
			AdminEnabled:         true,
			AllowedModes:         []string{"ping", "speed"},
			APIVersion:           miaospeed.APIV1,
			Invoker:              "100001",
			Endpoint:             miaospeed.EndpointConfig{Address: beA.wsAddr, Path: "/ws", Token: "tok-a", TLS: false},
			MaxConcurrency:       1,
			PingAddress:          "https://ping.example.invalid/generate_204",
			PingAverageOver:      3,
			STUNURL:              "stun://stun.example.invalid:3478",
			DownloadURL:          "https://dl.example.invalid/beA-fixed.bin",
			HasFixedDownloadURL:  true, // Fixed URL MUST override speedFiles!
			DNSServers:           []string{"1.1.1.1:53"},
			SupportsUDP:          true,
			MaxDownloadDurationS: 30,
			MaxDownloadThreads:   8,
			TaskRetry:            2,
			TaskTimeoutMs:        4500,
		},
		{
			ID:                   "beB",
			Name:                 "Backend B (API v2)",
			AdminEnabled:         true,
			AllowedModes:         []string{"ping", "speed"},
			APIVersion:           miaospeed.APIV2,
			Invoker:              "100001",
			Endpoint:             miaospeed.EndpointConfig{Address: beB.wsAddr, Path: "/ws", Token: "tok-b", TLS: false},
			MaxConcurrency:       1,
			PingAddress:          "https://ping.example.invalid/generate_204",
			PingAverageOver:      3,
			STUNURL:              "stun://stun.example.invalid:3478",
			DownloadURL:          "https://dl.example.invalid/beB-default.bin",
			HasFixedDownloadURL:  false,
			DNSServers:           []string{"8.8.8.8:53", "8.8.4.4:53"},
			SupportsUDP:          true,
			MaxDownloadDurationS: 30,
			MaxDownloadThreads:   8,
			TaskRetry:            2,
			TaskTimeoutMs:        4500,
		},
		{
			ID:                   "beC",
			Name:                 "Backend C (API v1)",
			AdminEnabled:         true,
			AllowedModes:         []string{"ping", "speed"},
			APIVersion:           miaospeed.APIV1,
			Invoker:              "100001",
			Endpoint:             miaospeed.EndpointConfig{Address: beC.wsAddr, Path: "/ws", Token: "tok-c", TLS: false},
			MaxConcurrency:       1,
			PingAddress:          "https://ping.example.invalid/generate_204",
			PingAverageOver:      3,
			STUNURL:              "stun://stun.example.invalid:3478",
			DownloadURL:          "https://dl.example.invalid/beC-default.bin",
			DNSServers:           []string{"1.0.0.1:53"},
			SupportsUDP:          true,
			MaxDownloadDurationS: 30,
			MaxDownloadThreads:   8,
			TaskRetry:            2,
			TaskTimeoutMs:        4500,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()
	t.Cleanup(func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = sched.Shutdown(shCtx)
	})

	admitPol := AdmitPolicy{
		ApprovedPingURLs:     []string{"https://ping.example.invalid/generate_204"},
		ApprovedSTUNURLs:     []string{"stun://stun.example.invalid:3478"},
		ApprovedDownloadURLs: []string{"https://dl.example.invalid/from-speedfiles.bin", "https://dl.example.invalid/beA-fixed.bin", "https://dl.example.invalid/beB-default.bin"},
		AllowDynamicAll:      true,
		DefaultPingURL:       "https://ping.example.invalid/generate_204",
		DefaultDownloadURL:   "https://dl.example.invalid/beB-default.bin",
	}
	admitter, err := NewAdmitter(cat, tgAuth, keys, sched, st, idemSec, admitPol)
	if err != nil {
		t.Fatal(err)
	}
	res.BindExecutionRuntime(sched, st, idemSec, admitPol)

	impSvc, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			MaxNodes:                  100,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewImporterSourceReader(impSvc)
	if err != nil {
		t.Fatal(err)
	}

	return &m11Harness{
		st:       st,
		keys:     keys,
		catalog:  cat,
		tgAuth:   tgAuth,
		resolver: res,
		broker:   broker,
		tracker:  tracker,
		sched:    sched,
		admitter: admitter,
		reader:   reader,
		beA:      beA,
		beB:      beB,
		beC:      beC,
		dbPath:   dbPath,
	}
}

func prepareDocPlan(t *testing.T, h *m11Harness, actor access.VerifiedTelegramIdentity, rawCmd string, docYAML []byte) *PreparedPlan {
	t.Helper()
	ctx := context.Background()
	rp := h.resolver.Resolve(ctx, ResolveInput{
		Actor:   actor,
		RawText: rawCmd,
		Reply: ReplyContext{
			Present:     true,
			UseAsSource: true,
			Candidates:  []ReplyAttachment{{ID: "att#0", Kind: "document", HasContent: true}},
		},
	})
	if rp.Status() != StatusCandidateReady {
		t.Fatalf("Resolve %q failed: %+v", rawCmd, rp.Preview())
	}
	pp := h.resolver.Prepare(ctx, PrepareInput{
		Plan:            rp,
		Actor:           actor,
		Reader:          h.reader,
		DocumentContent: docYAML,
	})
	if pp.Status() != StatusReady {
		t.Fatalf("Prepare %q failed: %+v", rawCmd, pp.Preview())
	}
	return pp
}

func TestM11_A11_PerBackendParametersSignedWireRequestsAndExact6_54Quota(t *testing.T) {
	ctx := context.Background()
	h := newM11Harness(t, "concurrent", 3, 3, standardSuccessBehavior, standardSuccessBehavior, standardSuccessBehavior, nil)
	actorA := dmActor(m09UserAUID)
	docYAML := threeSampleNodesYAML()

	// 1. Exact Spec §5.1 6/54 Quota + Mixed API v1/v2 + Fixed Download URL + 6-item /speed incl. UDP_TYPE!
	//    3 nodes across beA (8s * 1t = 24) and beB (5s * 2t = 30) -> total node_units = 6, work_units = 54!
	pp := prepareDocPlan(t, h, actorA, "/speed_ab ×", docYAML)
	if *pp.Preview().Quota.NodeCount != 3 || *pp.Preview().Quota.NodeUnits != 6 || *pp.Preview().Quota.WorkUnits != 54 {
		t.Fatalf("Preview quota must be 3 nodes / 6 node_units / 54 work_units, got %+v", pp.Preview().Quota)
	}

	admitRes, err := h.admitter.Admit(ctx, AdmitPlanInput{
		Prepared:       pp,
		Actor:          actorA,
		IdempotencyKey: "a11-6-54-key-01",
	})
	if err != nil {
		t.Fatalf("Admit failed: %v", err)
	}
	if admitRes.TotalNodeUnits != 6 || admitRes.TotalWorkUnits != 54 || len(admitRes.UnitPlans) != 2 {
		t.Fatalf("AdmitPlanResult quota mismatch: %+v", admitRes)
	}

	snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, admitRes.Task.ID, 5*time.Second)
	if snap.Status != store.TaskSucceeded {
		t.Fatalf("expected succeeded task, got %+v", snap)
	}

	// Verify SQLite quota_daily matches EXACT 6 node_units and 54 work_units (NOT 48 or 60!).
	utcDay := time.Now().UTC().Format("2006-01-02")
	qd, err := h.st.GetQuotaDaily(ctx, pp.Preview().OwnerID, utcDay)
	if err != nil {
		t.Fatalf("GetQuotaDaily: %v", err)
	}
	if qd.NodesUsed != 6 || qd.NodesReserved != 0 || qd.WorkUsed != 54 || qd.WorkReserved != 0 {
		t.Fatalf("SQLite quota_daily MUST equal 6 node_units and 54 work_units: got %+v", qd)
	}

	// Verify ACTUAL received signed Miaospeed wire JSON on beA (API v1) and beB (API v2)!
	reqsA := h.beA.requests()
	reqsB := h.beB.requests()
	if len(reqsA) != 1 || len(reqsB) != 1 {
		t.Fatalf("expected 1 wire request each on beA & beB, got A=%d B=%d", len(reqsA), len(reqsB))
	}
	if !reqsA[0].SignatureValid || !reqsB[0].SignatureValid {
		t.Fatalf("wire request signature verification failed: beA=%v beB=%v", reqsA[0].SignatureValid, reqsB[0].SignatureValid)
	}

	wantMats := []string{"TEST_PING_RTT", "TEST_PING_CONN", "SPEED_AVERAGE", "SPEED_MAX", "SPEED_PER_SECOND", "UDP_TYPE"}
	if !reflect.DeepEqual(reqsA[0].Matrices, wantMats) || !reflect.DeepEqual(reqsB[0].Matrices, wantMats) {
		t.Fatalf("wire matrices mismatch: A=%v B=%v want=%v", reqsA[0].Matrices, reqsB[0].Matrices, wantMats)
	}
	// beA (API v1): 8s, 1t, fixed DownloadURL NOT overwritten by speedFiles, DNS=["1.1.1.1:53"], STUN set, NO ApiVersion in v1 wire JSON!
	if reqsA[0].Configs["DownloadDuration"].(float64) != 8 || reqsA[0].Configs["DownloadThreading"].(float64) != 1 {
		t.Fatalf("beA wire dur/thr mismatch: %+v", reqsA[0].Configs)
	}
	if reqsA[0].Configs["DownloadURL"].(string) != "https://dl.example.invalid/beA-fixed.bin" {
		t.Fatalf("beA fixed DownloadURL must NOT be overwritten by speedFiles: got %q", reqsA[0].Configs["DownloadURL"])
	}
	if reqsA[0].Configs["STUNURL"].(string) != "stun://stun.example.invalid:3478" || !reflect.DeepEqual(reqsA[0].DNSServers, []string{"1.1.1.1:53"}) {
		t.Fatalf("beA STUN/DNS mismatch: stun=%v dns=%v", reqsA[0].Configs["STUNURL"], reqsA[0].DNSServers)
	}
	if reqsA[0].Configs["ApiVersion"].(float64) != 1 {
		t.Fatalf("API v1 wire Configs must carry ApiVersion=1 (with V1 signing projection): %+v", reqsA[0].Configs)
	}
	// Double-check genuine V1 vs V2 signing projection distinction: beA's wire Challenge matches V1 projection, NOT V2 projection!
	var reqACheck miaospeed.Request
	if err := json.Unmarshal(reqsA[0].RawJSON, &reqACheck); err != nil {
		t.Fatal(err)
	}
	reqACheck.Configs.ApiVersion = miaospeed.APIV2
	if v2Sig, _, err := miaospeed.SignRequest(reqACheck, "tok-a", ""); err != nil || v2Sig == reqACheck.Challenge {
		t.Fatalf("beA signature must use V1 signing projection distinct from V2: v2Sig=%q got=%q err=%v", v2Sig, reqACheck.Challenge, err)
	}

	// beB (API v2): 5s, 2t, speedFiles URL used (beB is NOT fixed), ApiVersion=2, DNS=["8.8.8.8:53", "8.8.4.4:53"]!
	if reqsB[0].Configs["DownloadDuration"].(float64) != 5 || reqsB[0].Configs["DownloadThreading"].(float64) != 2 {
		t.Fatalf("beB wire dur/thr mismatch: %+v", reqsB[0].Configs)
	}
	if reqsB[0].Configs["DownloadURL"].(string) != "https://dl.example.invalid/from-speedfiles.bin" {
		t.Fatalf("beB should use approved speedFiles URL: got %q", reqsB[0].Configs["DownloadURL"])
	}
	if reqsB[0].Configs["ApiVersion"].(float64) != 2 || !reflect.DeepEqual(reqsB[0].DNSServers, []string{"8.8.8.8:53", "8.8.4.4:53"}) {
		t.Fatalf("beB API v2 / DNS mismatch: ver=%v dns=%v", reqsB[0].Configs["ApiVersion"], reqsB[0].DNSServers)
	}

	// 2. DNS Injection (prepends validated subscription DNS "9.9.9.9:53" before each backend's DNS) + pure latency suppresses download params!
	ppInj := prepareDocPlan(t, h, actorA, "/ping_dns_inj ×", docYAML)
	admitInj, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppInj, Actor: actorA, IdempotencyKey: "a11-dns-inj-01"})
	if err != nil {
		t.Fatalf("Admit dns_inj failed: %v", err)
	}
	if admitInj.TotalWorkUnits != 0 {
		t.Fatalf("pure latency task MUST have 0 work_units, got %d", admitInj.TotalWorkUnits)
	}
	_ = waitForTaskTerminal(t, h.st, ppInj.Preview().OwnerID, admitInj.Task.ID, 5*time.Second)

	reqsA = h.beA.requests()
	reqsB = h.beB.requests()
	if !reflect.DeepEqual(reqsA[1].DNSServers, []string{"9.9.9.9:53", "1.1.1.1:53"}) {
		t.Fatalf("beA DNS injection mismatch: got %v", reqsA[1].DNSServers)
	}
	if !reflect.DeepEqual(reqsB[1].DNSServers, []string{"9.9.9.9:53", "8.8.8.8:53", "8.8.4.4:53"}) {
		t.Fatalf("beB DNS injection mismatch: got %v", reqsB[1].DNSServers)
	}
	if reqsA[1].Configs["DownloadDuration"].(float64) != 0 || reqsA[1].Configs["DownloadThreading"].(float64) != 0 || reqsA[1].Configs["DownloadURL"].(string) != "" {
		t.Fatalf("pure latency wire request MUST NOT carry download params: %+v", reqsA[1].Configs)
	}

	// 3. Explicit empty dnsServer: [] sends empty []string{} (distinct from absent!)
	ppEmptyDNS := prepareDocPlan(t, h, actorA, "/ping_dns_empty ×", docYAML)
	admitEmpty, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppEmptyDNS, Actor: actorA, IdempotencyKey: "a11-dns-empty-01"})
	if err != nil {
		t.Fatalf("Admit dns_empty failed: %v", err)
	}
	if !admitEmpty.UnitPlans[0].DNSExplicitEmpty || admitEmpty.UnitPlans[0].DNSCount != 0 {
		t.Fatalf("explicit empty dnsServer must be marked explicit_empty: %+v", admitEmpty.UnitPlans[0])
	}
	_ = waitForTaskTerminal(t, h.st, ppEmptyDNS.Preview().OwnerID, admitEmpty.Task.ID, 5*time.Second)
	reqsA = h.beA.requests()
	if len(reqsA[2].DNSServers) != 0 {
		t.Fatalf("explicit empty dnsServer must send empty DNSServers on wire: got %v", reqsA[2].DNSServers)
	}

	// 3b. Unsupported/invalid subscription DNS (dhcp://, loopback IP, loopback DoH, interface suffix) falls back cleanly to backend DNS with sanitized diagnostics!
	badDNSYAML := []byte(`dns:
  nameserver:
    - "dhcp://eth0"
    - "127.0.0.1"
    - "https://127.0.0.1/dns-query"
    - "8.8.8.8#eth0"
proxies:
  - name: "HK Node 1"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_M11_BAD_DNS_PASS"
`)
	ppBadDNS := prepareDocPlan(t, h, actorA, "/ping_dns_inj ×", badDNSYAML)
	admitBadDNS, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppBadDNS, Actor: actorA, IdempotencyKey: "a11-dns-bad-fallback-01"})
	if err != nil {
		t.Fatalf("Admit bad subscription DNS fallback failed: %v", err)
	}
	allBadDNSDiags := append(ppBadDNS.Preview().Diagnostics, admitBadDNS.Diagnostics...)
	if !hasDiagCode(allBadDNSDiags, "subscription_dns_encoding_unsupported") && !hasDiagCode(allBadDNSDiags, "subscription_dns_invalid_fallback_backend") {
		t.Fatalf("expected sanitized subscription DNS fallback diagnostic in compiled preview/admit, got %+v", allBadDNSDiags)
	}
	for _, d := range allBadDNSDiags {
		if strings.Contains(d.Message, "127.0.0.1") || strings.Contains(d.Message, "dhcp://eth0") || strings.Contains(d.Message, "dns-query") {
			t.Fatalf("diagnostic must not echo raw DNS strings: %+v", d)
		}
	}
	_ = waitForTaskTerminal(t, h.st, ppBadDNS.Preview().OwnerID, admitBadDNS.Task.ID, 5*time.Second)
	reqsA = h.beA.requests()
	if !reflect.DeepEqual(reqsA[3].DNSServers, []string{"1.1.1.1:53"}) {
		t.Fatalf("invalid/unsupported subscription DNS MUST fall back to backend DNS: got %v", reqsA[3].DNSServers)
	}

	// 4. DYNAMIC:ALL on API v2 rejected cleanly at M09/M11!
	rpDyn := h.resolver.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/dyn_v2 ×",
		Reply:   ReplyContext{Present: true, UseAsSource: true, Candidates: []ReplyAttachment{{ID: "att#0", Kind: "document", HasContent: true}}},
	})
	if rpDyn.Status() != StatusBlocked || !hasDiagCode(rpDyn.Preview().Diagnostics, "download_dynamic_all_disallowed_api_v2") {
		t.Fatalf("DYNAMIC:ALL on API v2 MUST block: %+v", rpDyn.Preview())
	}

	// 5. 8-thread policy difference: regular user capped at userMaxThreads=4 (blocked!), admin allowed up to adminMaxThreads=8!
	rpUserT8 := h.resolver.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/speed_ab?t=8 ×",
		Reply:   ReplyContext{Present: true, UseAsSource: true, Candidates: []ReplyAttachment{{ID: "att#0", Kind: "document", HasContent: true}}},
	})
	if rpUserT8.Status() != StatusBlocked || !hasDiagCode(rpUserT8.Preview().Diagnostics, "threads_exceeds_policy_limit") {
		t.Fatalf("user t=8 exceeding userMaxThreads=4 MUST block (never truncate): %+v", rpUserT8.Preview())
	}
	rpAdminT8 := h.resolver.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09AdminUID),
		RawText: "/speed_ab?t=8 ×",
		Reply:   ReplyContext{Present: true, UseAsSource: true, Candidates: []ReplyAttachment{{ID: "att#0", Kind: "document", HasContent: true}}},
	})
	if rpAdminT8.Status() != StatusCandidateReady || *rpAdminT8.Preview().Parameters.Threads.Effective != 8 {
		t.Fatalf("admin t=8 within adminMaxThreads=8 & principal cap=8 should succeed: %+v", rpAdminT8.Preview())
	}
}

func TestM11_A12_ThreeDispatchModesSequentialPipelineConcurrentAndCapacity(t *testing.T) {
	ctx := context.Background()
	actorA := dmActor(m09UserAUID)
	docYAML := threeSampleNodesYAML()

	// --- 1. SEQUENTIAL: A terminal -> B starts; B terminal -> C starts ---
	t.Run("sequential", func(t *testing.T) {
		aStarted := make(chan struct{})
		releaseA := make(chan struct{})
		bStarted := make(chan struct{})
		releaseB := make(chan struct{})
		cStarted := make(chan struct{})

		h := newM11Harness(t, "sequential", 3, 3,
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				close(aStarted)
				mats, names := extractReqMatricesAndNames(reqObj)
				_ = writeProgressFrame(conn, 0, names[0], mats)
				<-releaseA
				for i := 1; i < len(names); i++ {
					_ = writeProgressFrame(conn, i, names[i], mats)
				}
				_ = writeFinalFrame(conn, names, mats)
			},
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				close(bStarted)
				<-releaseB
				standardSuccessBehavior(conn, nil, reqObj, 0)
			},
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				close(cStarted)
				standardSuccessBehavior(conn, nil, reqObj, 0)
			},
			nil,
		)

		pp := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
		res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: "a12-seq-01"})
		if err != nil {
			t.Fatal(err)
		}
		<-aStarted
		// Give scheduler loop a moment after A's first slot to prove B still does NOT dial in sequential mode!
		time.Sleep(100 * time.Millisecond)
		if h.beB.dialCount() != 0 || h.beC.dialCount() != 0 {
			t.Fatalf("sequential mode must NOT start B or C before A terminates: B=%d C=%d", h.beB.dialCount(), h.beC.dialCount())
		}
		states := h.sched.UnitDispatchStates(res.Task.ID)
		if len(states) != 3 || states[1].Phase != scheduler.PhaseWaitingPredecessor || states[2].Phase != scheduler.PhaseWaitingPredecessor {
			t.Fatalf("expected B & C in waiting_predecessor, got %+v", states)
		}

		close(releaseA)
		select {
		case <-bStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("B did not start after A terminated")
		}
		time.Sleep(80 * time.Millisecond)
		if h.beC.dialCount() != 0 {
			t.Fatalf("sequential mode must NOT start C while B is still running")
		}

		close(releaseB)
		select {
		case <-cStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("C did not start after B terminated")
		}
		snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res.Task.ID, 5*time.Second)
		if snap.Status != store.TaskSucceeded {
			t.Fatalf("expected sequential task succeeded, got %+v", snap)
		}

		// Verify persisted SQLite event ordering: A unit.finished < B unit.started && B unit.finished < C unit.started!
		verifySequentialSQLiteEvents(t, h.st, pp.Preview().OwnerID, res.Task.ID, res.UnitIDs[0], res.UnitIDs[1], res.UnitIDs[2])
	})

	// --- 2. PIPELINE (with headroom): queuing frame != first slot; out-of-order slot #2 unlocks B (overlaps A);
	//        duplicate/2nd/final frames on A NEVER unlock C; B's first slot unlocks C! ---
	t.Run("pipeline_overlap_and_gates", func(t *testing.T) {
		aReady := make(chan struct{})
		sendASlot2 := make(chan struct{})
		sendADupAndFinish := make(chan struct{})
		bStarted := make(chan struct{})
		sendBSlot1 := make(chan struct{})
		finishB := make(chan struct{})
		cStarted := make(chan struct{})

		h := newM11Harness(t, "pipeline", 3, 3,
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				mats, names := extractReqMatricesAndNames(reqObj)
				// Send queuing notification FIRST -> must NOT unlock B!
				_ = writeQueueFrame(conn, 2)
				close(aReady)
				<-sendASlot2
				// Out-of-order first completed slot (index=2, NOT index=0!) -> unlocks B!
				_ = writeProgressFrame(conn, 2, names[2], mats)
				<-sendADupAndFinish
				// Duplicate index=2 + remaining slots + final frame -> MUST NOT unlock C!
				_ = writeProgressFrame(conn, 2, names[2], mats)
				_ = writeProgressFrame(conn, 0, names[0], mats)
				_ = writeProgressFrame(conn, 1, names[1], mats)
				_ = writeFinalFrame(conn, names, mats)
			},
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				close(bStarted)
				mats, names := extractReqMatricesAndNames(reqObj)
				<-sendBSlot1
				_ = writeProgressFrame(conn, 1, names[1], mats)
				<-finishB
				_ = writeProgressFrame(conn, 0, names[0], mats)
				_ = writeProgressFrame(conn, 2, names[2], mats)
				_ = writeFinalFrame(conn, names, mats)
			},
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				close(cStarted)
				standardSuccessBehavior(conn, nil, reqObj, 0)
			},
			nil,
		)

		pp := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
		res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: "a12-pipe-01"})
		if err != nil {
			t.Fatal(err)
		}
		<-aReady
		time.Sleep(100 * time.Millisecond)
		if h.beB.dialCount() != 0 || h.beC.dialCount() != 0 {
			t.Fatalf("queuing frame MUST NOT unlock B or C: B=%d C=%d", h.beB.dialCount(), h.beC.dialCount())
		}

		// Trigger out-of-order slot #2 on A -> B MUST dial while A is STILL open (overlap)!
		close(sendASlot2)
		select {
		case <-bStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("B did not start after A persisted out-of-order first slot index=2")
		}

		// Now send duplicate slot #2, remaining slots, and final frame on A while B hasn't emitted any slot -> C MUST STILL HAVE 0 DIALS!
		close(sendADupAndFinish)
		time.Sleep(150 * time.Millisecond)
		if h.beC.dialCount() != 0 {
			t.Fatalf("duplicate/additional/final frames on A MUST NEVER prematurely unlock C: C dials=%d", h.beC.dialCount())
		}

		// Now B emits its first completed slot (index=1) -> C MUST start and overlap with B!
		close(sendBSlot1)
		select {
		case <-cStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("C did not start after B persisted its first completed slot")
		}
		close(finishB)

		snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res.Task.ID, 5*time.Second)
		if snap.Status != store.TaskSucceeded {
			t.Fatalf("expected pipeline task succeeded, got %+v", snap)
		}
	})

	// --- 3. PIPELINE with capacity=1: waiting unit occupies ZERO slots; gate open -> waiting_capacity -> runs after A finishes! ---
	t.Run("pipeline_capacity_one_no_slot_hold", func(t *testing.T) {
		aSlotSent := make(chan struct{})
		releaseA := make(chan struct{})
		h := newM11Harness(t, "pipeline", 1, 1,
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				mats, names := extractReqMatricesAndNames(reqObj)
				_ = writeProgressFrame(conn, 0, names[0], mats)
				close(aSlotSent)
				<-releaseA
				for i := 1; i < len(names); i++ {
					_ = writeProgressFrame(conn, i, names[i], mats)
				}
				_ = writeFinalFrame(conn, names, mats)
			},
			standardSuccessBehavior,
			standardSuccessBehavior,
			nil,
		)
		pp := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
		res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: "a12-cap1-01"})
		if err != nil {
			t.Fatal(err)
		}
		<-aSlotSent
		// Wait briefly for A's slot commit to open B's gate.
		deadline := time.Now().Add(2 * time.Second)
		sawWaitingCap := false
		for time.Now().Before(deadline) {
			st := h.sched.UnitDispatchStates(res.Task.ID)
			if len(st) == 3 && st[1].GateReleased && st[1].Phase == scheduler.PhaseWaitingCapacity && st[2].Phase == scheduler.PhaseWaitingPredecessor {
				sawWaitingCap = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !sawWaitingCap {
			t.Fatalf("expected B in waiting_capacity with GateReleased=true and C in waiting_predecessor: %+v", h.sched.UnitDispatchStates(res.Task.ID))
		}
		if h.beB.dialCount() != 0 {
			t.Fatalf("B must NOT dial while single global slot is held by A")
		}
		close(releaseA)
		snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res.Task.ID, 5*time.Second)
		if snap.Status != store.TaskSucceeded {
			t.Fatalf("expected cap=1 pipeline task to finish cleanly without deadlock: %+v", snap)
		}
	})

	// --- 4. CONCURRENT: all 3 backends dial and overlap simultaneously with zero predecessor gating! ---
	t.Run("concurrent", func(t *testing.T) {
		var arrived atomic.Int32
		allArrived := make(chan struct{})
		releaseAll := make(chan struct{})
		barrier := func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
			if arrived.Add(1) == 3 {
				close(allArrived)
			}
			<-releaseAll
			standardSuccessBehavior(conn, nil, reqObj, 0)
		}
		h := newM11Harness(t, "concurrent", 3, 3, barrier, barrier, barrier, nil)
		pp := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
		res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: "a12-conc-01"})
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-allArrived:
		case <-time.After(3 * time.Second):
			t.Fatalf("expected all 3 backends to start concurrently, arrived=%d", arrived.Load())
		}
		close(releaseAll)
		snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res.Task.ID, 5*time.Second)
		if snap.Status != store.TaskSucceeded {
			t.Fatalf("expected concurrent task succeeded: %+v", snap)
		}
	})

	// --- 4. A3 (OPUS-009): Unrecognized Koipy values (`none`, `ungated`, typo) MUST warn and
	//        conservatively gate as `pipeline` (never widen to concurrent), while legacy HTTP API
	//        omitting DispatchMode ("") preserves its ungated concurrent behavior! ---
	t.Run("a3_unrecognized_koipy_conservative_pipeline_and_legacy_http_ungated", func(t *testing.T) {
		for _, badVal := range []string{"none", "ungated", "pipeilne"} {
			t.Run("koipy_"+badVal, func(t *testing.T) {
				aStarted := make(chan struct{})
				releaseA := make(chan struct{})
				h := newM11Harness(t, badVal, 3, 3,
					func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
						close(aStarted)
						<-releaseA
						standardSuccessBehavior(conn, nil, reqObj, 0)
					},
					standardSuccessBehavior,
					standardSuccessBehavior,
					nil,
				)

				pp := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
				pv := pp.Preview()
				if pv.Backends.DispatchMode != "pipeline" {
					t.Fatalf("unrecognized Koipy speedScheduling=%q must fall back to pipeline, got %q", badVal, pv.Backends.DispatchMode)
				}
				foundWarn := false
				for _, d := range pv.Diagnostics {
					if d.Code == "dispatch_mode_unrecognized_conservative_pipeline" && d.Severity == "warning" {
						foundWarn = true
						break
					}
				}
				if !foundWarn {
					t.Fatalf("expected dispatch_mode_unrecognized_conservative_pipeline warning for %q, got %+v", badVal, pv.Diagnostics)
				}

				res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: "a3-bad-" + badVal})
				if err != nil {
					t.Fatal(err)
				}
				<-aStarted
				time.Sleep(80 * time.Millisecond)
				if h.beB.dialCount() != 0 || h.beC.dialCount() != 0 {
					close(releaseA)
					t.Fatalf("unrecognized Koipy speedScheduling=%q widened concurrency! B=%d C=%d", badVal, h.beB.dialCount(), h.beC.dialCount())
				}
				close(releaseA)
				snap := waitForTaskTerminal(t, h.st, pv.OwnerID, res.Task.ID, 5*time.Second)
				if snap.Status != store.TaskSucceeded {
					t.Fatalf("expected task succeeded under conservative pipeline, got %+v", snap)
				}
			})
		}

		// Legacy HTTP API: SubmitRequest with empty DispatchMode ("") MUST stay ungated!
		t.Run("legacy_http_api_empty_dispatch_mode_stays_ungated", func(t *testing.T) {
			var arrived atomic.Int32
			allArrived := make(chan struct{})
			releaseAll := make(chan struct{})
			barrier := func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				if arrived.Add(1) == 3 {
					close(allArrived)
				}
				<-releaseAll
				standardSuccessBehavior(conn, nil, reqObj, 0)
			}
			// Even if the Koipy catalog uses "sequential", direct legacy HTTP API submission with DispatchMode=""
			// must NOT inherit Koipy's default and must dispatch all 3 backends without predecessor gates!
			h := newM11Harness(t, "sequential", 3, 3, barrier, barrier, barrier, nil)
			httpPrincipal := &access.Principal{
				ID: "legacy-http-alice",
				AllowedBackends: map[string]struct{}{
					"beA": {}, "beB": {}, "beC": {},
				},
				AllowedModes:       map[string]struct{}{"ping": {}},
				MaxConcurrency:     3,
				MaxQueueDepth:      10,
				MaxNodesPerTask:    10,
				DailyNodeUnitLimit: 100,
			}
			adm, err := h.sched.SubmitTask(ctx, scheduler.SubmitRequest{
				Principal:    httpPrincipal,
				IdemHash:     "legacy-http-ungated-1",
				RequestHash:  "req-legacy-http-1",
				Mode:         "ping",
				BackendIDs:   []string{"beA", "beB", "beC"},
				DispatchMode: "", // Legacy HTTP API omits DispatchMode
				SourceKind:   "inline",
				Nodes: []miaospeed.RequestNode{
					{Name: "HK-01", Payload: "name: HK-01\n"},
				},
			})
			if err != nil {
				t.Fatalf("legacy SubmitTask failed: %v", err)
			}
			select {
			case <-allArrived:
			case <-time.After(3 * time.Second):
				close(releaseAll)
				t.Fatalf("legacy HTTP API with empty DispatchMode was unexpectedly gated! arrived=%d", arrived.Load())
			}
			close(releaseAll)
			snap := waitForTaskTerminal(t, h.st, httpPrincipal.ID, adm.Task.ID, 5*time.Second)
			if snap.Status != store.TaskSucceeded {
				t.Fatalf("expected legacy HTTP task succeeded, got %+v", snap)
			}
		})
	})
}

func TestM11_A13_LifecycleFailuresCancelContentionRevokeExpiryRestartAndIdempotency(t *testing.T) {
	ctx := context.Background()
	actorA := dmActor(m09UserAUID)
	actorB := dmActor(m09UserBUID)
	docYAML := threeSampleNodesYAML()

	// --- 1. A fails before first node (immediate disconnect) + B disabled -> A failed preserved, B failed(backend_unavailable, 0 dials), C succeeds! ---
	t.Run("a_fails_before_first_node_and_b_disabled", func(t *testing.T) {
		h := newM11Harness(t, "pipeline", 3, 3,
			nil,
			standardSuccessBehavior,
			standardSuccessBehavior,
			nil,
		)
		// A disables B cleanly right before disconnecting with 0 slots.
		h.beA.setBehavior(func(conn *websocket.Conn, _ []byte, _ map[string]any, _ int) {
			h.tracker.SetAdminEnabled("beB", false)
			_ = conn.Close()
		})

		pp := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
		res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: "a13-fail-dis-01"})
		if err != nil {
			t.Fatal(err)
		}
		snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res.Task.ID, 5*time.Second)
		if snap.Status != store.TaskPartial {
			t.Fatalf("expected partial task (A failed, B unavailable, C succeeded), got %+v", snap)
		}
		if snap.Units[0].Status != store.TaskFailed || snap.Units[1].Status != store.TaskFailed || snap.Units[1].ReasonCode != "backend_unavailable" || snap.Units[2].Status != store.TaskSucceeded {
			t.Fatalf("unexpected unit statuses: A=%+v B=%+v C=%+v", snap.Units[0], snap.Units[1], snap.Units[2])
		}
		if h.beB.dialCount() != 0 {
			t.Fatalf("disabled B must have 0 dials, got %d", h.beB.dialCount())
		}
		// Quota check: A used 3, B released (0), C used 3 -> total nodes_used=6, reserved=0!
		qd, _ := h.st.GetQuotaDaily(ctx, pp.Preview().OwnerID, time.Now().UTC().Format("2006-01-02"))
		if qd.NodesUsed != 6 || qd.NodesReserved != 0 {
			t.Fatalf("expected A+C used=6 and B released (reserved=0), got %+v", qd)
		}
	})

	// --- 2. Task cancellation while A running and B, C waiting -> B & C zero dials, reserved quota released ONCE! ---
	t.Run("cancel_while_waiting", func(t *testing.T) {
		aStarted := make(chan struct{})
		h := newM11Harness(t, "sequential", 3, 3,
			func(conn *websocket.Conn, _ []byte, _ map[string]any, _ int) {
				close(aStarted)
				// Wait until client disconnects on cancel.
				_, _, _ = conn.ReadMessage()
			},
			standardSuccessBehavior,
			standardSuccessBehavior,
			nil,
		)
		pp := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
		res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: "a13-cancel-01"})
		if err != nil {
			t.Fatal(err)
		}
		<-aStarted
		if _, err := h.sched.CancelTask(ctx, pp.Preview().OwnerID, res.Task.ID); err != nil {
			t.Fatalf("CancelTask: %v", err)
		}
		snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res.Task.ID, 5*time.Second)
		if snap.Status != store.TaskCancelled {
			t.Fatalf("expected cancelled task, got %+v", snap)
		}
		if h.beB.dialCount() != 0 || h.beC.dialCount() != 0 {
			t.Fatalf("cancelled waiting units B & C MUST have 0 dials: B=%d C=%d", h.beB.dialCount(), h.beC.dialCount())
		}
		if snap.Units[0].RemoteCancelConfirmed {
			t.Fatal("running unit cancellation must set remote_cancel_confirmed=false")
		}
		qd, _ := h.st.GetQuotaDaily(ctx, pp.Preview().OwnerID, time.Now().UTC().Format("2006-01-02"))
		if qd.NodesUsed != 3 || qd.NodesReserved != 0 {
			t.Fatalf("only claimed A (3) used; B & C reserved released ONCE (reserved=0): %+v", qd)
		}
	})

	// --- 3. Revocation AND natural expiry while waiting before B's Claim -> ZERO dials to B & C, A preserved! ---
	t.Run("revocation_and_natural_expiry_before_claim", func(t *testing.T) {
		aStarted := make(chan struct{})
		releaseA := make(chan struct{})
		h := newM11Harness(t, "sequential", 3, 3,
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				close(aStarted)
				<-releaseA
				standardSuccessBehavior(conn, nil, reqObj, 0)
			},
			standardSuccessBehavior,
			standardSuccessBehavior,
			nil,
		)
		pp := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
		res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: "a13-revoke-claim-01"})
		if err != nil {
			t.Fatal(err)
		}
		<-aStarted
		// Revoke User A while A is running and B, C are waiting!
		subA, _ := h.tgAuth.ResolveSubject(ctx, actorA, time.Time{})
		if _, err := h.st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "a13-revoke-userA",
			TelegramUID: m09UserAUID, Permission: store.PermissionUse, Enabled: false,
			ExpectedRevision: subA.Revision,
		}); err != nil {
			t.Fatalf("revoke userA: %v", err)
		}
		close(releaseA)

		snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res.Task.ID, 5*time.Second)
		if snap.Units[0].Status != store.TaskSucceeded {
			t.Fatalf("already-completed A must be preserved: %+v", snap.Units[0])
		}
		if snap.Units[1].Status != store.TaskFailed || snap.Units[1].ReasonCode != "actor_use_revoked" ||
			snap.Units[2].Status != store.TaskFailed || snap.Units[2].ReasonCode != "actor_use_revoked" {
			t.Fatalf("B & C must fail with actor_use_revoked without dialing: B=%+v C=%+v", snap.Units[1], snap.Units[2])
		}
		if h.beB.dialCount() != 0 || h.beC.dialCount() != 0 {
			t.Fatalf("revoked user MUST NOT dial B or C: B=%d C=%d", h.beB.dialCount(), h.beC.dialCount())
		}
		qd, _ := h.st.GetQuotaDaily(ctx, pp.Preview().OwnerID, time.Now().UTC().Format("2006-01-02"))
		if qd.NodesUsed != 3 || qd.NodesReserved != 0 {
			t.Fatalf("only A (3) used; B & C reserved released once: %+v", qd)
		}

		// Natural expiry across Claim for User B!
		a2Started := make(chan struct{})
		releaseA2 := make(chan struct{})
		h.beA.setBehavior(func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
			close(a2Started)
			<-releaseA2
			standardSuccessBehavior(conn, nil, reqObj, 0)
		})
		subB, _ := h.tgAuth.ResolveSubject(ctx, actorB, time.Time{})
		expB := time.Now().UTC().Add(350 * time.Millisecond).Truncate(time.Millisecond)
		if _, err := h.st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "a13-exp-userB",
			TelegramUID: m09UserBUID, Permission: store.PermissionUse, Enabled: true,
			ExpiresAt: &expB, ExpectedRevision: subB.Revision,
		}); err != nil {
			t.Fatalf("set short expiry for userB: %v", err)
		}
		ppB := prepareDocPlan(t, h, actorB, "/ping_abc ×", docYAML)
		resB, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppB, Actor: actorB, IdempotencyKey: "a13-nat-exp-01"})
		if err != nil {
			t.Fatalf("Admit userB before expiry: %v", err)
		}
		<-a2Started
		// Wait past natural expiry before releasing A -> B's claim MUST fail with actor_use_expired and 0 dials!
		time.Sleep(time.Until(expB) + 120*time.Millisecond)
		close(releaseA2)
		snapB := waitForTaskTerminal(t, h.st, ppB.Preview().OwnerID, resB.Task.ID, 5*time.Second)
		if snapB.Units[0].Status != store.TaskSucceeded || snapB.Units[1].ReasonCode != "actor_use_expired" || snapB.Units[2].ReasonCode != "actor_use_expired" {
			t.Fatalf("natural expiry before B claim must keep A succeeded and reject B/C with actor_use_expired: %+v", snapB.Units)
		}
		if h.beB.dialCount() != 0 || h.beC.dialCount() != 0 {
			t.Fatalf("naturally expired user MUST NOT dial B or C: B=%d C=%d", h.beB.dialCount(), h.beC.dialCount())
		}

		// Lock-wait crossing natural expiry at Admit: caller enters BEFORE expiry, waits on SQLite write lock until AFTER expiry -> MUST reject on first try!
		subB2, _ := h.tgAuth.ResolveSubject(ctx, actorB, time.Time{})
		expLock := time.Now().UTC().Add(300 * time.Millisecond).Truncate(time.Millisecond)
		if _, err := h.st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "a13-lockwait-exp-userB",
			TelegramUID: m09UserBUID, Permission: store.PermissionUse, Enabled: true,
			ExpiresAt: &expLock, ExpectedRevision: subB2.Revision,
		}); err != nil {
			t.Fatalf("re-grant short expiry for lock-wait check: %v", err)
		}
		ppLock := prepareDocPlan(t, h, actorB, "/ping_abc ×", docYAML)

		lockHeld := make(chan struct{})
		releaseLock := make(chan struct{})
		blockerDone := make(chan error, 1)
		go func() {
			_, bErr := h.st.ChangeTelegramGrant(context.Background(), h.keys, store.GrantChangeInput{
				CallerID: "lock-holder", IdempotencyKey: "a13-lock-blocker",
				TelegramUID: 999888777, Permission: store.PermissionUse, Enabled: true,
				ExpectedRevision: 0,
				CommitHook: func(tx *sql.Tx) error {
					close(lockHeld)
					<-releaseLock
					return tx.Commit()
				},
			})
			blockerDone <- bErr
		}()
		<-lockHeld

		admitErrCh := make(chan error, 1)
		go func() {
			_, aErr := h.admitter.Admit(ctx, AdmitPlanInput{
				Prepared:       ppLock,
				Actor:          actorB,
				IdempotencyKey: "a13-lockwait-admit-01",
			})
			admitErrCh <- aErr
		}()
		// Hold lock until well AFTER natural expiry!
		time.Sleep(time.Until(expLock) + 150*time.Millisecond)
		close(releaseLock)
		if bErr := <-blockerDone; bErr != nil {
			t.Fatalf("blocker tx failed: %v", bErr)
		}
		if aErr := <-admitErrCh; !errors.Is(aErr, store.ErrAuthExpired) {
			t.Fatalf("Admit waiting on SQLite lock across natural expiry MUST fail with ErrAuthExpired on first call, got %v", aErr)
		}

		// Lock-wait crossing natural expiry at ClaimUnitWithAuth: claim enters BEFORE expiry, waits on SQLite write lock until AFTER expiry -> FIRST call MUST reject with ErrAuthExpired!
		subB3, _ := h.tgAuth.ResolveSubject(ctx, actorB, time.Time{})
		expClaim := time.Now().UTC().Add(320 * time.Millisecond).Truncate(time.Millisecond)
		if _, err := h.st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "a13-lockwait-claim-exp-userB",
			TelegramUID: m09UserBUID, Permission: store.PermissionUse, Enabled: true,
			ExpiresAt: &expClaim, ExpectedRevision: subB3.Revision,
		}); err != nil {
			t.Fatalf("re-grant short expiry for claim lock-wait check: %v", err)
		}
		// Admit directly in store while still valid (not submitted to scheduler so we drive ClaimUnitWithAuth deterministically).
		admitDirect, err := h.st.AdmitTask(ctx, store.AdmitInput{
			OwnerID:        subB3.OwnerID,
			IdemHash:       "idem-claim-lw-01",
			RequestHash:    "hash-claim-lw-01",
			Mode:           "ping",
			BackendIDs:     []string{"beA"},
			DisplayAliases: []string{"HK Node 1"},
			PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"beA"}, NodeCount: 1, SourceKind: "reply_document"},
			Limits:         store.QuotaLimits{MaxQueueDepth: 10, DailyNodeUnitLimit: 100, DailyWorkLimit: 1000},
			Now:            time.Time{},
			TelegramAuth: &store.TelegramAuthCheck{
				Keys:            h.keys,
				TelegramUID:     m09UserBUID,
				ExpectedOwnerID: subB3.OwnerID,
			},
			UnitSpecs: []store.AdmitUnitSpec{
				{BackendID: "beA", Mode: "ping", NodeCost: 1, WorkCost: 0},
			},
		})
		if err != nil || len(admitDirect.UnitIDs) != 1 {
			t.Fatalf("direct AdmitTask before expiry failed: res=%+v err=%v", admitDirect, err)
		}
		claimUnitID := admitDirect.UnitIDs[0]

		claimLockHeld := make(chan struct{})
		releaseClaimLock := make(chan struct{})
		claimBlockerDone := make(chan error, 1)
		go func() {
			_, bErr := h.st.ChangeTelegramGrant(context.Background(), h.keys, store.GrantChangeInput{
				CallerID: "lock-holder", IdempotencyKey: "a13-claim-lock-blocker",
				TelegramUID: 999888778, Permission: store.PermissionUse, Enabled: true,
				ExpectedRevision: 0,
				CommitHook: func(tx *sql.Tx) error {
					close(claimLockHeld)
					<-releaseClaimLock
					return tx.Commit()
				},
			})
			claimBlockerDone <- bErr
		}()
		<-claimLockHeld

		type claimOutcome struct {
			res store.ClaimResult
			err error
		}
		claimCh := make(chan claimOutcome, 1)
		go func() {
			cRes, cErr := h.st.ClaimUnitWithAuth(ctx, claimUnitID, time.Time{}, &store.TelegramAuthCheck{
				Keys:            h.keys,
				TelegramUID:     m09UserBUID,
				ExpectedOwnerID: subB3.OwnerID,
			}, func(string) bool { return true })
			claimCh <- claimOutcome{res: cRes, err: cErr}
		}()
		time.Sleep(time.Until(expClaim) + 150*time.Millisecond)
		close(releaseClaimLock)
		if bErr := <-claimBlockerDone; bErr != nil {
			t.Fatalf("claim blocker tx failed: %v", bErr)
		}
		co := <-claimCh
		if co.err != nil || co.res.Claimed || !co.res.RejectedAuth || co.res.AuthReason != "actor_use_expired" {
			t.Fatalf("ClaimUnitWithAuth waiting on SQLite lock across natural expiry MUST reject with actor_use_expired on first call, got res=%+v err=%v", co.res, co.err)
		}
	})

	// --- 4. Two subjects contending + Shutdown/Restart recovery (no re-dial!) + Idempotency & Cross-User Replay ---
	t.Run("contention_restart_idempotency_and_cross_user", func(t *testing.T) {
		a1Hit := make(chan struct{})
		releaseA1 := make(chan struct{})
		var aCalls atomic.Int32
		h := newM11Harness(t, "sequential", 2, 1,
			func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
				if aCalls.Add(1) == 1 {
					close(a1Hit)
					<-releaseA1
				}
				standardSuccessBehavior(conn, nil, reqObj, 0)
			},
			standardSuccessBehavior,
			standardSuccessBehavior,
			nil,
		)

		// Idempotency: concurrent identical submits create AT MOST 1 task; different semantics -> conflict; cross-user -> ErrPlanOwnerMismatch!
		ppA := prepareDocPlan(t, h, actorA, "/ping_abc ×", docYAML)
		if _, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppA, Actor: actorB, IdempotencyKey: "cross-u-01"}); !errors.Is(err, ErrPlanOwnerMismatch) {
			t.Fatalf("cross-user Admit replay MUST fail with ErrPlanOwnerMismatch, got %v", err)
		}

		var wg sync.WaitGroup
		results := make([]AdmitPlanResult, 4)
		errs := make([]error, 4)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				results[idx], errs[idx] = h.admitter.Admit(ctx, AdmitPlanInput{
					Prepared:       ppA,
					Actor:          actorA,
					IdempotencyKey: "a13-idem-concurrent-01",
				})
			}(i)
		}
		wg.Wait()
		taskID := ""
		replays := 0
		for i := 0; i < 4; i++ {
			if errs[i] != nil {
				t.Fatalf("concurrent admit[%d] failed: %v", i, errs[i])
			}
			if taskID == "" {
				taskID = results[i].Task.ID
			} else if results[i].Task.ID != taskID {
				t.Fatalf("concurrent idempotent submits created multiple tasks: %s vs %s", taskID, results[i].Task.ID)
			}
			if results[i].Replayed {
				replays++
			}
		}
		if replays != 3 {
			t.Fatalf("expected exactly 1 creation + 3 replays, got replays=%d", replays)
		}

		// Same key with DIFFERENT semantics -> ErrIdempotencyConflict!
		ppDiff := prepareDocPlan(t, h, actorA, "/speed_ab ×", docYAML)
		if _, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppDiff, Actor: actorA, IdempotencyKey: "a13-idem-concurrent-01"}); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatalf("same key with different semantics MUST return ErrIdempotencyConflict, got %v", err)
		}

		<-a1Hit
		// While User A's A is running and User A's B/C wait, User B submits a task on beB (using global slot #2) and completes without being blocked by User A's waiting B!
		ppB := prepareDocPlan(t, h, actorB, "/test?s=beB&script=TEST_PING_RTT&sort=rtt ×", docYAML)
		resB, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppB, Actor: actorB, IdempotencyKey: "a13-userB-fair-01"})
		if err != nil {
			t.Fatalf("User B Admit: %v", err)
		}
		snapB := waitForTaskTerminal(t, h.st, ppB.Preview().OwnerID, resB.Task.ID, 3*time.Second)
		if snapB.Status != store.TaskSucceeded {
			t.Fatalf("User B on beB must not be blocked by User A's waiting_predecessor unit: %+v", snapB)
		}

		// Now shut down scheduler while User A's task still has A running and B, C waiting -> clean interrupted recovery, zero re-dials on restart!
		shCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		close(releaseA1)
		if err := h.sched.Shutdown(shCtx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		snapAfter, err := h.st.GetTaskSnapshot(ctx, ppA.Preview().OwnerID, taskID)
		if err != nil {
			t.Fatalf("GetTaskSnapshot after shutdown: %v", err)
		}
		if !snapAfter.Status.IsTerminal() {
			t.Fatalf("task must be terminal after Shutdown+RecoverOnStartup: %+v", snapAfter)
		}
		// Simulate clean restart on same SQLite DB -> RecoverOnStartup finds 0 unfinished tasks and never re-dials!
		rec, err := h.st.RecoverOnStartup(ctx, time.Now().UTC())
		if err != nil || rec.RecoveredTasks != 0 {
			t.Fatalf("restart recovery must be idempotent with 0 remaining unfinished tasks: rec=%+v err=%v", rec, err)
		}
	})
}

func TestM11_A14_EndToEndCleanTempDirZeroLeakageAndBothModes(t *testing.T) {
	ctx := context.Background()
	h := newM11Harness(t, "pipeline", 3, 3, standardSuccessBehavior, standardSuccessBehavior, standardSuccessBehavior, nil)
	actorA := dmActor(m09UserAUID)
	actorB := dmActor(m09UserBUID)
	docYAML := threeSampleNodesYAML()

	// 1. E2E Pure Latency (`ping`) + E2E Download (`speed` with 6-item matrix incl. UDP_TYPE).
	for _, tc := range []struct {
		name     string
		cmd      string
		idemKey  string
		wantMode string
		wantNode int
		wantWork int
	}{
		{"e2e_ping", "/ping_dns_inj ×", "a14-e2e-ping-01", "ping", 6, 0},
		{"e2e_speed", "/speed_ab ×", "a14-e2e-speed-01", "speed", 6, 54},
	} {
		pp := prepareDocPlan(t, h, actorA, tc.cmd, docYAML)
		res, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: tc.idemKey})
		if err != nil {
			t.Fatalf("%s Admit failed: %v", tc.name, err)
		}
		if res.TotalNodeUnits != tc.wantNode || res.TotalWorkUnits != tc.wantWork {
			t.Fatalf("%s quota mismatch: got (%d, %d), want (%d, %d)", tc.name, res.TotalNodeUnits, res.TotalWorkUnits, tc.wantNode, tc.wantWork)
		}
		// Cross-user replay rejected; same-owner replay returns original task!
		if _, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorB, IdempotencyKey: tc.idemKey}); !errors.Is(err, ErrPlanOwnerMismatch) {
			t.Fatalf("%s cross-user replay must fail: %v", tc.name, err)
		}
		rep, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: tc.idemKey})
		if err != nil || !rep.Replayed || rep.Task.ID != res.Task.ID {
			t.Fatalf("%s same-owner idempotent replay failed: rep=%+v err=%v", tc.name, rep, err)
		}

		snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res.Task.ID, 5*time.Second)
		if snap.Status != store.TaskSucceeded || snap.Mode != tc.wantMode || snap.Summary.Usable != 6 {
			t.Fatalf("%s E2E task readback mismatch: %+v", tc.name, snap)
		}
		pp.ClearSensitive()
	}

	// Verify SQLite DB + WAL files contain ZERO plaintext synthetic secrets!
	for _, path := range []string{h.dbPath, h.dbPath + "-wal"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lower := strings.ToLower(string(raw))
		for _, secret := range []string{
			m09UserAUIDStr,
			"M11_PRIV_SECRET_999",
			"SYNTH_M11_NODE_PASS_1",
			"SYNTH_M11_NODE_PASS_2",
			"tok-a",
			"tok-b",
		} {
			if strings.Contains(lower, strings.ToLower(secret)) {
				t.Fatalf("SQLite artifact %s leaked plaintext secret %q", filepath.Base(path), secret)
			}
		}
	}
}

func verifySequentialSQLiteEvents(t *testing.T, st *store.Store, ownerID, taskID, unitA, unitB, unitC string) {
	t.Helper()
	evs, _, _, _, err := st.ListEventsAfter(context.Background(), ownerID, taskID, 0, 100)
	if err != nil {
		t.Fatalf("ListEventsAfter: %v", err)
	}
	seqOf := make(map[string]int64)
	for _, ev := range evs {
		var d map[string]any
		_ = json.Unmarshal([]byte(ev.PublicDeltaJSON), &d)
		uid, _ := d["unit_id"].(string)
		if uid != "" && (ev.Kind == "unit.started" || ev.Kind == "unit.finished") {
			seqOf[uid+":"+ev.Kind] = ev.Seq
		}
	}
	aFin := seqOf[unitA+":unit.finished"]
	bStart := seqOf[unitB+":unit.started"]
	bFin := seqOf[unitB+":unit.finished"]
	cStart := seqOf[unitC+":unit.started"]
	if aFin == 0 || bStart == 0 || bFin == 0 || cStart == 0 || !(aFin < bStart && bFin < cStart) {
		t.Fatalf("sequential SQLite event order violated: A.fin=%d B.start=%d B.fin=%d C.start=%d", aFin, bStart, bFin, cStart)
	}
}
