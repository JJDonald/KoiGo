// Command v033-e2e-demo runs a self-contained, 100% offline/loopback end-to-end walkthrough of
// KoiGo v0.3.3 (M06 trial migration -> M09 command resolution & interactive selection completion ->
// M10 single-snapshot controlled input & RE2 node filtering -> M11 per-backend UnitPlan, signed
// Miaospeed API v1/v2 wire execution, exact 6/54 quota accounting, SQLite readback, cross-user
// replay rejection, same-owner idempotent replay, and zero-plaintext secret audit).
//
// Zero production configs, zero real subscriptions, zero Telegram API calls, zero external network.
// All temporary SQLite databases and ephemeral keys are cleaned up automatically on exit.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	demoDataKeyEnv  = "KOIGO_V033_E2E_DATA_KEY"
	demoIndexKeyEnv = "KOIGO_V033_E2E_INDEX_KEY"
	demoUserAUID    = int64(9007199254742002)
	demoUserBUID    = int64(9007199254742003)
	demoAdminUID    = int64(9007199254742001)
)

type sanitizedWireSummary struct {
	BackendAlias       string   `json:"backend_alias"`
	APIVersion         int      `json:"api_version"`
	SignatureValid     bool     `json:"signature_valid"`
	Matrices           []string `json:"matrices"`
	DownloadDurationS  int64    `json:"download_duration_s"`
	DownloadThreading  uint     `json:"download_threading"`
	DownloadTargetUsed string   `json:"download_target_used"`
	DNSCount           int      `json:"dns_count"`
	NodeCount          int      `json:"node_count"`
}

type capabilityRow struct {
	Capability string `json:"capability"`
	Tier       string `json:"tier"` // supported | preview_only | deferred
	Notes      string `json:"notes"`
}

type flowReport struct {
	FlowName              string                    `json:"flow_name"`
	Mode                  string                    `json:"mode"`
	InitialMissingItems   []string                  `json:"initial_missing_items,omitempty"`
	PreparedPreview       command.PlanPreview       `json:"prepared_preview"`
	SnapshotFetchCount    int                       `json:"snapshot_fetch_count"`
	UnitPlans             []command.UnitPlanSummary `json:"unit_plans"`
	TaskID                string                    `json:"task_id"`
	TaskStatus            string                    `json:"task_status"`
	UsableSlots           int                       `json:"usable_slots"`
	TotalNodeUnits        int                       `json:"total_node_units"`
	TotalWorkUnits        int                       `json:"total_work_units"`
	CrossUserReplayDenied bool                      `json:"cross_user_replay_denied"`
	SameOwnerReplayMatch  bool                      `json:"same_owner_replay_match"`
	WirePackets           []sanitizedWireSummary    `json:"wire_packets"`
}

type e2eReport struct {
	DemoVersion             string          `json:"demo_version"`
	OfflineLoopbackOnly     bool            `json:"offline_loopback_only"`
	MigrationStatus         string          `json:"migration_status"`
	Flows                   []flowReport    `json:"flows"`
	CumulativeQuotaReadback map[string]int  `json:"cumulative_quota_readback"`
	SecretLeakAuditPassed   bool            `json:"secret_leak_audit_passed"`
	CapabilitiesTable       []capabilityRow `json:"capabilities_table"`
}

type loopbackServer struct {
	alias      string
	token      string
	fixedDL    string
	speedFiles string
	srv        *httptest.Server
	wsAddr     string
	mu         sync.Mutex
	captured   []sanitizedWireSummary
	dials      atomic.Int64
}

func startLoopbackBackend(alias, token, fixedDL, speedFiles string) *loopbackServer {
	b := &loopbackServer{alias: alias, token: token, fixedDL: fixedDL, speedFiles: speedFiles}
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
		var req miaospeed.Request
		if err := json.Unmarshal(msg, &req); err != nil {
			return
		}
		expectedSig, _, sErr := miaospeed.SignRequest(req, b.token, "")
		sigOK := sErr == nil && req.Challenge != "" && req.Challenge == expectedSig

		mats := make([]string, 0, len(req.Options.Matrices))
		for _, m := range req.Options.Matrices {
			mats = append(mats, string(m.Type))
		}
		dlTag := "not_applicable"
		switch req.Configs.DownloadURL {
		case "":
			dlTag = "not_applicable"
		case b.fixedDL:
			dlTag = "backend_fixed_url"
		case b.speedFiles:
			dlTag = "speed_files_pool"
		default:
			dlTag = "other_approved_url"
		}

		b.mu.Lock()
		b.captured = append(b.captured, sanitizedWireSummary{
			BackendAlias:       b.alias,
			APIVersion:         int(req.Configs.ApiVersion),
			SignatureValid:     sigOK,
			Matrices:           mats,
			DownloadDurationS:  req.Configs.DownloadDuration,
			DownloadThreading:  req.Configs.DownloadThreading,
			DownloadTargetUsed: dlTag,
			DNSCount:           len(req.Configs.DNSServers),
			NodeCount:          len(req.Nodes),
		})
		b.mu.Unlock()

		// Emit realistic progress frames and final frame for each filtered node.
		recs := make([]map[string]any, 0, len(req.Nodes))
		for idx, node := range req.Nodes {
			rec := buildResultSlot(idx, node.Name, mats)
			recs = append(recs, rec)
			_ = conn.WriteJSON(map[string]any{
				"ID":       req.Basics.ID,
				"Progress": map[string]any{"Index": idx, "Record": rec},
			})
		}
		_ = conn.WriteJSON(map[string]any{
			"ID":     req.Basics.ID,
			"Result": map[string]any{"Results": recs},
		})
	}))
	b.wsAddr = strings.TrimPrefix(b.srv.URL, "http://")
	return b
}

func (b *loopbackServer) close() { b.srv.Close() }

func (b *loopbackServer) drainCaptured() []sanitizedWireSummary {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := append([]sanitizedWireSummary(nil), b.captured...)
	b.captured = nil
	return out
}

func buildResultSlot(idx int, name string, mats []string) map[string]any {
	res := make([]map[string]any, 0, len(mats))
	for _, mt := range mats {
		switch mt {
		case "TEST_PING_RTT":
			res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":28}`})
		case "TEST_PING_CONN":
			res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":44}`})
		case "SPEED_AVERAGE":
			res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":12582912}`})
		case "SPEED_MAX":
			res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":20971520}`})
		case "SPEED_PER_SECOND":
			res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":[10485760,12582912,14680064]}`})
		case "UDP_TYPE":
			res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":"FullCone"}`})
		default:
			res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":1}`})
		}
	}
	return map[string]any{
		"ProxyInfo": map[string]any{"Name": name, "Type": "ss"},
		"Matrices":  res,
	}
}

func waitTerminal(st *store.Store, ownerID, taskID string, timeout time.Duration) (*store.TaskSnapshot, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snap, err := st.GetTaskSnapshot(context.Background(), ownerID, taskID)
		if err == nil && snap != nil && snap.Status.IsTerminal() {
			return snap, nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	return nil, fmt.Errorf("timed out waiting for task %s", taskID)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "v033-e2e-demo failed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()

	// 1. Create clean isolated 0700 temp directory (auto-removed on exit).
	tmpDir, err := os.MkdirTemp("", "koigo-v033-e2e-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return err
	}
	privDir := filepath.Join(tmpDir, "private")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(privDir, 0o700); err != nil {
		return err
	}

	// 2. Generate ephemeral 32-byte encryption & index keys.
	dk := make([]byte, 32)
	ik := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		return err
	}
	if _, err := rand.Read(ik); err != nil {
		return err
	}
	_ = os.Setenv(demoDataKeyEnv, base64.StdEncoding.EncodeToString(dk))
	defer os.Unsetenv(demoDataKeyEnv)
	_ = os.Setenv(demoIndexKeyEnv, base64.StdEncoding.EncodeToString(ik))
	defer os.Unsetenv(demoIndexKeyEnv)

	// 3. Write synthetic Koipy YAML inside temp dir and run M06 isolated trial migration (Plan -> Apply).
	const (
		secretPrivateURL   = "https://sub.example.invalid/e2e?token=SYNTH_E2E_PRIV_SECRET_777"
		secretNodePass1    = "SYNTH_E2E_NODE_SECRET_ALPHA"
		secretNodePass2    = "SYNTH_E2E_NODE_SECRET_BETA"
		secretBackendTokA  = "SYNTH_E2E_BACKEND_TOK_A"
		secretBackendTokB  = "SYNTH_E2E_BACKEND_TOK_B"
		fixedDownloadURLA  = "https://dl.example.invalid/beA-fixed-synthetic.bin"
		speedFilesURL      = "https://dl.example.invalid/pool-speedfiles-synthetic.bin"
		defaultDownloadURL = "https://dl.example.invalid/default-synthetic.bin"
		pingURL            = "https://ping.example.invalid/generate_204"
		stunURL            = "stun://stun.example.invalid:3478"
	)

	cfgPath := filepath.Join(tmpDir, "koipy-v033-e2e.synthetic.yaml")
	syntheticYAML := fmt.Sprintf(`admin:
  - %d
user:
  - %d
  - %d
bot:
  bot-token: "100001:SYNTH_E2E_BOT_TOKEN_PLACEHOLDER"
  commands:
    - name: speed_ab
      enable: true
      rule: SpeedAB
rules:
  - name: SpeedAB
    slaveid: ["beA", "beB"]
    script: ["TEST_PING_RTT", "TEST_PING_CONN", "SPEED_AVERAGE", "SPEED_MAX", "SPEED_PER_SECOND", "UDP_TYPE"]
    runtime:
      sort: "ras"
      speedFiles:
        - "%s"
  - name: e2e_priv_sub
    owner: %d
    url: "%s"
    slaveid: ["beA", "beB"]
runtime:
  pingURL: "%s"
  pingAverageOver: 3
  taskRetry: 2
  taskTimeout: 4500
  stunURL: "%s"
  enableDNSInject: true
  userMaxThreads: 4
  adminMaxThreads: 8
slaveConfig:
  speedScheduling: pipeline
  slaves:
    - id: "beA"
      type: miaospeed
      address: "bea.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "%s"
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
      token: "%s"
      option:
        apiVersion: 2
        downloadDuration: 5
        downloadThreading: 2
        dnsServer:
          - "8.8.8.8:53"
          - "8.8.4.4:53"
`, demoAdminUID, demoUserAUID, demoUserBUID, speedFilesURL, demoUserAUID, secretPrivateURL, pingURL, stunURL, secretBackendTokA, secretBackendTokB)

	if err := os.WriteFile(cfgPath, []byte(syntheticYAML), 0o600); err != nil {
		return err
	}

	dbPath := filepath.Join(privDir, "v033-e2e.db")
	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  cfgPath,
		TargetPath:  dbPath,
		KeyEnv:      demoDataKeyEnv,
		IndexKeyEnv: demoIndexKeyEnv,
	})
	if planCode != migrate.ExitOK || planRep.PlanID == "" {
		return fmt.Errorf("M06 trial plan failed: status=%s code=%d", planRep.Status, planCode)
	}
	applyRep, applyCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   cfgPath,
		TargetPath:   dbPath,
		KeyEnv:       demoDataKeyEnv,
		IndexKeyEnv:  demoIndexKeyEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != migrate.ExitOK || applyRep.Status != migrate.ApplyStatusApplied {
		return fmt.Errorf("M06 trial apply failed: status=%s code=%d", applyRep.Status, applyCode)
	}

	// 4. Start loopback synthetic Miaospeed API v1 (beA) & API v2 (beB) backends.
	beA := startLoopbackBackend("beA", secretBackendTokA, fixedDownloadURLA, speedFilesURL)
	defer beA.close()
	beB := startLoopbackBackend("beB", secretBackendTokB, "", speedFilesURL)
	defer beB.close()

	catalog, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: cfgPath})
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	keys, err := store.LoadCryptoKeyRingFromEnv(demoDataKeyEnv, demoIndexKeyEnv)
	if err != nil {
		return err
	}

	tgAuth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
		AllowedBackends:         []string{"beA", "beB"},
		AllowedModes:            []string{"ping", "speed"},
		MaxConcurrency:          3,
		MaxQueueDepth:           6,
		MaxNodesPerTask:         50,
		DailyNodeUnitLimit:      200,
		DailyWorkLimit:          2000,
		MaxDownloadDurationS:    30,
		MaxDownloadThreads:      8,
		AllowSubscriptionImport: true,
	})
	if err != nil {
		return err
	}
	resolver, err := command.NewResolver(catalog, tgAuth)
	if err != nil {
		return err
	}

	broker := events.NewBroker(64)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, 4, []scheduler.BackendSpec{
		{
			ID:                   "beA",
			Name:                 "Synthetic Backend A (API v1)",
			AdminEnabled:         true,
			AllowedModes:         []string{"ping", "speed"},
			APIVersion:           miaospeed.APIV1,
			Invoker:              "100001",
			Endpoint:             miaospeed.EndpointConfig{Address: beA.wsAddr, Path: "/ws", Token: secretBackendTokA, TLS: false},
			MaxConcurrency:       2,
			PingAddress:          pingURL,
			PingAverageOver:      3,
			STUNURL:              stunURL,
			DownloadURL:          fixedDownloadURLA,
			HasFixedDownloadURL:  true,
			DNSServers:           []string{"1.1.1.1:53"},
			SupportsUDP:          true,
			MaxDownloadDurationS: 30,
			MaxDownloadThreads:   8,
			TaskRetry:            2,
			TaskTimeoutMs:        4500,
		},
		{
			ID:                   "beB",
			Name:                 "Synthetic Backend B (API v2)",
			AdminEnabled:         true,
			AllowedModes:         []string{"ping", "speed"},
			APIVersion:           miaospeed.APIV2,
			Invoker:              "100001",
			Endpoint:             miaospeed.EndpointConfig{Address: beB.wsAddr, Path: "/ws", Token: secretBackendTokB, TLS: false},
			MaxConcurrency:       2,
			PingAddress:          pingURL,
			PingAverageOver:      3,
			STUNURL:              stunURL,
			DownloadURL:          defaultDownloadURL,
			HasFixedDownloadURL:  false,
			DNSServers:           []string{"8.8.8.8:53", "8.8.4.4:53"},
			SupportsUDP:          true,
			MaxDownloadDurationS: 30,
			MaxDownloadThreads:   8,
			TaskRetry:            2,
			TaskTimeoutMs:        4500,
		},
	})
	if err != nil {
		return err
	}
	sched.Start()
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = sched.Shutdown(shCtx)
	}()

	idemSecret := make([]byte, 32)
	_, _ = rand.Read(idemSecret)
	admitPolicy := command.AdmitPolicy{
		ApprovedPingURLs:     []string{pingURL},
		ApprovedSTUNURLs:     []string{stunURL},
		ApprovedDownloadURLs: []string{fixedDownloadURLA, speedFilesURL, defaultDownloadURL},
		DefaultPingURL:       pingURL,
		DefaultDownloadURL:   defaultDownloadURL,
	}
	admitter, err := command.NewAdmitter(catalog, tgAuth, keys, sched, st, idemSecret, admitPolicy)
	if err != nil {
		return err
	}
	// R02/R03: Bind live runtime backends, SQLite store, HMAC secret, and AdmitPolicy so Prepare
	// compiles final UnitPlans before StatusReady and detects already-committed replays before I/O.
	resolver.BindExecutionRuntime(sched, st, idemSecret, admitPolicy)
	impSvc, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			MaxNodes:                  500,
		},
	})
	if err != nil {
		return err
	}
	baseReader, err := command.NewImporterSourceReader(impSvc)
	if err != nil {
		return err
	}
	reader := &countingSourceReader{inner: baseReader}

	// Synthetic Clash YAML with 5 nodes (including duplicate names "HK Alpha") + safe public subscription DNS.
	// Filter include="HK", exclude="Relay" -> keeps original indices [0, 2, 4] (3 nodes, preserving duplicate names & order!).
	fiveNodesYAML := []byte(fmt.Sprintf(`dns:
  nameserver:
    - "9.9.9.9"
proxies:
  - name: "HK Alpha"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "%s"
  - name: "HK Relay 1"
    type: ss
    server: 1.0.0.1
    port: 443
    cipher: aes-128-gcm
    password: "%s"
  - name: "HK Alpha"
    type: ss
    server: 8.8.8.8
    port: 443
    cipher: aes-128-gcm
    password: "%s"
  - name: "JP Direct"
    type: ss
    server: 8.8.4.4
    port: 443
    cipher: aes-128-gcm
    password: "%s"
  - name: "HK Beta"
    type: vmess
    server: 9.9.9.9
    port: 443
    uuid: "00000000-0000-4000-8000-000000000005"
    alterId: 0
    cipher: auto
`, secretNodePass1, secretNodePass2, secretNodePass1, secretNodePass2))

	actorA := access.VerifiedTelegramIdentity{Kind: access.TelegramActorPersonal, UserID: demoUserAUID, ChatID: demoUserAUID, ChatType: access.ChatPrivate}
	actorB := access.VerifiedTelegramIdentity{Kind: access.TelegramActorPersonal, UserID: demoUserBUID, ChatID: demoUserBUID, ChatType: access.ChatPrivate}

	var flows []flowReport

	// === FLOW 1: Pure Latency (`ping`) — Missing Selection -> Interactive Completion -> Prepare -> Filter -> Wire -> Readback ===
	rpIncomplete := resolver.Resolve(ctx, command.ResolveInput{
		Actor:   actorA,
		RawText: "/test",
	})
	if rpIncomplete.Status() != command.StatusNeedsSelection {
		return fmt.Errorf("expected /test without args to need selection, got %s", rpIncomplete.Status())
	}
	initialMissing := append([]string(nil), rpIncomplete.Preview().MissingItems...)

	rpPing := resolver.Resolve(ctx, command.ResolveInput{
		Actor:   actorA,
		RawText: "/test × HK Relay",
		Reply:   command.ReplyContext{Present: true, UseAsSource: true, Candidates: []command.ReplyAttachment{{ID: "att#0", Kind: "document", HasContent: true}}},
		Selection: command.SelectionOverrides{
			SourceKind: "reply_candidate",
			SourceRef:  "att#0",
			BackendIDs: []string{"beA", "beB"},
			Checks:     []string{"TEST_PING_RTT", "TEST_PING_CONN"},
			Sort:       "rtt",
		},
	})
	if rpPing.Status() != command.StatusCandidateReady {
		return fmt.Errorf("completed ping plan not candidate_ready: %+v", rpPing.Preview())
	}
	fetchesBeforePing := reader.totalCalls()
	ppPing := resolver.Prepare(ctx, command.PrepareInput{
		Plan:            rpPing,
		Actor:           actorA,
		Reader:          reader,
		DocumentContent: fiveNodesYAML,
	})
	if ppPing.Status() != command.StatusReady {
		return fmt.Errorf("ping Prepare did not become ready: %+v", ppPing.Preview())
	}
	// Verify PreparedPlan refuses direct JSON serialization!
	if _, jErr := json.Marshal(ppPing); jErr == nil {
		return errors.New("PreparedPlan.MarshalJSON must refuse serialization")
	}

	// Cross-user replay MUST be rejected before task creation!
	_, crossErrPing := admitter.Admit(ctx, command.AdmitPlanInput{Prepared: ppPing, Actor: actorB, IdempotencyKey: "e2e-ping-01"})
	if !errors.Is(crossErrPing, command.ErrPlanOwnerMismatch) {
		return fmt.Errorf("expected ErrPlanOwnerMismatch on ping cross-user replay, got %v", crossErrPing)
	}
	admitPing, err := admitter.Admit(ctx, command.AdmitPlanInput{Prepared: ppPing, Actor: actorA, IdempotencyKey: "e2e-ping-01"})
	if err != nil {
		return fmt.Errorf("ping Admit failed: %w", err)
	}
	replayPing, err := admitter.Admit(ctx, command.AdmitPlanInput{Prepared: ppPing, Actor: actorA, IdempotencyKey: "e2e-ping-01"})
	if err != nil || !replayPing.Replayed || replayPing.Task.ID != admitPing.Task.ID {
		return fmt.Errorf("ping same-owner idempotent replay failed: rep=%+v err=%v", replayPing, err)
	}
	snapPing, err := waitTerminal(st, ppPing.Preview().OwnerID, admitPing.Task.ID, 5*time.Second)
	if err != nil || snapPing.Status != store.TaskSucceeded {
		return fmt.Errorf("ping task did not succeed: snap=%+v err=%v", snapPing, err)
	}
	pingFetches := reader.totalCalls() - fetchesBeforePing
	if pingFetches != 1 {
		return fmt.Errorf("expected exactly 1 snapshot fetch for ping flow, got %d", pingFetches)
	}
	wirePing := append(beA.drainCaptured(), beB.drainCaptured()...)
	if err := assertPreviewMatchesExecution("ping", ppPing.Preview(), admitPing.UnitPlans, wirePing, admitPing.TotalNodeUnits, admitPing.TotalWorkUnits); err != nil {
		return err
	}
	flows = append(flows, flowReport{
		FlowName:              "pure_latency_ping_with_selection_and_re2_filter",
		Mode:                  snapPing.Mode,
		InitialMissingItems:   initialMissing,
		PreparedPreview:       ppPing.Preview(),
		SnapshotFetchCount:    pingFetches,
		UnitPlans:             admitPing.UnitPlans,
		TaskID:                admitPing.Task.ID,
		TaskStatus:            string(snapPing.Status),
		UsableSlots:           snapPing.Summary.Usable,
		TotalNodeUnits:        admitPing.TotalNodeUnits,
		TotalWorkUnits:        admitPing.TotalWorkUnits,
		CrossUserReplayDenied: true,
		SameOwnerReplayMatch:  replayPing.Replayed && replayPing.Task.ID == admitPing.Task.ID,
		WirePackets:           wirePing,
	})
	ppPing.ClearSensitive()

	// === FLOW 2: Download (`speed`) — 3 Filtered Nodes x (beA 8s*1t + beB 5s*2t) = 6 Node Units / 54 Work Units ===
	rpSpeed := resolver.Resolve(ctx, command.ResolveInput{
		Actor:   actorA,
		RawText: "/speed_ab × HK Relay",
		Reply:   command.ReplyContext{Present: true, UseAsSource: true, Candidates: []command.ReplyAttachment{{ID: "att#0", Kind: "document", HasContent: true}}},
	})
	if rpSpeed.Status() != command.StatusCandidateReady {
		return fmt.Errorf("speed plan not candidate_ready: %+v", rpSpeed.Preview())
	}
	fetchesBeforeSpeed := reader.totalCalls()
	ppSpeed := resolver.Prepare(ctx, command.PrepareInput{
		Plan:            rpSpeed,
		Actor:           actorA,
		Reader:          reader,
		DocumentContent: fiveNodesYAML,
	})
	if ppSpeed.Status() != command.StatusReady {
		return fmt.Errorf("speed Prepare did not become ready: %+v", ppSpeed.Preview())
	}
	_, crossErrSpeed := admitter.Admit(ctx, command.AdmitPlanInput{Prepared: ppSpeed, Actor: actorB, IdempotencyKey: "e2e-speed-01"})
	if !errors.Is(crossErrSpeed, command.ErrPlanOwnerMismatch) {
		return fmt.Errorf("expected ErrPlanOwnerMismatch on speed cross-user replay, got %v", crossErrSpeed)
	}
	admitSpeed, err := admitter.Admit(ctx, command.AdmitPlanInput{Prepared: ppSpeed, Actor: actorA, IdempotencyKey: "e2e-speed-01"})
	if err != nil {
		return fmt.Errorf("speed Admit failed: %w", err)
	}
	replaySpeed, err := admitter.Admit(ctx, command.AdmitPlanInput{Prepared: ppSpeed, Actor: actorA, IdempotencyKey: "e2e-speed-01"})
	if err != nil || !replaySpeed.Replayed || replaySpeed.Task.ID != admitSpeed.Task.ID {
		return fmt.Errorf("speed same-owner idempotent replay failed: rep=%+v err=%v", replaySpeed, err)
	}
	snapSpeed, err := waitTerminal(st, ppSpeed.Preview().OwnerID, admitSpeed.Task.ID, 5*time.Second)
	if err != nil || snapSpeed.Status != store.TaskSucceeded {
		return fmt.Errorf("speed task did not succeed: snap=%+v err=%v", snapSpeed, err)
	}
	speedFetches := reader.totalCalls() - fetchesBeforeSpeed
	if speedFetches != 1 {
		return fmt.Errorf("expected exactly 1 snapshot fetch for speed flow, got %d", speedFetches)
	}
	if admitSpeed.TotalNodeUnits != 6 || admitSpeed.TotalWorkUnits != 54 {
		return fmt.Errorf("expected 6/54 quota for speed flow, got %d/%d", admitSpeed.TotalNodeUnits, admitSpeed.TotalWorkUnits)
	}
	wireSpeed := append(beA.drainCaptured(), beB.drainCaptured()...)
	for _, wp := range wireSpeed {
		if !wp.SignatureValid {
			return fmt.Errorf("wire signature invalid on backend %s", wp.BackendAlias)
		}
	}
	if err := assertPreviewMatchesExecution("speed", ppSpeed.Preview(), admitSpeed.UnitPlans, wireSpeed, admitSpeed.TotalNodeUnits, admitSpeed.TotalWorkUnits); err != nil {
		return err
	}
	flows = append(flows, flowReport{
		FlowName:              "download_speed_mixed_v1_v2_exact_6_54_quota",
		Mode:                  snapSpeed.Mode,
		PreparedPreview:       ppSpeed.Preview(),
		SnapshotFetchCount:    speedFetches,
		UnitPlans:             admitSpeed.UnitPlans,
		TaskID:                admitSpeed.Task.ID,
		TaskStatus:            string(snapSpeed.Status),
		UsableSlots:           snapSpeed.Summary.Usable,
		TotalNodeUnits:        admitSpeed.TotalNodeUnits,
		TotalWorkUnits:        admitSpeed.TotalWorkUnits,
		CrossUserReplayDenied: true,
		SameOwnerReplayMatch:  replaySpeed.Replayed && replaySpeed.Task.ID == admitSpeed.Task.ID,
		WirePackets:           wireSpeed,
	})
	ppSpeed.ClearSensitive()

	// 5. Read back cumulative SQLite quota (ping 6/0 + speed 6/54 = 12/54, reserved=0!).
	qd, err := st.GetQuotaDaily(ctx, snapSpeed.OwnerID, time.Now().UTC().Format("2006-01-02"))
	if err != nil {
		return err
	}
	if qd.NodesUsed != 12 || qd.NodesReserved != 0 || qd.WorkUsed != 54 || qd.WorkReserved != 0 {
		return fmt.Errorf("cumulative quota mismatch: got %+v, want nodes_used=12 work_used=54 reserved=0", qd)
	}

	// 6. Audit SQLite DB + WAL files AND output JSON for ZERO plaintext secret leakage!
	forbiddenSecrets := []string{
		fmt.Sprintf("%d", demoUserAUID),
		fmt.Sprintf("%d", demoUserBUID),
		fmt.Sprintf("%d", demoAdminUID),
		"e2e_priv_sub",
		"SYNTH_E2E_PRIV_SECRET_777",
		secretPrivateURL,
		secretNodePass1,
		secretNodePass2,
		secretBackendTokA,
		secretBackendTokB,
		fixedDownloadURLA,
		speedFilesURL,
		"1.1.1.1:53",
		"8.8.8.8:53",
		"9.9.9.9:53",
	}

	for _, fpath := range []string{dbPath, dbPath + "-wal"} {
		raw, rErr := os.ReadFile(fpath)
		if rErr != nil {
			continue
		}
		lower := strings.ToLower(string(raw))
		for _, sec := range forbiddenSecrets {
			if strings.Contains(lower, strings.ToLower(sec)) {
				return fmt.Errorf("secret leak audit failed in %s: matched forbidden synthetic marker", filepath.Base(fpath))
			}
		}
	}

	report := e2eReport{
		DemoVersion:         "v0.3.3-e2e-demo",
		OfflineLoopbackOnly: true,
		MigrationStatus:     string(applyRep.Status),
		Flows:               flows,
		CumulativeQuotaReadback: map[string]int{
			"nodes_used":     qd.NodesUsed,
			"nodes_reserved": qd.NodesReserved,
			"work_used":      qd.WorkUsed,
			"work_reserved":  qd.WorkReserved,
		},
		SecretLeakAuditPassed: true,
		CapabilitiesTable: []capabilityRow{
			{Capability: "Config-driven commands, static templates & owned encrypted private rules (case-sensitive)", Tier: "supported", Notes: "M09 Resolve + M07 live zero-time auth"},
			{Capability: "Koipy native query/positional parsing, single-pass decoding & 9 sort aliases", Tier: "supported", Notes: "M09 parser & pure view stable sorter"},
			{Capability: "Controlled input (reply document, allowlisted HTTPS, Sub-Store alias, owned private rule) & external subconverter gate", Tier: "supported", Notes: "M10 single-snapshot Prepare; built-in converter & age/http/direct URI blocked/unsupported"},
			{Capability: "RE2 include -> exclude node filtering preserving order & duplicate names + index map", Tier: "supported", Notes: "M10 Prepare; non-RE2/zero-match/over-limit fail closed"},
			{Capability: "Per-backend UnitPlan (API v1/v2, DNS/STUN/download URL/duration/threads, exact per-unit quota)", Tier: "supported", Notes: "M11 Admit + signed Miaospeed wire requests"},
			{Capability: "Event-driven sequential, pipeline, and concurrent multi-backend scheduling", Tier: "supported", Notes: "M11 Scheduler with zero-slot waiting, live auth re-check at Claim & restart recovery"},
			{Capability: "/topo, /analyze & GEOIP_INBOUND / GEOIP_OUTBOUND", Tier: "preview_only", Notes: "Candidate plan, direction separation & M07 DecideFullIP verified; execution deferred to M17"},
			{Capability: "gojajs / gofunc / 20 official reserved unlock checks (e.g. NETFLIX, OPENAI)", Tier: "preview_only", Notes: "Recognized & rank-ordered in preview; script execution deferred"},
			{Capability: "output=image rendering, output=video, /uspeed, /invite, /re, Telegram Bot polling & buttons", Tier: "deferred", Notes: "Explicitly marked deferred/unsupported in v0.3.3; no Telegram or rendering started"},
		},
	}

	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	lowerOut := strings.ToLower(string(encoded))
	for _, sec := range forbiddenSecrets {
		if strings.Contains(lowerOut, strings.ToLower(sec)) {
			return fmt.Errorf("stdout secret leak audit failed: matched forbidden synthetic marker")
		}
	}

	fmt.Println(string(encoded))
	return nil
}

// assertPreviewMatchesExecution enforces R02 cross-layer consistency across
// prepared_preview.backends.selected, prepared_preview.unit_plans, admit unit_plans, and signed wire packets.
func assertPreviewMatchesExecution(
	flowLabel string,
	pv command.PlanPreview,
	unitPlans []command.UnitPlanSummary,
	wires []sanitizedWireSummary,
	totalNodeUnits, totalWorkUnits int,
) error {
	if len(pv.Backends.Selected) != len(unitPlans) || len(pv.UnitPlans) != len(unitPlans) || len(wires) != len(unitPlans) {
		return fmt.Errorf("%s cross-layer backend count mismatch: preview=%d pvUnits=%d admitUnits=%d wire=%d",
			flowLabel, len(pv.Backends.Selected), len(pv.UnitPlans), len(unitPlans), len(wires))
	}
	if pv.Quota.NodeUnits == nil || *pv.Quota.NodeUnits != totalNodeUnits ||
		pv.Quota.WorkUnits == nil || *pv.Quota.WorkUnits != int64(totalWorkUnits) {
		return fmt.Errorf("%s preview quota mismatch: pv=%+v admit=(%d,%d)", flowLabel, pv.Quota, totalNodeUnits, totalWorkUnits)
	}
	wireByAlias := make(map[string]sanitizedWireSummary, len(wires))
	for _, w := range wires {
		wireByAlias[w.BackendAlias] = w
	}
	for i, up := range unitPlans {
		pb := pv.Backends.Selected[i]
		pvu := pv.UnitPlans[i]
		wp, ok := wireByAlias[up.BackendAlias]
		if !ok {
			return fmt.Errorf("%s missing wire packet for backend %s", flowLabel, up.BackendAlias)
		}
		if pb.Alias != up.BackendAlias || pvu.BackendAlias != up.BackendAlias {
			return fmt.Errorf("%s alias mismatch at %d", flowLabel, i)
		}
		if pb.DownloadTargetKind != up.DownloadTargetKind || pvu.DownloadTargetKind != up.DownloadTargetKind || wp.DownloadTargetUsed != up.DownloadTargetKind {
			return fmt.Errorf("%s backend %s download target mismatch: preview=%q pvUnit=%q admitUnit=%q wire=%q",
				flowLabel, up.BackendAlias, pb.DownloadTargetKind, pvu.DownloadTargetKind, up.DownloadTargetKind, wp.DownloadTargetUsed)
		}
		if pb.DNSCount != up.DNSCount || pvu.DNSCount != up.DNSCount || wp.DNSCount != up.DNSCount {
			return fmt.Errorf("%s backend %s effective DNS count mismatch: preview=%d pvUnit=%d admitUnit=%d wire=%d",
				flowLabel, up.BackendAlias, pb.DNSCount, pvu.DNSCount, up.DNSCount, wp.DNSCount)
		}
		if pb.ConfiguredDNSCount == 0 || pb.ConfiguredDNSCount == pb.DNSCount {
			return fmt.Errorf("%s backend %s expected configured_dns_count (%d) distinct from injected effective dns_count (%d)",
				flowLabel, up.BackendAlias, pb.ConfiguredDNSCount, pb.DNSCount)
		}
		if up.Mode == "speed" {
			if pb.Duration == nil || pb.Duration.Effective == nil || *pb.Duration.Effective != up.DurationS || wp.DownloadDurationS != up.DurationS {
				return fmt.Errorf("%s backend %s duration mismatch across layers", flowLabel, up.BackendAlias)
			}
			if pb.Threads == nil || pb.Threads.Effective == nil || uint(*pb.Threads.Effective) != up.Threads || wp.DownloadThreading != up.Threads {
				return fmt.Errorf("%s backend %s threads mismatch across layers", flowLabel, up.BackendAlias)
			}
		}
	}
	return nil
}

type countingSourceReader struct {
	inner *command.ImporterSourceReader
	calls atomic.Int64
}

func (c *countingSourceReader) totalCalls() int { return int(c.calls.Load()) }

func (c *countingSourceReader) MaxBodyBytes() int64 { return c.inner.MaxBodyBytes() }

func (c *countingSourceReader) InputHardMaxNodes() int { return c.inner.InputHardMaxNodes() }

func (c *countingSourceReader) ValidateDocument(body []byte, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	c.calls.Add(1)
	return c.inner.ValidateDocument(body, hardMaxNodes)
}

func (c *countingSourceReader) ValidateDocumentSnapshot(body []byte, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	c.calls.Add(1)
	return c.inner.ValidateDocumentSnapshot(body, hardMaxNodes)
}

func (c *countingSourceReader) ValidateLocalNodes(nodes []miaospeed.RequestNode, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	c.calls.Add(1)
	return c.inner.ValidateLocalNodes(nodes, hardMaxNodes)
}

func (c *countingSourceReader) FetchHTTPS(ctx context.Context, principal *access.Principal, rawURL string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	c.calls.Add(1)
	return c.inner.FetchHTTPS(ctx, principal, rawURL, hardMaxNodes)
}

func (c *countingSourceReader) FetchHTTPSSnapshot(ctx context.Context, principal *access.Principal, rawURL string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	c.calls.Add(1)
	return c.inner.FetchHTTPSSnapshot(ctx, principal, rawURL, hardMaxNodes)
}

func (c *countingSourceReader) FetchConvertedHTTPS(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, renderedConverterURL string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	c.calls.Add(1)
	return c.inner.FetchConvertedHTTPS(ctx, principal, policy, ownerID, isPrivateRule, rawSourceURL, renderedConverterURL, hardMaxNodes)
}

func (c *countingSourceReader) FetchConvertedHTTPSSnapshot(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, renderedConverterURL string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	c.calls.Add(1)
	return c.inner.FetchConvertedHTTPSSnapshot(ctx, principal, policy, ownerID, isPrivateRule, rawSourceURL, renderedConverterURL, hardMaxNodes)
}

func (c *countingSourceReader) FetchSubStore(ctx context.Context, principal *access.Principal, alias string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	c.calls.Add(1)
	return c.inner.FetchSubStore(ctx, principal, alias, hardMaxNodes)
}

func (c *countingSourceReader) FetchSubStoreSnapshot(ctx context.Context, principal *access.Principal, alias string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	c.calls.Add(1)
	return c.inner.FetchSubStoreSnapshot(ctx, principal, alias, hardMaxNodes)
}
