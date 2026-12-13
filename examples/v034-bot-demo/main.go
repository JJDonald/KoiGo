// Command v034-bot-demo is a 100% self-contained, local-loopback synthetic end-to-end
// demonstration for KoiGo v0.3.4 (M12-M14, Acceptance Criteria A22-A24).
//
// Safety boundaries:
//   - ZERO real Bot Token, ZERO real Telegram endpoints, ZERO real subscriptions,
//     ZERO production database paths, and ZERO external speedtest traffic.
//   - Drives the formal `examples/serve-telegram-m14.synthetic.yaml` and
//     `examples/koipy-m14-bot.synthetic.yaml` configs in an isolated 0700 temp directory
//     (automatically cleaned up on exit unless --out-dir is passed to export PNGs for visual inspection).
//   - Uses an explicit local CJK font if provided via --font / KOIGO_DEMO_FONT_PATH
//     (or copies a local host CJK font if available), falling back cleanly to a pure-Go
//     in-process synthesized CJK TrueType font on headless Linux environments.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/gorilla/websocket"
	_ "modernc.org/sqlite"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/render"
	"github.com/JJDonald/KoiGo/internal/render/testfont"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

const (
	demoBotID       int64 = 900000001
	demoAdminUID    int64 = 9007199254740993
	demoUserBUID    int64 = 9007199254740995
	demoBotSecret         = "SYNTHETIC_V034_DEMO_BOT_TOKEN_SECRET"
	demoBotToken          = "900000001:" + demoBotSecret
	demoHMACSecret        = "synthetic-v034-demo-hmac-secret-1234567890"
	demoAPIToken          = "synthetic-v034-demo-api-token-001"
	demoBeAToken          = "synthetic-v034-demo-bea-token"
	demoBeBToken          = "synthetic-v034-demo-beb-token"
	demoBeHiddenTok       = "synthetic-v034-demo-behidden-token"
)

// 5 synthetic nodes: 2 duplicate names ("香港 BGP"), filtered by include=香港 to orig indices [0, 2, 4] (#1, #3, #5).
const demoNodesYAML = `proxies:
  - name: "香港 BGP"
    type: ss
    server: hk1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-v034-pass-1
  - name: "US Trial"
    type: ss
    server: us1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-v034-pass-2
  - name: "香港 BGP"
    type: ss
    server: hk2.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-v034-pass-3
  - name: "JP Expired"
    type: ss
    server: jp1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-v034-pass-4
  - name: "香港专线 直连高速节点"
    type: ss
    server: hk3.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-v034-pass-5
`

type mockMiaospeed struct {
	id         string
	token      string
	apiVersion int
	srv        *httptest.Server
	wsAddr     string
	blockGate  <-chan struct{}

	dials         atomic.Int64
	sigValidCount atomic.Int64
	mu            sync.Mutex
	reqs          []miaospeed.Request
}

func startMockMiaospeed(id, token string, apiVersion int, blockGate <-chan struct{}) *mockMiaospeed {
	b := &mockMiaospeed{id: id, token: token, apiVersion: apiVersion, blockGate: blockGate}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.dials.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var req miaospeed.Request
		if err := json.Unmarshal(raw, &req); err != nil {
			return
		}
		expectedSig, _, sErr := miaospeed.SignRequest(req, b.token, "")
		if sErr == nil && req.Challenge != "" && subtle.ConstantTimeCompare([]byte(expectedSig), []byte(req.Challenge)) == 1 {
			b.sigValidCount.Add(1)
		}
		b.mu.Lock()
		b.reqs = append(b.reqs, req)
		b.mu.Unlock()

		if b.blockGate != nil {
			select {
			case <-b.blockGate:
			case <-r.Context().Done():
				return
			}
		}

		mats := make([]string, 0, len(req.Options.Matrices))
		for _, m := range req.Options.Matrices {
			mats = append(mats, string(m.Type))
		}
		recs := make([]map[string]any, 0, len(req.Nodes))
		for i, node := range req.Nodes {
			rtt := 22 + i*19
			httpMs := 48 + i*24
			avgBps := uint64((i + 1) * 6_000_000)
			if i == 2 && len(req.Nodes) == 3 {
				avgBps = 12_500_000 // exact decimal 12.50 MB/s check!
			}
			if b.id == "beB" {
				rtt += 11
				httpMs += 14
				avgBps += 2_000_000
			}
			maxBps := avgBps + 5_000_000

			res := make([]map[string]any, 0, len(mats))
			for _, mt := range mats {
				switch mt {
				case "TEST_PING_RTT":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, rtt)})
				case "TEST_PING_CONN":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, httpMs)})
				case "SPEED_AVERAGE":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, avgBps)})
				case "SPEED_MAX":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, maxBps)})
				case "SPEED_PER_SECOND":
					// Real gap (0) on node index 1 at second 3 to verify gap-breaking sparkline!
					mid := avgBps + 1_000_000
					if i == 1 {
						mid = 0
					}
					res = append(res, map[string]any{
						"Type":    mt,
						"Payload": fmt.Sprintf(`{"Max":%d,"Average":%d,"Speeds":[%d,%d,%d,%d,%d]}`, maxBps, avgBps, avgBps-2_000_000, avgBps, mid, avgBps+2_000_000, maxBps),
					})
				case "UDP_TYPE":
					res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":"FullCone"}`})
				}
			}
			rec := map[string]any{
				"ProxyInfo": map[string]any{"Name": node.Name, "Type": "ss"},
				"Matrices":  res,
			}
			recs = append(recs, rec)
			if err := conn.WriteJSON(map[string]any{
				"ID":       req.Basics.ID,
				"Progress": map[string]any{"Index": i, "Record": rec},
			}); err != nil {
				return
			}
		}
		_ = conn.WriteJSON(map[string]any{
			"ID":     req.Basics.ID,
			"Result": map[string]any{"Results": recs},
		})
	}))
	b.wsAddr = strings.TrimPrefix(b.srv.URL, "http://")
	return b
}

func (b *mockMiaospeed) close() { b.srv.Close() }

type demoMediaEvidence struct {
	Method         string `json:"method"`
	Filename       string `json:"filename"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	ByteSize       int    `json:"byte_size"`
	ProtectContent bool   `json:"protect_content"`
	ValidPNG       bool   `json:"valid_png"`
	TextChunkCount int    `json:"text_chunk_count"`
}

type demoReport struct {
	DemoVersion         string                           `json:"demo_version"`
	FontSource          string                           `json:"font_source"`
	FontFile            string                           `json:"font_file"`
	LatencyTaskID       string                           `json:"latency_task_id"`
	DownloadTaskID      string                           `json:"download_task_id"`
	SignedBackendReqs   map[string]int64                 `json:"signed_backend_reqs"`
	QuotaUsedNodes      int                              `json:"quota_used_nodes"`
	QuotaUsedWork       int                              `json:"quota_used_work"`
	QuotaReservedNodes  int                              `json:"quota_reserved_nodes"`
	QuotaReservedWork   int                              `json:"quota_reserved_work"`
	ReplayDeltaNodes    int                              `json:"replay_delta_nodes"`
	ReplayDeltaWork     int                              `json:"replay_delta_work"`
	NonOwnerRejected    bool                             `json:"non_owner_rejected"`
	RestartReviewDials  int64                            `json:"restart_review_dials"`
	MultipagePageCount  int                              `json:"multipage_page_count"`
	CancelFinalStatus   string                           `json:"cancel_final_status"`
	CancelSettledNodes  int                              `json:"cancel_settled_nodes"`
	RevokeSuppressedCnt int64                            `json:"revoke_suppressed_cnt"`
	RevokeUploads       int                              `json:"revoke_uploads"`
	UploadedMedia       []demoMediaEvidence              `json:"uploaded_media"`
	ViewSummaries       []render.DesensitizedViewSummary `json:"view_summaries"`
	SecretLeaks         int                              `json:"secret_leaks"`
	OutDir              string                           `json:"out_dir,omitempty"`
}

func main() {
	fontFlag := flag.String("font", "", "Optional explicit path to a local licensed CJK .ttf/.otf/.ttc font")
	outDirFlag := flag.String("out-dir", "", "Optional output directory to save rendered PNGs and view summaries for visual inspection")
	useSynthFont := flag.Bool("synthetic-font", false, "Force pure-Go synthetic CJK font even if host CJK fonts exist")
	flag.Parse()

	if err := runDemo(*fontFlag, *outDirFlag, *useSynthFont); err != nil {
		fmt.Fprintf(os.Stderr, "v034-bot-demo FAILED: %v\n", err)
		os.Exit(1)
	}
}

func randomB64Key32() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}

func provisionDemoFont(resRoot, explicitFont string, forceSynth bool) (fontSource, relPath string, err error) {
	fontsDir := filepath.Join(resRoot, "fonts")
	if err := os.MkdirAll(fontsDir, 0o700); err != nil {
		return "", "", err
	}
	candidates := []string{}
	if strings.TrimSpace(explicitFont) != "" {
		candidates = append(candidates, strings.TrimSpace(explicitFont))
	} else if envF := strings.TrimSpace(os.Getenv("KOIGO_DEMO_FONT_PATH")); envF != "" {
		candidates = append(candidates, envF)
	} else if !forceSynth {
		if runtime.GOOS == "windows" {
			candidates = append(candidates, `C:\Windows\Fonts\msyh.ttc`, `C:\Windows\Fonts\simhei.ttf`)
		} else {
			candidates = append(candidates,
				"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
				"/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
				"/usr/share/fonts/truetype/noto/NotoSansSC-Regular.otf",
				"/usr/share/fonts/opentype/noto/NotoSansSC-Regular.otf",
			)
		}
	}

	for _, cand := range candidates {
		data, rErr := os.ReadFile(cand)
		if rErr != nil || len(data) == 0 || int64(len(data)) > render.MaxLocalFontFileBytes {
			continue
		}
		ext := strings.ToLower(filepath.Ext(cand))
		if ext != ".ttf" && ext != ".otf" && ext != ".ttc" {
			continue
		}
		dstRel := "fonts/demo-cjk" + ext
		dstAbs := filepath.Join(resRoot, filepath.FromSlash(dstRel))
		if wErr := os.WriteFile(dstAbs, data, 0o600); wErr != nil {
			continue
		}
		if _, vErr := render.LoadFontBundle(render.FontConfig{ResourcesRoot: resRoot, FontPath: dstRel}); vErr == nil {
			srcLabel := "local_host_cjk_copy"
			if strings.TrimSpace(explicitFont) != "" || strings.TrimSpace(os.Getenv("KOIGO_DEMO_FONT_PATH")) != "" {
				srcLabel = "explicit_local_cjk_font"
			}
			return srcLabel, dstRel, nil
		}
		_ = os.Remove(dstAbs)
	}

	dstRel := "fonts/synthetic-cjk.ttf"
	if err := os.WriteFile(filepath.Join(resRoot, filepath.FromSlash(dstRel)), testfont.BuildSyntheticCJKTTF(), 0o600); err != nil {
		return "", "", err
	}
	return "synthetic_cjk_ttf", dstRel, nil
}

func runDemo(explicitFont, outDir string, forceSynth bool) error {
	tmpDir, err := os.MkdirTemp("", "koigo-v034-bot-demo-*")
	if err != nil {
		return err
	}
	_ = os.Chmod(tmpDir, 0o700)
	defer func() { _ = os.RemoveAll(tmpDir) }()

	dataKey, err := randomB64Key32()
	if err != nil {
		return err
	}
	indexKey, err := randomB64Key32()
	if err != nil {
		return err
	}
	_ = os.Setenv("KOIGO_SERVE_HMAC_SECRET", demoHMACSecret)
	_ = os.Setenv("KOIGO_API_DEMO_TOKEN", demoAPIToken)
	_ = os.Setenv("KOIGO_BACKEND_BEA_TOKEN", demoBeAToken)
	_ = os.Setenv("KOIGO_BACKEND_BEB_TOKEN", demoBeBToken)
	_ = os.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", demoBeHiddenTok)
	_ = os.Setenv("KOIGO_TEST_BOT_TOKEN", demoBotToken)
	_ = os.Setenv("KOIGO_TEST_DATA_KEY", dataKey)
	_ = os.Setenv("KOIGO_TEST_INDEX_KEY", indexKey)

	resRoot := filepath.Join(tmpDir, "private", "resources")
	fontSource, fontRelPath, err := provisionDemoFont(resRoot, explicitFont, forceSynth)
	if err != nil {
		return fmt.Errorf("provision font: %w", err)
	}

	// Start 2 local loopback Miaospeed servers (beA API v1 8s×1t, beB API v2 5s×2t).
	beA := startMockMiaospeed("beA", demoBeAToken, 1, nil)
	defer beA.close()
	beB := startMockMiaospeed("beB", demoBeBToken, 2, nil)
	defer beB.close()

	// Locate formal synthetic example configs from repo root.
	repoRoot, err := locateRepoRoot()
	if err != nil {
		return err
	}
	koipyRaw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "koipy-m14-bot.synthetic.yaml"))
	if err != nil {
		return err
	}
	serveRaw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "serve-telegram-m14.synthetic.yaml"))
	if err != nil {
		return err
	}

	koipyPath := filepath.Join(tmpDir, "koipy-m14-bot.synthetic.yaml")
	servePath := filepath.Join(tmpDir, "serve-telegram-m14.synthetic.yaml")
	if err := os.WriteFile(koipyPath, koipyRaw, 0o600); err != nil {
		return err
	}

	dbPath := filepath.Join(tmpDir, "private", "m14-trial.db")
	serveText := string(serveRaw)
	serveText = strings.Replace(serveText, `listen: "127.0.0.1:8787"`, `listen: "127.0.0.1:0"`, 1)
	serveText = strings.Replace(serveText, "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	serveText = strings.Replace(serveText, "telegram:\r\n  enabled: false", "telegram:\r\n  enabled: true", 1)
	serveText = strings.Replace(serveText, `poll_timeout: "25s"`, `poll_timeout: "2s"`, 1)
	serveText = strings.Replace(serveText, `font_path: "fonts/NotoSansSC-Regular.otf"`, fmt.Sprintf(`font_path: "%s"`, fontRelPath), 1)
	serveText = strings.Replace(serveText, "address: \"wss://bea.example.invalid:443\"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beA.wsAddr), 1)
	serveText = strings.Replace(serveText, "address: \"wss://bea.example.invalid:443\"\r\n    path: \"/ws\"\r\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beA.wsAddr), 1)
	serveText = strings.Replace(serveText, "address: \"wss://beb.example.invalid:443\"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beB.wsAddr), 1)
	serveText = strings.Replace(serveText, "address: \"wss://beb.example.invalid:443\"\r\n    path: \"/ws\"\r\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beB.wsAddr), 1)
	if err := os.WriteFile(servePath, []byte(serveText), 0o600); err != nil {
		return err
	}

	// Run real M06 migration (plan + apply) into isolated temp DB.
	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath: koipyPath, TargetPath: dbPath, KeyEnv: "KOIGO_TEST_DATA_KEY", IndexKeyEnv: "KOIGO_TEST_INDEX_KEY",
	})
	if planCode != migrate.ExitOK {
		return fmt.Errorf("migrate.Plan code=%d", planCode)
	}
	if _, applyCode := migrate.Apply(context.Background(), migrate.ApplyOptions{
		ConfigPath: koipyPath, TargetPath: dbPath, KeyEnv: "KOIGO_TEST_DATA_KEY", IndexKeyEnv: "KOIGO_TEST_INDEX_KEY", ExpectPlanID: planRep.PlanID,
	}); applyCode != migrate.ExitOK {
		return fmt.Errorf("migrate.Apply code=%d", applyCode)
	}

	cfg, err := config.LoadServeFile(servePath)
	if err != nil {
		return fmt.Errorf("LoadServeFile: %w", err)
	}
	catalog, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: koipyPath, ResourcesRoot: resRoot})
	if err != nil {
		return err
	}
	rtDiags, err := telegram.ValidateRuntimeAlignment(cfg, catalog)
	if err != nil {
		return err
	}

	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken:         demoBotToken,
		Me:                    telegram.User{ID: demoBotID, IsBot: true, FirstName: "KoiGo v0.3.4 Demo", Username: "koigo_v034_demo_bot"},
		BlockWhenEmpty:        true,
		AutoDetectNotModified: true,
		StrictOffsetMode:      true,
		AllowGetFile:          true,
		AllowMedia:            true,
	})
	if err != nil {
		return err
	}
	defer func() { _ = fakeSrv.Close() }()

	const docFileID = "doc_v034_demo_nodes5"
	fakeSrv.RegisterFile(fakeapi.RegisteredFile{
		FileID:           docFileID,
		FileUniqueID:     "uniq_" + docFileID,
		FilePath:         "documents/v034-demo-nodes.yaml",
		Content:          []byte(demoNodesYAML),
		ReportedFileSize: int64(len(demoNodesYAML)),
	})

	broker := events.NewBroker(32)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, cfg.GlobalConcurrency, cfg.Backends)
	if err != nil {
		return err
	}
	sched.Start()
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sched.Shutdown(cctx)
	}()

	var logBuf bytes.Buffer
	startBotSvc := func(rowsPerPageOverride int) (*telegram.Service, error) {
		tgAuth, aErr := access.NewTelegramAuthorizer(st, cfg.Telegram.Keys, cfg.Telegram.Policy.Access)
		if aErr != nil {
			return nil, aErr
		}
		resolver, rErr := command.NewResolver(catalog, tgAuth)
		if rErr != nil {
			return nil, rErr
		}
		admitPol := telegram.BuildAdmitPolicy(cfg)
		subCvtPol := telegram.BuildSubconverterPolicy(cfg, catalog)
		idemSecret := cfg.Telegram.DeriveDomainSecret(config.TelegramHMACDomainIdempotency)
		admitter, adErr := command.NewAdmitter(catalog, tgAuth, cfg.Telegram.Keys, sched, st, idemSecret, admitPol)
		if adErr != nil {
			return nil, adErr
		}
		resolver.BindExecutionRuntime(sched, st, idemSecret, admitPol)
		imp, iErr := importer.New(importer.Options{Subscription: cfg.SubscriptionImport})
		if iErr != nil {
			return nil, iErr
		}
		cli, cErr := telegram.NewHTTPClient(telegram.ClientOptions{Token: demoBotToken, BaseURL: fakeSrv.URL()})
		if cErr != nil {
			return nil, cErr
		}
		var ro *render.RenderOptions
		if rowsPerPageOverride > 0 {
			o := render.DefaultRenderOptions()
			o.RowsPerPage = rowsPerPageOverride
			ro = &o
		}
		srcReader, srErr := command.NewImporterSourceReader(imp)
		if srErr != nil {
			return nil, srErr
		}
		svc, sErr := telegram.NewService(telegram.ServiceOptions{
			Config:                cfg.Telegram,
			Store:                 st,
			Authorizer:            tgAuth,
			Catalog:               catalog,
			Resolver:              resolver,
			Client:                cli,
			Logger:                &logBuf,
			Admitter:              admitter,
			Scheduler:             sched,
			Broker:                broker,
			Health:                tracker,
			SourceReader:          srcReader,
			SubconverterPolicy:    &subCvtPol,
			RuntimeDiagnostics:    rtDiags,
			ProgressMinInterval:   50 * time.Millisecond,
			RenderOptionsOverride: ro,
		})
		if sErr != nil {
			return nil, sErr
		}
		if err := svc.Start(context.Background()); err != nil {
			return nil, err
		}
		return svc, nil
	}

	svc1, err := startBotSvc(0)
	if err != nil {
		return fmt.Errorf("start svc1: %w", err)
	}
	var updSeq int64 = 10
	var msgSeq int64 = 100
	nextUpd := func() int64 { updSeq++; return updSeq }
	nextMsg := func() int64 { msgSeq++; return msgSeq }

	waitBoot := func(minPolls int) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := fakeSrv.WaitForAudit(ctx, func(a fakeapi.AuditSnapshot) bool {
			return a.GetUpdatesCalls >= minPolls
		})
		return err
	}
	if err := waitBoot(1); err != nil {
		return err
	}

	runReplyTask := func(cmd string, wantUploads int, testNonOwner, doubleClick bool) (bool, error) {
		a0 := fakeSrv.Audit()
		minEdit := len(a0.EditedMessages)
		minSent := len(a0.SentMessages)

		fakeSrv.PushUpdates(dmReplyDocUpdate(nextUpd(), nextMsg(), demoAdminUID, cmd, telegram.Document{
			FileID: docFileID, FileName: "nodes.yaml", FileSize: int64(len(demoNodesYAML)),
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		var panelID int64
		var confData string
		_, err := fakeSrv.WaitForAudit(ctx, func(a fakeapi.AuditSnapshot) bool {
			for i := len(a.EditedMessages) - 1; i >= minEdit; i-- {
				if d := findBtn(a.EditedMessages[i].Params.ReplyMarkup, "确认测速"); d != "" {
					panelID = a.EditedMessages[i].Params.MessageID
					confData = d
					return true
				}
			}
			for i := len(a.SentMessages) - 1; i >= minSent; i-- {
				if d := findBtn(a.SentMessages[i].Params.ReplyMarkup, "确认测速"); d != "" {
					panelID = a.SentMessages[i].MessageID
					confData = d
					return true
				}
			}
			return false
		})
		if err != nil {
			return false, fmt.Errorf("wait confirm %s: %w", cmd, err)
		}

		nonOwnerRejected := false
		if testNonOwner {
			ansBefore := len(fakeSrv.Audit().AnsweredCallbacks)
			fakeSrv.PushUpdates(dmCallback(nextUpd(), "cb_non_owner", demoUserBUID, panelID, confData))
			ncCtx, ncCancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer ncCancel()
			a, err := fakeSrv.WaitForAudit(ncCtx, func(a fakeapi.AuditSnapshot) bool {
				return len(a.AnsweredCallbacks) > ansBefore
			})
			if err != nil {
				return false, err
			}
			lastAns := a.AnsweredCallbacks[len(a.AnsweredCallbacks)-1].Params
			nonOwnerRejected = lastAns.ShowAlert || strings.Contains(lastAns.Text, "发起人") || strings.Contains(lastAns.Text, "仅")
		}

		// Confirm (with optional double-click to prove idempotency 0/0 replay!).
		if doubleClick {
			fakeSrv.PushUpdates(
				dmCallback(nextUpd(), fmt.Sprintf("cb_conf_a_%d", updSeq), demoAdminUID, panelID, confData),
				dmCallback(nextUpd(), fmt.Sprintf("cb_conf_b_%d", updSeq+1), demoAdminUID, panelID, confData),
			)
		} else {
			fakeSrv.PushUpdates(dmCallback(nextUpd(), fmt.Sprintf("cb_conf_%d", updSeq), demoAdminUID, panelID, confData))
		}

		uCtx, uCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer uCancel()
		if _, err := fakeSrv.WaitForAudit(uCtx, func(a fakeapi.AuditSnapshot) bool {
			return len(a.UploadedMedia) >= wantUploads
		}); err != nil {
			return nonOwnerRejected, fmt.Errorf("wait %d uploads for %s: %w", wantUploads, cmd, err)
		}
		return nonOwnerRejected, nil
	}

	// 1. Latency task (5 nodes -> 3 HK nodes [0,2,4], beA+beB => 6/0, 2 latency PNGs, non-owner check + double-click idempotency).
	nonOwnerRejected, err := runReplyTask("/ping?s=beA,beB&sort=rtt&include=香港", 2, true, true)
	if err != nil {
		return err
	}
	// 2. Download task (5 nodes -> 3 HK nodes [0,2,4], beA 8s×1t + beB 5s×2t => 6/54, cumulative 12/54, 2 download PNGs).
	if _, err := runReplyTask("/speed?s=beA,beB&sort=ras&include=香港", 4, false, true); err != nil {
		return err
	}

	// Read persisted tasks & quota right after latency + download (MUST be exact 12/54, reserved 0/0).
	adminAuth, _ := access.NewTelegramAuthorizer(st, cfg.Telegram.Keys, cfg.Telegram.Policy.Access)
	adminSubj, err := adminAuth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: demoAdminUID, ChatID: demoAdminUID, ChatType: access.ChatPrivate,
	}, time.Time{})
	if err != nil || !adminSubj.Exists {
		return fmt.Errorf("resolve admin subject: %v", err)
	}
	qd, err := st.GetQuotaDaily(context.Background(), adminSubj.OwnerID, time.Now().UTC().Format("2006-01-02"))
	if err != nil {
		return err
	}
	if qd.NodesUsed != 12 || qd.WorkUsed != 54 || qd.NodesReserved != 0 || qd.WorkReserved != 0 {
		return fmt.Errorf("unexpected quota: used=%d/%d reserved=%d/%d (want 12/54 & 0/0)", qd.NodesUsed, qd.WorkUsed, qd.NodesReserved, qd.WorkReserved)
	}

	tasksList, _, _, _, err := st.ListTasks(context.Background(), adminSubj.OwnerID, 10, false, 0, "")
	if err != nil || len(tasksList) < 2 {
		return fmt.Errorf("expected >=2 tasks, got %d (err=%v)", len(tasksList), err)
	}
	downloadTaskID := tasksList[0].ID
	latencyTaskID := tasksList[1].ID

	// Build desensitized view summaries directly from persisted snapshots (A22: verify content, not just PNG hashes!).
	var viewSummaries []render.DesensitizedViewSummary
	for _, tid := range []string{latencyTaskID, downloadTaskID} {
		sn, gErr := st.GetTaskSnapshot(context.Background(), adminSubj.OwnerID, tid)
		if gErr != nil || sn == nil {
			continue
		}
		cs, _ := st.GetTaskCostSummary(context.Background(), adminSubj.OwnerID, tid)
		sortM := command.SortRTTAsc
		if sn.Mode == "speed" {
			sortM = command.SortAvgSpeedDesc
		}
		origMap := map[int]int{0: 0, 1: 2, 2: 4}
		for _, u := range sn.Units {
			var up *command.UnitPlanSummary
			if sn.Mode == "speed" {
				if u.BackendID == "beA" {
					up = &command.UnitPlanSummary{DurationS: 8, Threads: 1, Matrices: []string{"UDP_TYPE"}}
				} else {
					up = &command.UnitPlanSummary{DurationS: 5, Threads: 2, Matrices: []string{"UDP_TYPE"}}
				}
			}
			v := render.BuildUnitView(render.BuildUnitViewInput{
				Snapshot: sn, Unit: u, BackendAlias: u.BackendID, CostSummary: cs,
				UnitPlan: up, SortMode: sortM, SortProven: true, ProvenOriginalByInput: origMap,
			})
			viewSummaries = append(viewSummaries, v.Summary())
		}
	}

	// 3. Restart Bot Service & verify /status re-view re-sends PNGs purely from SQLite (0 new backend dials, 0 quota delta!).
	shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = svc1.Shutdown(shCtx)
	shCancel()

	dialsBefore := beA.dials.Load() + beB.dials.Load()
	pollsBefore := fakeSrv.Audit().GetUpdatesCalls
	svc2, err := startBotSvc(0)
	if err != nil {
		return fmt.Errorf("restart svc2: %w", err)
	}
	if err := waitBoot(pollsBefore + 1); err != nil {
		return err
	}
	sentBefore := len(fakeSrv.Audit().SentMessages)
	fakeSrv.PushUpdates(dmUpdate(nextUpd(), nextMsg(), demoAdminUID, "/status"))
	stCtx, stCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer stCancel()
	var stMsgID int64
	var viewBtn string
	if _, err := fakeSrv.WaitForAudit(stCtx, func(a fakeapi.AuditSnapshot) bool {
		for i := len(a.SentMessages) - 1; i >= sentBefore; i-- {
			if d := findBtn(a.SentMessages[i].Params.ReplyMarkup, "#1 查看已持久化结果"); d != "" {
				stMsgID = a.SentMessages[i].MessageID
				viewBtn = d
				return true
			}
		}
		return false
	}); err != nil {
		return fmt.Errorf("wait /status after restart: %w", err)
	}
	fakeSrv.PushUpdates(dmCallback(nextUpd(), "cb_review_restart", demoAdminUID, stMsgID, viewBtn))
	rvCtx, rvCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer rvCancel()
	if _, err := fakeSrv.WaitForAudit(rvCtx, func(a fakeapi.AuditSnapshot) bool {
		return len(a.UploadedMedia) >= 6
	}); err != nil {
		return fmt.Errorf("wait restart review PNGs: %w", err)
	}
	restartReviewDials := (beA.dials.Load() + beB.dials.Load()) - dialsBefore
	qdAfterReplay, _ := st.GetQuotaDaily(context.Background(), adminSubj.OwnerID, time.Now().UTC().Format("2006-01-02"))
	replayDeltaNodes := qdAfterReplay.NodesUsed - qd.NodesUsed
	replayDeltaWork := qdAfterReplay.WorkUsed - qd.WorkUsed

	sh2Ctx, sh2Cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = svc2.Shutdown(sh2Ctx)
	sh2Cancel()

	// 4. Multi-page pagination sample (all 5 nodes, rows_per_page=2 -> 3 distinct PNG pages!).
	svc3, err := startBotSvc(2)
	if err != nil {
		return err
	}
	if err := waitBoot(fakeSrv.Audit().GetUpdatesCalls + 1); err != nil {
		return err
	}
	uploadsBeforeMP := len(fakeSrv.Audit().UploadedMedia)
	if _, err := runReplyTask("/speed?s=beA&sort=ras", uploadsBeforeMP+3, false, false); err != nil {
		return fmt.Errorf("multipage run: %w", err)
	}
	sh3Ctx, sh3Cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = svc3.Shutdown(sh3Ctx)
	sh3Cancel()

	auditAll := fakeSrv.Audit()
	multipageCount := len(auditAll.UploadedMedia) - uploadsBeforeMP

	// 5. Separate isolated DB run for User B cancel + revoke suppression evidence!
	cancelStatus, cancelSettled, revokeSupCnt, revokeUploads, err := runIsolatedCancelAndRevokeDemo(tmpDir, koipyPath, serveRaw, resRoot, fontRelPath)
	if err != nil {
		return fmt.Errorf("cancel/revoke demo: %w", err)
	}

	// 6. Audit all uploaded PNGs (bytes + PNG chunks) and logs/messages for ZERO secret leakage!
	secrets := []string{demoBotSecret, demoHMACSecret, demoBeAToken, demoBeBToken, demoBeHiddenTok, dataKey, indexKey, "SYNTHETIC_M14_PRIV_SECRET"}
	leaks := 0
	for _, sec := range secrets {
		if strings.Contains(logBuf.String(), sec) {
			leaks++
		}
		for _, sm := range auditAll.SentMessages {
			if strings.Contains(sm.Params.Text, sec) {
				leaks++
			}
		}
		for _, em := range auditAll.EditedMessages {
			if strings.Contains(em.Params.Text, sec) {
				leaks++
			}
		}
	}

	var mediaEvidence []demoMediaEvidence
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			return fmt.Errorf("mkdir out-dir: %w", err)
		}
	}
	for i, u := range auditAll.UploadedMedia {
		if !u.ValidPNG {
			return fmt.Errorf("uploaded media[%d] invalid PNG", i)
		}
		if _, err := png.Decode(bytes.NewReader(u.PNG)); err != nil {
			return fmt.Errorf("png.Decode media[%d]: %w", i, err)
		}
		txtChunks := countPNGTextChunks(u.PNG)
		if txtChunks > 0 {
			leaks += txtChunks
		}
		for _, sec := range secrets {
			if bytes.Contains(u.PNG, []byte(sec)) || strings.Contains(u.Caption, sec) {
				leaks++
			}
		}
		mediaEvidence = append(mediaEvidence, demoMediaEvidence{
			Method:         u.Method,
			Filename:       u.Filename,
			Width:          u.Width,
			Height:         u.Height,
			ByteSize:       u.ByteSize,
			ProtectContent: u.ProtectContent,
			ValidPNG:       u.ValidPNG,
			TextChunkCount: txtChunks,
		})
		if outDir != "" {
			saveName := fmt.Sprintf("%02d-%s", i+1, u.Filename)
			_ = os.WriteFile(filepath.Join(outDir, saveName), u.PNG, 0o600)
		}
	}
	if leaks > 0 {
		return fmt.Errorf("secret leak audit FAILED: leaks=%d", leaks)
	}

	rep := demoReport{
		DemoVersion:         "v0.3.4-bot-demo",
		FontSource:          fontSource,
		FontFile:            filepath.Base(fontRelPath),
		LatencyTaskID:       latencyTaskID,
		DownloadTaskID:      downloadTaskID,
		SignedBackendReqs:   map[string]int64{"beA": beA.sigValidCount.Load(), "beB": beB.sigValidCount.Load()},
		QuotaUsedNodes:      qd.NodesUsed,
		QuotaUsedWork:       qd.WorkUsed,
		QuotaReservedNodes:  qd.NodesReserved,
		QuotaReservedWork:   qd.WorkReserved,
		ReplayDeltaNodes:    replayDeltaNodes,
		ReplayDeltaWork:     replayDeltaWork,
		NonOwnerRejected:    nonOwnerRejected,
		RestartReviewDials:  restartReviewDials,
		MultipagePageCount:  multipageCount,
		CancelFinalStatus:   cancelStatus,
		CancelSettledNodes:  cancelSettled,
		RevokeSuppressedCnt: revokeSupCnt,
		RevokeUploads:       revokeUploads,
		UploadedMedia:       mediaEvidence,
		ViewSummaries:       viewSummaries,
		SecretLeaks:         leaks,
		OutDir:              outDir,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return err
	}
	if outDir != "" {
		rawRep, _ := json.MarshalIndent(rep, "", "  ")
		_ = os.WriteFile(filepath.Join(outDir, "demo-report.json"), rawRep, 0o600)
	}
	return nil
}

func runIsolatedCancelAndRevokeDemo(tmpDir, koipyPath string, serveRaw []byte, resRoot, fontRelPath string) (cancelStatus string, cancelSettled int, revokeSup int64, revokeUploads int, err error) {
	subDir := filepath.Join(tmpDir, "cancel-revoke-iso")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		return "", 0, 0, 0, err
	}
	dbPath := filepath.Join(subDir, "iso.db")
	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath: koipyPath, TargetPath: dbPath, KeyEnv: "KOIGO_TEST_DATA_KEY", IndexKeyEnv: "KOIGO_TEST_INDEX_KEY",
	})
	if planCode != migrate.ExitOK {
		return "", 0, 0, 0, fmt.Errorf("iso migrate plan %d", planCode)
	}
	if _, applyCode := migrate.Apply(context.Background(), migrate.ApplyOptions{
		ConfigPath: koipyPath, TargetPath: dbPath, KeyEnv: "KOIGO_TEST_DATA_KEY", IndexKeyEnv: "KOIGO_TEST_INDEX_KEY", ExpectPlanID: planRep.PlanID,
	}); applyCode != migrate.ExitOK {
		return "", 0, 0, 0, fmt.Errorf("iso migrate apply %d", applyCode)
	}

	gate := make(chan struct{})
	beGate := startMockMiaospeed("beA", demoBeAToken, 1, gate)
	defer beGate.close()
	beFast := startMockMiaospeed("beB", demoBeBToken, 2, nil)
	defer beFast.close()

	sText := string(serveRaw)
	sText = strings.Replace(sText, `listen: "127.0.0.1:8787"`, `listen: "127.0.0.1:0"`, 1)
	sText = strings.Replace(sText, `db_path: "./private/m14-trial.db"`, fmt.Sprintf(`db_path: "%s"`, filepath.ToSlash(dbPath)), 2)
	sText = strings.Replace(sText, `catalog_path: "./koipy-m14-bot.synthetic.yaml"`, fmt.Sprintf(`catalog_path: "%s"`, filepath.ToSlash(koipyPath)), 1)
	sText = strings.Replace(sText, `resources_root: "./private/resources"`, fmt.Sprintf(`resources_root: "%s"`, filepath.ToSlash(resRoot)), 1)
	sText = strings.Replace(sText, "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	sText = strings.Replace(sText, "telegram:\r\n  enabled: false", "telegram:\r\n  enabled: true", 1)
	sText = strings.Replace(sText, `poll_timeout: "25s"`, `poll_timeout: "2s"`, 1)
	sText = strings.Replace(sText, `font_path: "fonts/NotoSansSC-Regular.otf"`, fmt.Sprintf(`font_path: "%s"`, fontRelPath), 1)
	sText = strings.Replace(sText, "address: \"wss://bea.example.invalid:443\"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beGate.wsAddr), 1)
	sText = strings.Replace(sText, "address: \"wss://bea.example.invalid:443\"\r\n    path: \"/ws\"\r\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beGate.wsAddr), 1)
	sText = strings.Replace(sText, "address: \"wss://beb.example.invalid:443\"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beFast.wsAddr), 1)
	sText = strings.Replace(sText, "address: \"wss://beb.example.invalid:443\"\r\n    path: \"/ws\"\r\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beFast.wsAddr), 1)

	cfg, err := config.ParseServeConfig([]byte(sText), subDir)
	if err != nil {
		return "", 0, 0, 0, err
	}
	catalog, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: koipyPath, ResourcesRoot: resRoot})
	if err != nil {
		return "", 0, 0, 0, err
	}
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		return "", 0, 0, 0, err
	}
	defer func() { _ = st.Close() }()

	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken:  demoBotToken,
		Me:             telegram.User{ID: demoBotID, IsBot: true, FirstName: "KoiGo Iso", Username: "koigo_iso_bot"},
		BlockWhenEmpty: true, AutoDetectNotModified: true, StrictOffsetMode: true, AllowGetFile: true, AllowMedia: true,
	})
	if err != nil {
		return "", 0, 0, 0, err
	}
	defer func() { _ = fakeSrv.Close() }()
	const isoDocID = "doc_iso_5"
	fakeSrv.RegisterFile(fakeapi.RegisteredFile{
		FileID: isoDocID, FileUniqueID: "uniq_iso", FilePath: "documents/iso.yaml", Content: []byte(demoNodesYAML),
	})

	broker := events.NewBroker(32)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, cfg.GlobalConcurrency, cfg.Backends)
	if err != nil {
		return "", 0, 0, 0, err
	}
	sched.Start()
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sched.Shutdown(cctx)
	}()

	tgAuth, err := access.NewTelegramAuthorizer(st, cfg.Telegram.Keys, cfg.Telegram.Policy.Access)
	if err != nil {
		return "", 0, 0, 0, err
	}
	resolver, err := command.NewResolver(catalog, tgAuth)
	if err != nil {
		return "", 0, 0, 0, err
	}
	admitPol := telegram.BuildAdmitPolicy(cfg)
	subCvtPol := telegram.BuildSubconverterPolicy(cfg, catalog)
	idemSecret := cfg.Telegram.DeriveDomainSecret(config.TelegramHMACDomainIdempotency)
	admitter, err := command.NewAdmitter(catalog, tgAuth, cfg.Telegram.Keys, sched, st, idemSecret, admitPol)
	if err != nil {
		return "", 0, 0, 0, err
	}
	resolver.BindExecutionRuntime(sched, st, idemSecret, admitPol)
	imp, err := importer.New(importer.Options{Subscription: cfg.SubscriptionImport})
	if err != nil {
		return "", 0, 0, 0, err
	}
	cli, err := telegram.NewHTTPClient(telegram.ClientOptions{Token: demoBotToken, BaseURL: fakeSrv.URL()})
	if err != nil {
		return "", 0, 0, 0, err
	}
	srcReader, err := command.NewImporterSourceReader(imp)
	if err != nil {
		return "", 0, 0, 0, err
	}
	svc, err := telegram.NewService(telegram.ServiceOptions{
		Config: cfg.Telegram, Store: st, Authorizer: tgAuth, Catalog: catalog, Resolver: resolver,
		Client: cli, Admitter: admitter, Scheduler: sched, Broker: broker, Health: tracker,
		SourceReader: srcReader, SubconverterPolicy: &subCvtPol,
		ProgressMinInterval: 50 * time.Millisecond,
	})
	if err != nil {
		return "", 0, 0, 0, err
	}
	if err := svc.Start(context.Background()); err != nil {
		return "", 0, 0, 0, err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = svc.Shutdown(cctx)
	}()

	// A. User B starts blocked task on beA and cancels it -> cancelled + 0 settled nodes!
	fakeSrv.PushUpdates(dmReplyDocUpdate(1, 10, demoUserBUID, "/ping?s=beA&sort=o&include=香港", telegram.Document{
		FileID: isoDocID, FileName: "nodes.yaml", FileSize: int64(len(demoNodesYAML)),
	}))
	ctx1, c1 := context.WithTimeout(context.Background(), 6*time.Second)
	defer c1()
	var panelID int64
	var confBtn string
	_, err = fakeSrv.WaitForAudit(ctx1, func(a fakeapi.AuditSnapshot) bool {
		for i := len(a.EditedMessages) - 1; i >= 0; i-- {
			if d := findBtn(a.EditedMessages[i].Params.ReplyMarkup, "确认测速"); d != "" {
				panelID = a.EditedMessages[i].Params.MessageID
				confBtn = d
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", 0, 0, 0, err
	}
	fakeSrv.PushUpdates(dmCallback(2, "cb_iso_conf1", demoUserBUID, panelID, confBtn))
	ctx2, c2 := context.WithTimeout(context.Background(), 6*time.Second)
	defer c2()
	var cancelBtn string
	_, err = fakeSrv.WaitForAudit(ctx2, func(a fakeapi.AuditSnapshot) bool {
		for i := len(a.EditedMessages) - 1; i >= 0; i-- {
			if d := findBtn(a.EditedMessages[i].Params.ReplyMarkup, "取消测速"); d != "" {
				cancelBtn = d
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", 0, 0, 0, err
	}
	fakeSrv.PushUpdates(dmCallback(3, "cb_iso_cancel1", demoUserBUID, panelID, cancelBtn))

	// Wait until cancelled task reaches terminal status in SQLite!
	userBSubj, _ := tgAuth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: demoUserBUID, ChatID: demoUserBUID, ChatType: access.ChatPrivate,
	}, time.Time{})
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		ts, _, _, _, _ := st.ListTasks(context.Background(), userBSubj.OwnerID, 2, false, 0, "")
		if len(ts) > 0 && ts[0].Status.IsTerminal() {
			cancelStatus = string(ts[0].Status)
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	qdCancel, _ := st.GetQuotaDaily(context.Background(), userBSubj.OwnerID, time.Now().UTC().Format("2006-01-02"))
	cancelSettled = qdCancel.NodesUsed

	// B. Start a second blocked task for User B, revoke use BEFORE releasing gate -> 0 uploads, suppressed!
	edBefore := len(fakeSrv.Audit().EditedMessages)
	fakeSrv.PushUpdates(dmReplyDocUpdate(4, 11, demoUserBUID, "/ping?s=beA&sort=o&include=香港", telegram.Document{
		FileID: isoDocID, FileName: "nodes.yaml", FileSize: int64(len(demoNodesYAML)),
	}))
	ctx3, c3 := context.WithTimeout(context.Background(), 6*time.Second)
	defer c3()
	var panelID2 int64
	var confBtn2 string
	_, err = fakeSrv.WaitForAudit(ctx3, func(a fakeapi.AuditSnapshot) bool {
		for i := len(a.EditedMessages) - 1; i >= edBefore; i-- {
			if d := findBtn(a.EditedMessages[i].Params.ReplyMarkup, "确认测速"); d != "" {
				panelID2 = a.EditedMessages[i].Params.MessageID
				confBtn2 = d
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", 0, 0, 0, err
	}
	dialsBefore2 := beGate.dials.Load()
	fakeSrv.PushUpdates(dmCallback(5, "cb_iso_conf2", demoUserBUID, panelID2, confBtn2))
	// Wait until backend receives task 2 dial, then revoke User B BEFORE releasing gate!
	for d := time.Now().Add(5 * time.Second); time.Now().Before(d); time.Sleep(20 * time.Millisecond) {
		if beGate.dials.Load() > dialsBefore2 {
			break
		}
	}
	if _, err := st.ChangeTelegramGrant(context.Background(), cfg.Telegram.Keys, store.GrantChangeInput{
		CallerID: "admin", IdempotencyKey: "v034-demo-revoke-userB",
		TelegramUID: demoUserBUID, Permission: store.PermissionUse, Enabled: false,
		ExpectedRevision: 1, Now: time.Now().UTC(),
	}); err != nil {
		return "", 0, 0, 0, err
	}
	close(gate)
	// Wait for task 2 to finish in SQLite and verify suppression!
	for d := time.Now().Add(6 * time.Second); time.Now().Before(d); time.Sleep(30 * time.Millisecond) {
		if svc.Stats().ResultsSuppressed >= 1 {
			break
		}
	}
	time.Sleep(200 * time.Millisecond)
	revokeSup = svc.Stats().ResultsSuppressed
	revokeUploads = len(fakeSrv.Audit().UploadedMedia)

	// Verify SQLite DB has zero rows left in reserved state!
	sqlDB, err := sql.Open("sqlite", dbPath)
	if err == nil {
		defer func() { _ = sqlDB.Close() }()
		var resSum int
		_ = sqlDB.QueryRow(`SELECT COALESCE(SUM(nodes_reserved + work_reserved),0) FROM quota_daily`).Scan(&resSum)
		if resSum != 0 {
			return "", 0, 0, 0, fmt.Errorf("iso DB left non-zero reserved quota: %d", resSum)
		}
	}
	return cancelStatus, cancelSettled, revokeSup, revokeUploads, nil
}

func countPNGTextChunks(data []byte) int {
	off := 8
	cnt := 0
	for off+12 <= len(data) {
		cLen := int(binary.BigEndian.Uint32(data[off : off+4]))
		cType := string(data[off+4 : off+8])
		if cType == "tEXt" || cType == "zTXt" || cType == "iTXt" {
			cnt++
		}
		off += 12 + cLen
		if cType == "IEND" {
			break
		}
	}
	return cnt
}

func locateRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("could not locate go.mod")
		}
		dir = parent
	}
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += len(utf16.Encode([]rune{r}))
	}
	return n
}

func dmUpdate(updID, msgID, uid int64, text string) telegram.Update {
	var ents []telegram.MessageEntity
	if strings.HasPrefix(text, "/") {
		end := strings.IndexAny(text, " \t\n?")
		if end < 0 {
			end = len(text)
		}
		ents = []telegram.MessageEntity{{Type: "bot_command", Offset: 0, Length: utf16Len(text[:end])}}
	}
	return telegram.Update{
		UpdateID: updID,
		Message: &telegram.Message{
			MessageID: msgID,
			From:      &telegram.User{ID: uid, FirstName: "DemoUser"},
			Date:      time.Now().Unix(),
			Chat:      telegram.Chat{ID: uid, Type: "private"},
			Text:      text,
			Entities:  ents,
		},
	}
}

func dmReplyDocUpdate(updID, msgID, uid int64, text string, doc telegram.Document) telegram.Update {
	u := dmUpdate(updID, msgID, uid, text)
	u.Message.ReplyToMessage = &telegram.Message{
		MessageID: msgID - 1,
		From:      &telegram.User{ID: uid, FirstName: "DemoUser"},
		Date:      time.Now().Unix() - 1,
		Chat:      telegram.Chat{ID: uid, Type: "private"},
		Document:  &doc,
	}
	return u
}

func dmCallback(updID int64, cbID string, uid, msgID int64, data string) telegram.Update {
	return telegram.Update{
		UpdateID: updID,
		CallbackQuery: &telegram.CallbackQuery{
			ID:   cbID,
			From: &telegram.User{ID: uid, FirstName: "DemoUser"},
			Message: &telegram.Message{
				MessageID: msgID,
				Date:      time.Now().Unix(),
				Chat:      telegram.Chat{ID: uid, Type: "private"},
			},
			Data: data,
		},
	}
}

func findBtn(markup *telegram.InlineKeyboardMarkup, prefix string) string {
	if markup == nil {
		return ""
	}
	for _, row := range markup.InlineKeyboard {
		for _, btn := range row {
			if strings.HasPrefix(btn.Text, prefix) {
				return btn.CallbackData
			}
		}
	}
	return ""
}
