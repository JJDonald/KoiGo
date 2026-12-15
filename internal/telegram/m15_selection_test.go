package telegram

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
	"testing"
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

func m15RandomKey32(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func m15WaitCond(timeout time.Duration, pred func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pred() {
			return true
		}
		time.Sleep(15 * time.Millisecond)
	}
	return pred()
}

func TestM15_A25_A26_TelegramCheckPickerRankMixingCrossPageAndSignedExec(t *testing.T) {
	ctx := context.Background()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	resRoot := filepath.Join(repoRoot, "resources")

	// Setup real signature-verifying loopback Miaospeed WS backend.
	const wsTok = "SYNTH_M15_TG_WS_TOK"
	var (
		wsMu       sync.Mutex
		wsRequests []miaospeed.Request
		wsSigValid []bool
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			_ = conn.WriteJSON(map[string]any{"Error": "bad json"})
			return
		}
		if req.Configs.ApiVersion == 0 {
			req.Configs.ApiVersion = miaospeed.APIV2
		}
		expSig, _, sErr := miaospeed.SignRequest(req, wsTok, "")
		sigOK := sErr == nil && req.Challenge != "" && req.Challenge == expSig

		wsMu.Lock()
		wsRequests = append(wsRequests, req)
		wsSigValid = append(wsSigValid, sigOK)
		wsMu.Unlock()

		if !sigOK {
			_ = conn.WriteJSON(map[string]any{"Error": "signature mismatch"})
			return
		}

		var records []map[string]any
		for idx, n := range req.Nodes {
			var mats []map[string]any
			for _, me := range req.Options.Matrices {
				switch me.Type {
				case miaospeed.MatrixRTTPing:
					mats = append(mats, map[string]any{"Type": string(me.Type), "Payload": `{"Value":35}`})
				case miaospeed.MatrixScriptTest:
					txt := "解锁(US)"
					if idx == 1 {
						txt = "不解锁"
					}
					mats = append(mats, map[string]any{
						"Type":    string(me.Type),
						"Payload": `{"Key":"` + me.Params + `","Text":"` + txt + `","TimeElapsed":42}`,
					})
				}
			}
			rec := map[string]any{
				"ProxyInfo":      map[string]any{"Name": n.Name, "Type": "Shadowsocks"},
				"InvokeDuration": 95,
				"Matrices":       mats,
			}
			records = append(records, rec)
			_ = conn.WriteJSON(map[string]any{
				"ID": req.Basics.ID, "MiaoSpeedVersion": "4.8.0-mock",
				"Progress": map[string]any{"Index": idx, "Queuing": 0, "Record": rec},
			})
		}
		_ = conn.WriteJSON(map[string]any{
			"ID": req.Basics.ID, "MiaoSpeedVersion": "4.8.0-mock",
			"Result": map[string]any{"Results": records},
		})
	}))
	defer wsSrv.Close()
	wsAddr := strings.TrimPrefix(wsSrv.URL, "http://")

	// Koipy config mixing built-in ranks + verified gojajs scripts + excluded GEO/cpython/disabled/missing/USPEED items.
	koipyYAML := `
admin: [9007199254740993]
user: [9007199254740993]
slaveConfig:
  slaves:
    - id: beA
      type: miaospeed
      address: "` + wsAddr + `"
      tls: false
      invoker: "100001"
      token: "` + wsTok + `"
      option:
        apiVersion: 2
scriptConfig:
  scripts:
    - name: InlineTop
      type: gojajs
      rank: -50
      content: "function handler(){ const SECRET_TG_INLINE_JS = 1; return { text: '解锁(US)' }; }"
    - name: GEOIP_INBOUND
      type: gojajs
      rank: -100
      content: "function handler(){ return { country_code: 'US' }; }"
    - name: GEOIP_OUTBOUND
      type: gojajs
      rank: -99
      content: "function handler(){ return { country_code: 'JP' }; }"
    - name: TEST_PING_RTT
      type: gofunc
      rank: -10
    - name: YouTube
      type: gojajs
      rank: 10
      content: "resources/scripts/builtin/youtube.js"
    - name: Netflix
      type: gojajs
      rank: 10
      content: "/app/resources/scripts/builtin/netflix.js"
    - name: OpenAI
      type: gojajs
      rank: 20
      content: "scripts/builtin/openai.js"
    - name: DisabledJS
      type: gojajs
      rank: -60
      enable: false
      content: "function handler(){ return { text: 'disabled' }; }"
    - name: MissingJS
      type: gojajs
      rank: -55
      content: "scripts/not_found.js"
    - name: BadPython
      type: cpython
      rank: -70
      content: "scripts/bad.py"
    - name: USPEED_AVERAGE
      type: gofunc
      rank: -80
`
	catalog, err := migrate.LoadStaticCatalogBytes([]byte(koipyYAML), resRoot)
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes: %v", err)
	}

	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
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

	keys, err := store.NewCryptoKeyRing(m15RandomKey32(t), m15RandomKey32(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureIdentityKeyMetadata(ctx, keys, "m15_test"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID: "test", IdempotencyKey: "m15-tg-use",
		TelegramUID: m13TestAdminUID, Permission: store.PermissionUse, Enabled: true,
		Now: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	hmacSecret := []byte("m15-telegram-test-hmac-secret-32b!")
	tgCfg := config.ResolvedTelegramConfig{
		Enabled:             true,
		Transport:           config.DefaultTelegramTransport,
		Token:               m13TestBotToken,
		ExpectedBotID:       m13TestBotID,
		ResourcesRoot:       resRoot,
		DBPath:              dbPath,
		Keys:                keys,
		HMACRoot:            hmacSecret,
		SessionTTL:          5 * time.Minute,
		ConfirmTTL:          2 * time.Minute,
		DraftMaxTTL:         10 * time.Minute,
		PollTimeout:         time.Second,
		ProgressMinInterval: 20 * time.Millisecond,
		Policy: config.ResolvedTelegramPolicy{
			Access: access.TelegramPolicy{
				AllowedBackends:         []string{"beA"},
				AllowedModes:            []string{"ping", "speed"},
				MaxConcurrency:          4,
				MaxQueueDepth:           10,
				MaxNodesPerTask:         50,
				DailyNodeUnitLimit:      500,
				DailyWorkLimit:          5000,
				MaxDownloadDurationS:    15,
				MaxDownloadThreads:      4,
				AllowSubscriptionImport: true,
			},
			RenderLimits: config.ResolvedTelegramRenderLimits{
				RowsPerPage:       32,
				MaxPixelsPerPage:  16_000_000,
				MaxConcurrency:    1,
				MaxPagesPerTask:   8,
				MaxEncodedBytes:   20 << 20,
				PhotoMaxDimension: 4000,
				SpeedUnit:         "decimal_mbps",
				Timezone:          "UTC",
			},
		},
	}

	tgAuth, err := access.NewTelegramAuthorizer(st, keys, tgCfg.Policy.Access)
	if err != nil {
		t.Fatal(err)
	}
	broker := events.NewBroker(64)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, 4, []scheduler.BackendSpec{
		{
			ID: "beA", Name: "beA", Invoker: "100001", APIVersion: miaospeed.APIV2,
			AdminEnabled: true, AllowedModes: []string{"ping", "speed"}, SupportsUDP: true,
			Endpoint: miaospeed.EndpointConfig{Address: wsAddr, Token: wsTok},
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

	admitPol := command.AdmitPolicy{ResourcesRoot: resRoot}
	idemSecret := tgCfg.DeriveDomainSecret(config.TelegramHMACDomainIdempotency)
	resolver, err := command.NewResolver(catalog, tgAuth)
	if err != nil {
		t.Fatal(err)
	}
	resolver.BindExecutionRuntime(sched, st, idemSecret, admitPol)
	admitter, err := command.NewAdmitter(catalog, tgAuth, keys, sched, st, idemSecret, admitPol)
	if err != nil {
		t.Fatal(err)
	}

	imp, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{
			AllowedNodeDomainSuffixes: []string{".example.invalid"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reader := &m13CountableSourceReader{
		imp: imp,
		subBodyByURL: map[string][]byte{
			"https://sub.example.invalid/m15-tg": []byte(`proxies:
  - name: "HK Node"
    type: ss
    server: hk.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: p1
  - name: "JP Node"
    type: ss
    server: jp.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: p2
`),
		},
	}

	botAPI := newM13FakeBotAPI()
	svc, err := NewService(ServiceOptions{
		Config:              tgCfg,
		Store:               st,
		Authorizer:          tgAuth,
		Catalog:             catalog,
		Resolver:            resolver,
		Client:              botAPI,
		PageSize:            6, // Small page size to force multi-page check picker!
		Admitter:            admitter,
		Scheduler:           sched,
		Broker:              broker,
		Health:              tracker,
		SourceReader:        reader,
		ProgressMinInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = svc.Shutdown(shutCtx)
		sched.BeginShutdown()
	}()

	updID := int64(1000)
	msgID := int64(5000)
	sendDM := func(text string) {
		updID++
		msgID++
		botAPI.push(m13DMUpdate(updID, msgID, m13TestAdminUID, text))
	}
	clickBtn := func(panelMsgID int64, cbID, data string) {
		updID++
		botAPI.push(m13CallbackUpdate(updID, cbID, m13TestAdminUID, m13TestAdminUID, panelMsgID, data))
	}
	sentCount := func() int {
		botAPI.mu.Lock()
		defer botAPI.mu.Unlock()
		return len(botAPI.sentMessages)
	}
	editedCount := func() int {
		botAPI.mu.Lock()
		defer botAPI.mu.Unlock()
		return len(botAPI.editedMessages)
	}
	latestPanel := func() (int64, string, *InlineKeyboardMarkup) {
		botAPI.mu.Lock()
		defer botAPI.mu.Unlock()
		if len(botAPI.editedMessages) > 0 {
			ed := botAPI.editedMessages[len(botAPI.editedMessages)-1]
			return ed.MessageID, ed.Text, ed.ReplyMarkup
		}
		if len(botAPI.sentMessages) > 0 {
			sm := botAPI.sentMessages[len(botAPI.sentMessages)-1]
			return botAPI.sentMsgIDs[len(botAPI.sentMsgIDs)-1], sm.Text, sm.ReplyMarkup
		}
		return 0, "", nil
	}
	findBtn := func(mk *InlineKeyboardMarkup, labelSubstr string) (InlineKeyboardButton, bool) {
		if mk == nil {
			return InlineKeyboardButton{}, false
		}
		for _, row := range mk.InlineKeyboard {
			for _, btn := range row {
				if strings.Contains(btn.Text, labelSubstr) {
					return btn, true
				}
			}
		}
		return InlineKeyboardButton{}, false
	}
	collectAllBtnTexts := func(mk *InlineKeyboardMarkup) []string {
		var out []string
		if mk == nil {
			return out
		}
		for _, row := range mk.InlineKeyboard {
			for _, btn := range row {
				out = append(out, btn.Text)
				// Callback data must NEVER contain raw paths or JS!
				if strings.Contains(btn.CallbackData, "youtube.js") || strings.Contains(btn.CallbackData, "SECRET_TG_INLINE_JS") || strings.Contains(btn.CallbackData, "resources/") {
					t.Fatalf("callback_data leaked raw path or JS: %s", btn.CallbackData)
				}
			}
		}
		return out
	}

	// Send `/test?s=beA https://sub.example.invalid/m15-tg` (missing checks & sort) -> opens m13StepChecks!
	sendDM("/test?s=beA https://sub.example.invalid/m15-tg")
	if !m15WaitCond(3*time.Second, func() bool { return sentCount() >= 1 }) {
		t.Fatalf("did not receive initial checks picker panel")
	}
	time.Sleep(30 * time.Millisecond) // allow panel readyCh to close after SendMessage

	panelID, txtP1, mkP1 := latestPanel()
	if !strings.Contains(txtP1, "选择检测项目") || !strings.Contains(txtP1, "第 1/") {
		t.Fatalf("expected multi-page checks picker on page 1, got:\n%s", txtP1)
	}
	// Verify Page 1 rank-mixed order:
	// 3 presets, then InlineTop (rank -50), RTT 延迟 (rank -10), HTTP 延迟 (rank 0).
	p1Btns := collectAllBtnTexts(mkP1)
	inlineIdx, rttIdx := -1, -1
	for i, lbl := range p1Btns {
		if lbl == "InlineTop" {
			inlineIdx = i
		}
		if lbl == "RTT 延迟" {
			rttIdx = i
		}
		for _, forbidden := range []string{"GEOIP_INBOUND", "GEOIP_OUTBOUND", "DisabledJS", "MissingJS", "BadPython", "USPEED_AVERAGE"} {
			if strings.Contains(lbl, forbidden) {
				t.Fatalf("forbidden item %q appeared in checks picker page 1: %v", forbidden, p1Btns)
			}
		}
	}
	if inlineIdx < 0 || rttIdx < 0 || inlineIdx >= rttIdx {
		t.Fatalf("expected InlineTop (rank -50) before RTT 延迟 (rank -10) on page 1, got buttons: %v", p1Btns)
	}

	// 1. Select InlineTop on Page 1.
	btnInline, ok := findBtn(mkP1, "InlineTop")
	if !ok {
		t.Fatalf("InlineTop button not found on page 1")
	}
	prevEdits := editedCount()
	clickBtn(panelID, "cb-m15-1", btnInline.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("toggle InlineTop did not update panel")
	}
	_, txtAfter1, mkAfter1 := latestPanel()
	if !strings.Contains(txtAfter1, "已选 1：InlineTop") {
		t.Fatalf("expected selected echo for InlineTop, got:\n%s", txtAfter1)
	}

	// 2. Click "下一页" to Page 2, check YouTube (rank 10) & Netflix (rank 10) stable tie order and no GEO/cpython.
	btnNext, ok := findBtn(mkAfter1, "下一页")
	if !ok {
		t.Fatalf("下一页 button missing on multi-page check picker")
	}
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-2", btnNext.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("next page did not update panel")
	}
	_, txtP2, mkP2 := latestPanel()
	if !strings.Contains(txtP2, "第 2/") || !strings.Contains(txtP2, "已选 1：InlineTop") {
		t.Fatalf("page 2 lost cross-page selection echo:\n%s", txtP2)
	}
	p2Btns := collectAllBtnTexts(mkP2)
	ytIdx, nfIdx := -1, -1
	for i, lbl := range p2Btns {
		if lbl == "YouTube" {
			ytIdx = i
		}
		if lbl == "Netflix" {
			nfIdx = i
		}
		for _, forbidden := range []string{"GEOIP_INBOUND", "GEOIP_OUTBOUND", "DisabledJS", "MissingJS", "BadPython", "USPEED_AVERAGE"} {
			if strings.Contains(lbl, forbidden) {
				t.Fatalf("forbidden item %q appeared on page 2: %v", forbidden, p2Btns)
			}
		}
	}
	if ytIdx < 0 || nfIdx < 0 || ytIdx >= nfIdx {
		t.Fatalf("expected YouTube before Netflix (equal rank 10 tie-break preserving config order), got page 2 buttons: %v", p2Btns)
	}

	// 3. Select YouTube on Page 2 -> verify cross-page echo shows BOTH InlineTop & YouTube!
	btnYT, _ := findBtn(mkP2, "YouTube")
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-3", btnYT.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("toggle YouTube did not update panel")
	}
	_, txtBoth, mkBoth := latestPanel()
	if !strings.Contains(txtBoth, "已选 2：InlineTop、YouTube") {
		t.Fatalf("expected cross-page echo '已选 2：InlineTop、YouTube', got:\n%s", txtBoth)
	}

	// 4. Test "清空" button clears cross-page selection cleanly, then re-select YouTube & Netflix and submit!
	btnClr, ok := findBtn(mkBoth, "清空")
	if !ok {
		t.Fatalf("清空 button missing when checks selected")
	}
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-4", btnClr.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("clear did not update panel")
	}
	_, txtClr, mkClr := latestPanel()
	if strings.Contains(txtClr, "已选 2") {
		t.Fatalf("expected selection cleared, got:\n%s", txtClr)
	}

	// Re-select YouTube (relative file) and Netflix (/app/resources mapped file) on page 2, then click 下一步 -> sort step.
	btnYT2, _ := findBtn(mkClr, "YouTube")
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-5", btnYT2.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("re-select YouTube failed")
	}
	_, _, mkAfterYT := latestPanel()
	btnNF2, _ := findBtn(mkAfterYT, "Netflix")
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-6", btnNF2.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("re-select Netflix failed")
	}
	_, _, mkReadyNext := latestPanel()
	btnReview, ok := findBtn(mkReadyNext, "下一步")
	if !ok {
		t.Fatalf("下一步 button missing on checks step")
	}
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-7", btnReview.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("did not advance to sort step")
	}
	_, txtSort, mkSort := latestPanel()
	if !strings.Contains(txtSort, "排序") {
		t.Fatalf("expected sort step panel, got:\n%s", txtSort)
	}

	// 5. Test "返回上一步" from sort step back to checks step, then advance again and finish!
	btnBack, ok := findBtn(mkSort, "返回上一步")
	if !ok {
		t.Fatalf("返回上一步 button missing on sort step")
	}
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-back", btnBack.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("back transition did not redraw checks step")
	}
	_, txtBack, mkBack := latestPanel()
	if !strings.Contains(txtBack, "选择检测项目") {
		t.Fatalf("expected return to checks picker, got:\n%s", txtBack)
	}
	// Go to page 2, pick YouTube + Netflix, advance to sort, pick origin sort -> confirmation -> execute!
	btnNextAgain, _ := findBtn(mkBack, "下一页")
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-next2", btnNextAgain.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("next page after back failed")
	}
	_, _, mkP2Again := latestPanel()
	btnYT3, _ := findBtn(mkP2Again, "YouTube")
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-yt3", btnYT3.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("select YouTube after back failed")
	}
	_, _, mkYT3 := latestPanel()
	btnNF3, _ := findBtn(mkYT3, "Netflix")
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-nf3", btnNF3.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("select Netflix after back failed")
	}
	_, _, mkNF3 := latestPanel()
	btnNextSort, _ := findBtn(mkNF3, "下一步")
	prevEdits = editedCount()
	clickBtn(panelID, "cb-m15-sort2", btnNextSort.CallbackData)
	if !m15WaitCond(3*time.Second, func() bool { return editedCount() > prevEdits }) {
		t.Fatalf("advance to sort step after back failed")
	}
	_, _, mkSort2 := latestPanel()
	btnOrigin, ok := findBtn(mkSort2, "订阅原序")
	if !ok {
		t.Fatalf("订阅原序 sort button missing on pure-script sort step: %v", collectAllBtnTexts(mkSort2))
	}
	clickBtn(panelID, "cb-m15-origin", btnOrigin.CallbackData)

	// Wait for awaiting_confirm panel, then click 确认提交!
	if !m15WaitCond(5*time.Second, func() bool {
		_, txt, mk := latestPanel()
		if !strings.Contains(txt, "确认") {
			return false
		}
		_, hasConfirm := findBtn(mk, "确认")
		return hasConfirm
	}) {
		_, txt, _ := latestPanel()
		t.Fatalf("did not reach confirmation panel; latest:\n%s", txt)
	}
	_, _, mkConfirm := latestPanel()
	btnConfirm, ok := findBtn(mkConfirm, "确认")
	if !ok {
		t.Fatalf("confirm button missing")
	}
	clickBtn(panelID, "cb-m15-8", btnConfirm.CallbackData)

	// Wait for delivered Telegram text result containing BOTH YouTube & Netflix conclusions ("解锁(US)" & "不解锁")!
	if !m15WaitCond(8*time.Second, func() bool {
		botAPI.mu.Lock()
		defer botAPI.mu.Unlock()
		for _, sm := range botAPI.sentMessages {
			if strings.Contains(sm.Text, "YouTube:解锁(US)") && strings.Contains(sm.Text, "Netflix:不解锁") {
				return true
			}
		}
		return false
	}) {
		botAPI.mu.Lock()
		var all []string
		for _, sm := range botAPI.sentMessages {
			all = append(all, sm.Text)
		}
		botAPI.mu.Unlock()
		t.Fatalf("expected delivered Telegram script result with YouTube:解锁(US) and Netflix:不解锁; sent=\n%s", strings.Join(all, "\n---\n"))
	}

	// Verify Mock WS server verified signature including BOTH file scripts (youtube.js + netflix.js).
	wsMu.Lock()
	defer wsMu.Unlock()
	if len(wsRequests) != 1 || !wsSigValid[0] || len(wsRequests[0].Configs.Scripts) != 2 {
		t.Fatalf("expected 1 valid signed WS request with 2 scripts, got reqs=%d sigs=%v", len(wsRequests), wsSigValid)
	}
	for _, sc := range wsRequests[0].Configs.Scripts {
		if sc.Type != miaospeed.ScriptTypeMedia || !strings.Contains(sc.Content, "handler") {
			t.Fatalf("unexpected dispatched script: id=%s type=%s len=%d", sc.ID, sc.Type, len(sc.Content))
		}
	}

	// N03: Verify Resolver eligibility cache avoids repeated disk reads on check picker renders using an
	// isolated temp resources_root, while live Resolve/LoadTaskScripts still fails closed if deleted before dispatch.
	t.Run("N03_selector_eligibility_cached_and_dispatch_still_live_fail_closed", func(t *testing.T) {
		tmpRes := t.TempDir()
		tmpScriptDir := filepath.Join(tmpRes, "scripts", "builtin")
		if err := os.MkdirAll(tmpScriptDir, 0o700); err != nil {
			t.Fatal(err)
		}
		tmpJS := filepath.Join(tmpScriptDir, "ephemeral.js")
		if err := os.WriteFile(tmpJS, []byte("function handler(){ return { text: '解锁(US)' }; }"), 0o600); err != nil {
			t.Fatal(err)
		}
		tmpCat, err := migrate.LoadStaticCatalogBytes([]byte(`
admin: [9007199254740993]
user: [9007199254740993]
slaveConfig:
  slaves:
    - id: beA
      type: miaospeed
      address: "127.0.0.1:1"
      tls: false
      invoker: "100001"
      token: "SYNTH_TOK"
      option:
        apiVersion: 2
scriptConfig:
  scripts:
    - name: EphemeralCheck
      type: gojajs
      rank: 1
      content: "scripts/builtin/ephemeral.js"
`), tmpRes)
		if err != nil {
			t.Fatal(err)
		}
		tmpResv, err := command.NewResolver(tmpCat, tgAuth)
		if err != nil {
			t.Fatal(err)
		}
		tmpResv.EnableGojaScripts(migrate.ScriptLoadPolicy{ResourcesRoot: tmpRes})

		// Delete file AFTER binding: cached eligibility stays true (proving zero disk re-read on picker render),
		// whereas live Resolve/LoadTaskScripts MUST still fail closed!
		if err := os.Remove(tmpJS); err != nil {
			t.Fatal(err)
		}
		idx := tmpCat.ExactScriptIndex["EphemeralCheck"][0]
		if !tmpResv.CanSelectGojaScript(idx, tmpResv.ScriptLoadPolicy()) {
			t.Fatalf("expected Resolver.CanSelectGojaScript to use cached eligibility without re-reading disk (N03)")
		}
		n03Actor := access.VerifiedTelegramIdentity{
			Kind:     access.TelegramActorPersonal,
			UserID:   m13TestAdminUID,
			ChatID:   m13TestAdminUID,
			ChatType: access.ChatPrivate,
		}
		failPlan := tmpResv.Resolve(ctx, command.ResolveInput{
			Actor:   n03Actor,
			RawText: "/test?s=beA&script=EphemeralCheck&sort=o https://sub.example.invalid/n03-removed",
		})
		if failPlan.Status() != command.StatusBlocked {
			t.Fatalf("live Resolve/LoadTaskScripts must still fail closed after script file disappears, got %s", failPlan.Status())
		}
	})
}
