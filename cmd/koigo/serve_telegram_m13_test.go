package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	_ "modernc.org/sqlite"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

const m13ServeSyntheticNodesYAML = `proxies:
  - name: "HK Relay"
    type: ss
    server: hk1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-serve-pass-1
  - name: "US Trial"
    type: ss
    server: us1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-serve-pass-2
  - name: "HK Relay"
    type: ss
    server: hk2.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-serve-pass-3
  - name: "JP Expired"
    type: ss
    server: jp1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-serve-pass-4
  - name: "HK Direct"
    type: ss
    server: hk3.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-serve-pass-5
`

type m13ServeMockBackend struct {
	id         string
	token      string
	apiVersion int
	srv        *httptest.Server
	wsAddr     string

	dials         atomic.Int64
	sigValidCount atomic.Int64
	mu            sync.Mutex
	sigErrors     []string
	lastReqNodes  int
}

func startM13ServeMockBackend(t *testing.T, id, token string, apiVersion int) *m13ServeMockBackend {
	t.Helper()
	b := &m13ServeMockBackend{
		id:         id,
		token:      token,
		apiVersion: apiVersion,
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		b.dials.Add(1)

		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var req miaospeed.Request
		if err := json.Unmarshal(msg, &req); err != nil {
			return
		}
		expectedSig, _, sErr := miaospeed.SignRequest(req, b.token, "")
		if sErr == nil && req.Challenge != "" && subtle.ConstantTimeCompare([]byte(expectedSig), []byte(req.Challenge)) == 1 {
			b.sigValidCount.Add(1)
		} else {
			b.mu.Lock()
			b.sigErrors = append(b.sigErrors, fmt.Sprintf("%s: signature mismatch (err=%v)", b.id, sErr))
			b.mu.Unlock()
		}
		b.mu.Lock()
		b.lastReqNodes = len(req.Nodes)
		b.mu.Unlock()

		mats := make([]string, 0, len(req.Options.Matrices))
		for _, m := range req.Options.Matrices {
			mats = append(mats, string(m.Type))
		}
		recs := make([]map[string]any, 0, len(req.Nodes))
		for i, node := range req.Nodes {
			rtt := 20 + i*15
			if b.id == "beB" {
				rtt += 5
			}
			httpMs := 35 + i*20
			avgBytes := (i + 1) * 4_500_000
			if i == 2 && len(req.Nodes) == 3 {
				avgBytes = 12_500_000 // exact 12.50 MB/s decimal MB/s check (§4.1)
			}
			maxBytes := avgBytes + 3_000_000

			res := make([]map[string]any, 0, len(mats))
			for _, mt := range mats {
				switch mt {
				case "TEST_PING_RTT":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, rtt)})
				case "TEST_PING_CONN":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, httpMs)})
				case "SPEED_AVERAGE":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, avgBytes)})
				case "SPEED_MAX":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, maxBytes)})
				case "SPEED_PER_SECOND":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":[%d,%d]}`, avgBytes-500_000, avgBytes)})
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
			time.Sleep(10 * time.Millisecond)
		}

		_ = conn.WriteJSON(map[string]any{
			"ID":     req.Basics.ID,
			"Result": map[string]any{"Results": recs},
		})
	}))
	t.Cleanup(b.srv.Close)
	b.wsAddr = strings.TrimPrefix(b.srv.URL, "http://")
	return b
}

func tgTestDMReplyDocUpdate(updateID, msgID, uid int64, text string, doc telegram.Document) telegram.Update {
	upd := tgTestDMUpdate(updateID, msgID, uid, text)
	upd.Message.ReplyToMessage = &telegram.Message{
		MessageID: msgID - 1,
		From:      &telegram.User{ID: uid, FirstName: "SynthUser"},
		Date:      1734000000 + updateID - 1,
		Chat:      telegram.Chat{ID: uid, Type: "private"},
		Document:  &doc,
	}
	return upd
}

func TestServeTelegramM13FormalConfigEndToEndAndRestart(t *testing.T) {
	dir := t.TempDir()

	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	const (
		hmacSecret  = "synth-m13-serve-hmac-secret-0123456789"
		apiDemoTok  = "synth-m13-serve-api-demo-token-001"
		beATok      = "synth-m13-serve-bea-token-001"
		beBTok      = "synth-m13-serve-beb-token-002"
		beHiddenTok = "synth-m13-serve-behidden-token-003"
		botSecret   = "SYNTH_M13_SERVE_BOT_TOKEN_SECRET_9901"
		botToken    = "900000001:" + botSecret
		privSecretA = "SYNTHETIC_M13_PRIV_SECRET_A"
		privSecretB = "SYNTHETIC_M13_PRIV_SECRET_B"
		botUsername = "koigo_m13_synth_bot"
	)

	t.Setenv("KOIGO_SERVE_HMAC_SECRET", hmacSecret)
	t.Setenv("KOIGO_API_DEMO_TOKEN", apiDemoTok)
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", beATok)
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", beBTok)
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", beHiddenTok)
	t.Setenv("KOIGO_TEST_BOT_TOKEN", botToken)
	t.Setenv("KOIGO_TEST_DATA_KEY", dataKey)
	t.Setenv("KOIGO_TEST_INDEX_KEY", indexKey)

	beA := startM13ServeMockBackend(t, "beA", beATok, 1)
	beB := startM13ServeMockBackend(t, "beB", beBTok, 2)

	koipySrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-m13-bot.synthetic.yaml"))
	if err != nil {
		t.Fatalf("read koipy-m13-bot.synthetic.yaml: %v", err)
	}
	serveSrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "serve-telegram-m13.synthetic.yaml"))
	if err != nil {
		t.Fatalf("read serve-telegram-m13.synthetic.yaml: %v", err)
	}

	koipyDst := filepath.Join(dir, "koipy-m13-bot.synthetic.yaml")
	serveDst := filepath.Join(dir, "serve-telegram-m13.synthetic.yaml")
	if err := os.WriteFile(koipyDst, koipySrc, 0o600); err != nil {
		t.Fatalf("write koipy copy: %v", err)
	}

	dbRelPath := "./private/m13-trial.db"
	dbPath := filepath.Join(dir, filepath.FromSlash(dbRelPath))

	yamlText := string(serveSrc)
	yamlText = strings.Replace(yamlText, `listen: "127.0.0.1:8787"`, `listen: "127.0.0.1:0"`, 1)
	yamlText = strings.Replace(yamlText, "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	yamlText = strings.Replace(yamlText, "telegram:\r\n  enabled: false", "telegram:\r\n  enabled: true", 1)
	yamlText = strings.Replace(yamlText, `poll_timeout: "25s"`, `poll_timeout: "2s"`, 1)
	yamlText = strings.Replace(yamlText,
		"address: \"wss://bea.example.invalid:443\"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beA.wsAddr), 1)
	yamlText = strings.Replace(yamlText,
		"address: \"wss://bea.example.invalid:443\"\r\n    path: \"/ws\"\r\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beA.wsAddr), 1)
	yamlText = strings.Replace(yamlText,
		"address: \"wss://beb.example.invalid:443\"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beB.wsAddr), 1)
	yamlText = strings.Replace(yamlText,
		"address: \"wss://beb.example.invalid:443\"\r\n    path: \"/ws\"\r\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beB.wsAddr), 1)

	if err := os.WriteFile(serveDst, []byte(yamlText), 0o600); err != nil {
		t.Fatalf("write serve config copy: %v", err)
	}

	// Migrate examples/koipy-m13-bot.synthetic.yaml via real M06 migrate.Plan + migrate.Apply.
	tgTestMigrateM12DB(t, koipyDst, dbPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	// Start loopback fake Telegram Bot API server with AllowGetFile=true for M13 controlled reply attachments.
	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken: botToken,
		Me: telegram.User{
			ID:        tgServeTestBotID,
			IsBot:     true,
			FirstName: "KoiGo M13 Synth Bot",
			Username:  botUsername,
		},
		BlockWhenEmpty:        true,
		AutoDetectNotModified: true,
		AllowGetFile:          true,
	})
	if err != nil {
		t.Fatalf("fakeapi.NewServer: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	const (
		docFileID   = "doc_m13_serve_hk5"
		docFilePath = "documents/SYNTH_SECRET_PATH_hk5.yaml"
	)
	fakeSrv.RegisterFile(fakeapi.RegisteredFile{
		FileID:           docFileID,
		FileUniqueID:     "uniq_" + docFileID,
		FilePath:         docFilePath,
		Content:          []byte(m13ServeSyntheticNodesYAML),
		ReportedFileSize: int64(len(m13ServeSyntheticNodesYAML)),
	})

	// Formal M13 production runtime hooks: notice telegramPreviewOnly is FALSE (production default)!
	hooks := serveRuntimeHooks{
		telegramClientFactory:    tgTestClientFactory(fakeSrv.URL()),
		telegramProgressInterval: 20 * time.Millisecond,
	}

	startServe := func() (stderr *lockedBuffer, stop func() string) {
		ctx, cancel := context.WithCancel(context.Background())
		var stdout lockedBuffer
		stderr = &lockedBuffer{}
		doneCh := make(chan int, 1)
		go func() {
			doneCh <- serveCommandWithHooks(ctx, []string{"--config", serveDst}, &stdout, stderr, hooks)
		}()

		var stopOnce sync.Once
		var exitCode int
		var timedOut bool
		ensureStopped := func() {
			stopOnce.Do(func() {
				cancel()
				select {
				case exitCode = <-doneCh:
				case <-time.After(10 * time.Second):
					timedOut = true
				}
			})
		}
		t.Cleanup(ensureStopped)

		readyHandle := waitForStderrMatch(t, stderr, regexp.MustCompile(`\[serve\] telegram bot polling ready \(bot=@([A-Za-z0-9_]+), protect_content=true\)`), 5*time.Second)
		if readyHandle != botUsername {
			ensureStopped()
			t.Fatalf("unexpected bot handle %q, want %q", readyHandle, botUsername)
		}
		_ = waitForStderrMatch(t, stderr, regexp.MustCompile(`\[serve\] listening on (127\.0\.0\.1:\d+)`), 5*time.Second)

		stop = func() string {
			ensureStopped()
			if timedOut {
				t.Fatalf("koigo serve timed out during graceful shutdown; stderr:\n%s", stderr.String())
			}
			if exitCode != exitOK {
				t.Fatalf("koigo serve exited with %d, want 0; stderr:\n%s", exitCode, stderr.String())
			}
			return stderr.String()
		}
		return stderr, stop
	}

	// -------- Process 1: Round 1 (/ping 6/0) + Round 2 (/speed 6/54) + User B isolation --------
	_, stop1 := startServe()

	updID := int64(1000)
	msgID := int64(5000)
	nextUpd := func() int64 { updID++; return updID }
	nextMsg := func() int64 { msgID += 2; return msgID }

	// Round 1: Admin `/ping?s=beA,beB × HK` replying to registered YAML document -> 6/0.
	fakeSrv.PushUpdates(tgTestDMReplyDocUpdate(nextUpd(), nextMsg(), tgServeAdminUID, "/ping?s=beA,beB × HK", telegram.Document{
		FileID:   docFileID,
		FileName: "hk5.yaml",
		FileSize: int64(len(m13ServeSyntheticNodesYAML)),
	}))
	snap := tgTestWaitAudit(t, fakeSrv, "round 1 confirm page (6/0)", func(a fakeapi.AuditSnapshot) bool {
		for i := len(a.EditedMessages) - 1; i >= 0; i-- {
			if strings.Contains(a.EditedMessages[i].Params.Text, "预计：6 节点单元 / 0 工作单元") {
				return true
			}
		}
		return false
	})
	r1PanelID := snap.SentMessages[0].MessageID
	var r1ConfirmBtn string
	for i := len(snap.EditedMessages) - 1; i >= 0; i-- {
		if snap.EditedMessages[i].Params.MessageID == r1PanelID && strings.Contains(snap.EditedMessages[i].Params.Text, "预计：6 节点单元 / 0 工作单元") {
			r1ConfirmBtn = tgTestFindButtonData(t, snap.EditedMessages[i].Params.ReplyMarkup, "确认测速")
			break
		}
	}

	// User B tries to click Admin's Confirm button -> rejected!
	fakeSrv.PushUpdates(tgTestCallbackUpdate(nextUpd(), "cb_userb_hijack", tgServeUserBUID, tgServeAdminUID, "private", 0, r1PanelID, r1ConfirmBtn))
	tgTestWaitAudit(t, fakeSrv, "User B hijack rejected", func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls >= 1
	})
	if beA.dials.Load() != 0 || beB.dials.Load() != 0 {
		t.Fatalf("User B click must not trigger backend dials! beA=%d beB=%d", beA.dials.Load(), beB.dials.Load())
	}

	// Admin confirms Round 1!
	fakeSrv.PushUpdates(tgTestCallbackUpdate(nextUpd(), "cb_r1_confirm", tgServeAdminUID, tgServeAdminUID, "private", 0, r1PanelID, r1ConfirmBtn))
	tgTestWaitAudit(t, fakeSrv, "round 1 beA & beB text results", func(a fakeapi.AuditSnapshot) bool {
		var hasA, hasB bool
		for _, m := range a.SentMessages {
			if strings.Contains(m.Params.Text, "KoiGo · beA · 延迟测试") {
				hasA = true
			}
			if strings.Contains(m.Params.Text, "KoiGo · beB · 延迟测试") {
				hasB = true
			}
		}
		return hasA && hasB
	})

	// Round 2: Admin `/speed?s=beA,beB&sort=ras × HK` replying to same YAML document -> 6/54!
	fakeSrv.PushUpdates(tgTestDMReplyDocUpdate(nextUpd(), nextMsg(), tgServeAdminUID, "/speed?s=beA,beB&sort=ras × HK", telegram.Document{
		FileID:   docFileID,
		FileName: "hk5.yaml",
		FileSize: int64(len(m13ServeSyntheticNodesYAML)),
	}))
	snap2 := tgTestWaitAudit(t, fakeSrv, "round 2 confirm page (6/54)", func(a fakeapi.AuditSnapshot) bool {
		for i := len(a.EditedMessages) - 1; i >= 0; i-- {
			if strings.Contains(a.EditedMessages[i].Params.Text, "预计：6 节点单元 / 54 工作单元") {
				return true
			}
		}
		return false
	})
	var r2PanelID int64
	var r2ConfirmBtn string
	for i := len(snap2.EditedMessages) - 1; i >= 0; i-- {
		if strings.Contains(snap2.EditedMessages[i].Params.Text, "预计：6 节点单元 / 54 工作单元") {
			r2PanelID = snap2.EditedMessages[i].Params.MessageID
			r2ConfirmBtn = tgTestFindButtonData(t, snap2.EditedMessages[i].Params.ReplyMarkup, "确认测速")
			break
		}
	}
	fakeSrv.PushUpdates(tgTestCallbackUpdate(nextUpd(), "cb_r2_confirm", tgServeAdminUID, tgServeAdminUID, "private", 0, r2PanelID, r2ConfirmBtn))
	snapAfterR2 := tgTestWaitAudit(t, fakeSrv, "round 2 beA & beB speed results", func(a fakeapi.AuditSnapshot) bool {
		var hasA, hasB bool
		for _, m := range a.SentMessages {
			if strings.Contains(m.Params.Text, "KoiGo · beA · 下载测速") {
				hasA = true
			}
			if strings.Contains(m.Params.Text, "KoiGo · beB · 下载测速") {
				hasB = true
			}
		}
		return hasA && hasB
	})

	// Verify decimal MB/s and proven 1-based original index (#5 HK Direct first under ras sort)!
	var speedTextA string
	for _, m := range snapAfterR2.SentMessages {
		if strings.Contains(m.Params.Text, "KoiGo · beA · 下载测速") {
			speedTextA = m.Params.Text
		}
	}
	if !strings.Contains(speedTextA, "12.50 MB/s") || !strings.Contains(speedTextA, "#5 HK Direct") {
		t.Fatalf("unexpected round 2 beA speed text:\n%s", speedTextA)
	}

	// Verify real wire signatures on both Miaospeed backends (2 dials each, 2 valid signatures each, 0 signature errors)!
	if beA.dials.Load() != 2 || beB.dials.Load() != 2 || beA.sigValidCount.Load() != 2 || beB.sigValidCount.Load() != 2 {
		t.Fatalf("unexpected backend wire counters: beA(dials=%d sig=%d) beB(dials=%d sig=%d)",
			beA.dials.Load(), beA.sigValidCount.Load(), beB.dials.Load(), beB.sigValidCount.Load())
	}
	if len(beA.sigErrors) > 0 || len(beB.sigErrors) > 0 {
		t.Fatalf("wire signature verification errors: beA=%v beB=%v", beA.sigErrors, beB.sigErrors)
	}
	if snapAfterR2.GetFileCalls != 2 || snapAfterR2.FileDownloadCalls != 2 {
		t.Fatalf("expected exactly 2 getFile & 2 downloadFile calls, got getFile=%d dl=%d",
			snapAfterR2.GetFileCalls, snapAfterR2.FileDownloadCalls)
	}

	// Verify SQLite cumulative quota ledger = 12 node units / 54 work units, 0 reserved!
	stderr1 := stop1()

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var taskCount, settledNodes, settledWork, reservedNodes, reservedWork int
	var dailyUsedNodes, dailyUsedWork, dailyResNodes, dailyResWork int
	func() {
		defer func() { _ = rawDB.Close() }()
		if err := rawDB.QueryRow(`SELECT COUNT(*) FROM tasks WHERE status = 'succeeded'`).Scan(&taskCount); err != nil {
			t.Fatal(err)
		}
		if err := rawDB.QueryRow(`
			SELECT
				COALESCE(SUM(CASE WHEN state='used' THEN node_cost ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN state='used' THEN work_cost ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN state='reserved' THEN node_cost ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN state='reserved' THEN work_cost ELSE 0 END), 0)
			FROM quota_units
		`).Scan(&settledNodes, &settledWork, &reservedNodes, &reservedWork); err != nil {
			t.Fatal(err)
		}
		if err := rawDB.QueryRow(`
			SELECT COALESCE(SUM(nodes_used),0), COALESCE(SUM(work_used),0), COALESCE(SUM(nodes_reserved),0), COALESCE(SUM(work_reserved),0)
			FROM quota_daily
		`).Scan(&dailyUsedNodes, &dailyUsedWork, &dailyResNodes, &dailyResWork); err != nil {
			t.Fatal(err)
		}
	}()
	if taskCount != 2 || settledNodes != 12 || settledWork != 54 || reservedNodes != 0 || reservedWork != 0 ||
		dailyUsedNodes != 12 || dailyUsedWork != 54 || dailyResNodes != 0 || dailyResWork != 0 {
		t.Fatalf("SQLite ledger mismatch: tasks=%d units=%d/%d res=%d/%d daily=%d/%d res=%d/%d (want 2, 12/54, 0/0)",
			taskCount, settledNodes, settledWork, reservedNodes, reservedWork, dailyUsedNodes, dailyUsedWork, dailyResNodes, dailyResWork)
	}

	// -------- Process 2: Restart recovery + DM `/status` explicit result view (0 new backend dials!) --------
	_, stop2 := startServe()

	// Clicking old Round 2 confirm button after restart -> directs to /status, 0 new dials!
	ansBefore := fakeSrv.Audit().AnswerCallbackCalls
	fakeSrv.PushUpdates(tgTestCallbackUpdate(nextUpd(), "cb_old_r2_after_restart", tgServeAdminUID, tgServeAdminUID, "private", 0, r2PanelID, r2ConfirmBtn))
	snapOld := tgTestWaitAudit(t, fakeSrv, "old task button redirect to /status", func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls > ansBefore
	})
	if !strings.Contains(snapOld.AnsweredCallbacks[len(snapOld.AnsweredCallbacks)-1].Params.Text, "/status") {
		t.Fatalf("expected /status guidance on old button after restart, got %q",
			snapOld.AnsweredCallbacks[len(snapOld.AnsweredCallbacks)-1].Params.Text)
	}

	// Admin sends DM `/status` -> recovers persisted tasks -> clicks [查看已持久化结果] -> receives results with 0 new dials!
	sentBeforeStatus := fakeSrv.Audit().SendMessageCalls
	fakeSrv.PushUpdates(tgTestDMUpdate(nextUpd(), nextMsg(), tgServeAdminUID, "/status"))
	snapStatus := tgTestWaitAudit(t, fakeSrv, "admin /status panel", func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls > sentBeforeStatus
	})
	statusMsg := snapStatus.SentMessages[len(snapStatus.SentMessages)-1]
	viewBtn := tgTestFindButtonData(t, statusMsg.Params.ReplyMarkup, "查看已持久化结果")

	sentBeforeView := snapStatus.SendMessageCalls
	fakeSrv.PushUpdates(tgTestCallbackUpdate(nextUpd(), "cb_status_view", tgServeAdminUID, tgServeAdminUID, "private", 0, statusMsg.MessageID, viewBtn))
	tgTestWaitAudit(t, fakeSrv, "explicit persisted text result via /status", func(a fakeapi.AuditSnapshot) bool {
		for i := sentBeforeView; i < len(a.SentMessages); i++ {
			if strings.Contains(a.SentMessages[i].Params.Text, "KoiGo · beA") {
				return true
			}
		}
		return false
	})
	if beA.dials.Load() != 2 || beB.dials.Load() != 2 {
		t.Fatalf("/status explicit view MUST NOT re-execute tests! dials beA=%d beB=%d", beA.dials.Load(), beB.dials.Load())
	}

	stderr2 := stop2()

	// -------- Zero-leak & forbidden API audit across logs, DB/WAL, sent messages, callbacks --------
	finalAudit := fakeSrv.Audit()
	tgTestAssertZeroForbidden(t, finalAudit)

	forbiddenSecrets := []string{
		botToken, botSecret, docFilePath, "SYNTH_SECRET_PATH",
		privSecretA, privSecretB, beATok, beBTok, beHiddenTok, hmacSecret, apiDemoTok,
	}
	for _, s := range forbiddenSecrets {
		if strings.Contains(stderr1, s) || strings.Contains(stderr2, s) {
			t.Fatalf("stderr leaked secret %q", s)
		}
		for _, m := range finalAudit.SentMessages {
			if strings.Contains(m.Params.Text, s) {
				t.Fatalf("sent message leaked secret %q: %s", s, m.Params.Text)
			}
		}
		for _, ed := range finalAudit.EditedMessages {
			if strings.Contains(ed.Params.Text, s) {
				t.Fatalf("edited message leaked secret %q: %s", s, ed.Params.Text)
			}
		}
	}
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			continue
		}
		for _, s := range []string{botToken, botSecret, docFilePath, "SYNTH_SECRET_PATH", privSecretA, privSecretB, beATok, beBTok} {
			if bytes.Contains(raw, []byte(s)) {
				t.Fatalf("SQLite file %s leaked plaintext secret %q", filepath.Base(p), s)
			}
		}
	}
}

func TestServeTelegramM13RuntimeAlignmentConflictFailsClosedBeforePolling(t *testing.T) {
	dir := t.TempDir()
	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	const botToken = "900000001:SYNTH_M13_CONFLICT_BOT_SECRET"

	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "synth-m13-conflict-hmac-0123456789")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "synth-m13-conflict-api-tok")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "tok-bea")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "tok-beb")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "tok-beh")
	t.Setenv("KOIGO_TEST_BOT_TOKEN", botToken)
	t.Setenv("KOIGO_TEST_DATA_KEY", dataKey)
	t.Setenv("KOIGO_TEST_INDEX_KEY", indexKey)

	koipySrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-m13-bot.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	serveSrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "serve-telegram-m13.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	koipyDst := filepath.Join(dir, "koipy-m13-bot.synthetic.yaml")
	serveDst := filepath.Join(dir, "serve-telegram-m13.synthetic.yaml")
	if err := os.WriteFile(koipyDst, koipySrc, 0o600); err != nil {
		t.Fatal(err)
	}
	// Inject api_version conflict on beA (koipy declares api_version: 1, serve declares api_version: 2).
	yamlText := string(serveSrc)
	yamlText = strings.Replace(yamlText, "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	yamlText = strings.Replace(yamlText, "telegram:\r\n  enabled: false", "telegram:\r\n  enabled: true", 1)
	yamlText = strings.Replace(yamlText, "    api_version: 1", "    api_version: 2", 1)
	if err := os.WriteFile(serveDst, []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(dir, "private", "m13-trial.db")
	tgTestMigrateM12DB(t, koipyDst, dbPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken: botToken,
		Me:            telegram.User{ID: tgServeTestBotID, IsBot: true, FirstName: "Bot", Username: "koigo_m13_synth_bot"},
		AllowGetFile:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fakeSrv.Close() }()

	var stdout, stderr bytes.Buffer
	code := serveCommandWithHooks(context.Background(), []string{"--config", serveDst}, &stdout, &stderr, serveRuntimeHooks{
		telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
	})
	if code != exitFailed {
		t.Fatalf("expected exitFailed on runtime alignment conflict, got %d; stderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "backend_api_version_conflict") {
		t.Fatalf("expected blocking diagnostic code backend_api_version_conflict on stderr, got:\n%s", stderr.String())
	}
	snap := fakeSrv.Audit()
	if snap.GetMeCalls != 0 || snap.GetUpdatesCalls != 0 {
		t.Fatalf("runtime alignment conflict must fail locally BEFORE Telegram API calls: getMe=%d getUpdates=%d",
			snap.GetMeCalls, snap.GetUpdatesCalls)
	}
	_ = store.CurrentSchemaVersion
}

func TestServeTelegramV034R01NonBlockingAlignmentDiagnosticsVisibleToMaintainer(t *testing.T) {
	// Validates BOTH V034-R01 (sanitized invoker/tls/skipCertVerify mismatch diagnostics visibly
	// logged to maintainer stderr with zero secret leakage) AND V034-R02 (private/ subdir layout
	// with ./m14-trial.db, ./koipy-static.yaml, and ./resources relative to private/serve.yaml).
	rootDir := t.TempDir()
	privDir := filepath.Join(rootDir, "private")
	if err := os.MkdirAll(filepath.Join(privDir, "resources", "fonts"), 0o700); err != nil {
		t.Fatal(err)
	}

	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	const (
		botToken = "900000001:SYNTH_V034_R01_SERVE_BOT_SECRET"
		beATok   = "SYNTH_V034_R01_BEA_TOK"
	)

	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "synth-v034-r01-hmac-0123456789")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "synth-v034-r01-api-tok")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", beATok)
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "synth-v034-r01-beb-tok")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "synth-v034-r01-beh-tok")
	t.Setenv("KOIGO_TEST_BOT_TOKEN", botToken)
	t.Setenv("KOIGO_TEST_DATA_KEY", dataKey)
	t.Setenv("KOIGO_TEST_INDEX_KEY", indexKey)

	koipySrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-m14-bot.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	serveSrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "serve-telegram-m14.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	// Mutate koipy static catalog: beA tls=false, skipCertVerify=true (invoker remains 100001).
	koipyText := string(koipySrc)
	koipyText = strings.Replace(koipyText, "      tls: true", "      tls: false", 1)
	koipyText = strings.Replace(koipyText, "      skipCertVerify: false", "      skipCertVerify: true", 1)
	koipyDst := filepath.Join(privDir, "koipy-static.yaml")
	if err := os.WriteFile(koipyDst, []byte(koipyText), 0o600); err != nil {
		t.Fatal(err)
	}

	// Place serve.yaml inside private/ with relative paths converted per V034-R02,
	// and mutate beA invoker to 100002 while keeping tls=true and insecure_skip_verify=false.
	serveText := string(serveSrc)
	serveText = strings.Replace(serveText, `listen: "127.0.0.1:8787"`, `listen: "127.0.0.1:0"`, 1)
	serveText = strings.ReplaceAll(serveText, `"./private/m14-trial.db"`, `"./m14-trial.db"`)
	serveText = strings.Replace(serveText, `"./koipy-m14-bot.synthetic.yaml"`, `"./koipy-static.yaml"`, 1)
	serveText = strings.Replace(serveText, `"./private/resources"`, `"./resources"`, 1)
	serveText = strings.Replace(serveText, "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	serveText = strings.Replace(serveText, "telegram:\r\n  enabled: false", "telegram:\r\n  enabled: true", 1)
	serveText = strings.Replace(serveText, `poll_timeout: "25s"`, `poll_timeout: "2s"`, 1)
	serveText = strings.Replace(serveText, `    invoker: "100001"`, `    invoker: "100002"`, 1)

	serveDst := filepath.Join(privDir, "serve.yaml")
	if err := os.WriteFile(serveDst, []byte(serveText), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(privDir, "m14-trial.db")
	tgTestMigrateM12DB(t, koipyDst, dbPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken:  botToken,
		Me:             telegram.User{ID: tgServeTestBotID, IsBot: true, FirstName: "Bot", Username: "koigo_v034_r01_bot"},
		BlockWhenEmpty: true,
		AllowGetFile:   true,
		AllowMedia:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fakeSrv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	var stdout lockedBuffer
	stderr := &lockedBuffer{}
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- serveCommandWithHooks(ctx, []string{"--config", serveDst}, &stdout, stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
	}()
	var stopOnce sync.Once
	stopServe := func() int {
		var code int
		stopOnce.Do(func() {
			cancel()
			select {
			case code = <-doneCh:
			case <-time.After(10 * time.Second):
				code = -1
			}
		})
		return code
	}
	t.Cleanup(func() { _ = stopServe() })

	readyHandle := waitForStderrMatch(t, stderr, regexp.MustCompile(`\[serve\] telegram bot polling ready \(bot=@([A-Za-z0-9_]+), protect_content=true\)`), 5*time.Second)
	if readyHandle != "koigo_v034_r01_bot" {
		t.Fatalf("unexpected bot handle %q", readyHandle)
	}
	if code := stopServe(); code != exitOK {
		t.Fatalf("expected graceful exit 0, got %d; stderr:\n%s", code, stderr.String())
	}

	logs := stderr.String()
	for _, wantCode := range []string{
		"backend_invoker_mismatch",
		"backend_tls_mismatch",
		"backend_skip_cert_verify_mismatch",
		"template_local_backend_unmapped",
	} {
		if !strings.Contains(logs, wantCode) {
			t.Fatalf("V034-R01 VIOLATION: maintainer stderr missing diagnostic %q:\n%s", wantCode, logs)
		}
	}
	for _, secret := range []string{"100001", "100002", "bea.example.invalid", botToken, "SYNTH_V034_R01_SERVE_BOT_SECRET", beATok, dataKey, indexKey} {
		if strings.Contains(logs, secret) {
			t.Fatalf("V034-R01 VIOLATION: maintainer stderr leaked sensitive value %q:\n%s", secret, logs)
		}
	}
}

// Suppress unused import check if json is inspected in future assertions.
var _ = json.Valid
