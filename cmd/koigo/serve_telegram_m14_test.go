package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/JJDonald/KoiGo/internal/render/testfont"
	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

const m14ServeAdminUID int64 = 9007199254740993

func m14ServeFindButton(markup *telegram.InlineKeyboardMarkup, prefix string) string {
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

func m14ServeDMCallback(updID int64, cbID string, uid, msgID int64, data string) telegram.Update {
	return telegram.Update{
		UpdateID: updID,
		CallbackQuery: &telegram.CallbackQuery{
			ID:   cbID,
			From: &telegram.User{ID: uid, FirstName: "SynthAdmin"},
			Message: &telegram.Message{
				MessageID: msgID,
				Date:      time.Now().Unix(),
				Chat:      telegram.Chat{ID: uid, Type: "private"},
			},
			Data: data,
		},
	}
}

func TestServeTelegramM14FormalConfigPNGAndRestart(t *testing.T) {
	dir := t.TempDir()

	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	const (
		hmacSecret  = "synth-m14-serve-hmac-secret-0123456789"
		apiDemoTok  = "synth-m14-serve-api-demo-token-001"
		beATok      = "synth-m14-serve-bea-token-001"
		beBTok      = "synth-m14-serve-beb-token-002"
		beHiddenTok = "synth-m14-serve-behidden-token-003"
		botSecret   = "SYNTH_M14_SERVE_BOT_TOKEN_SECRET_9901"
		botToken    = "900000001:" + botSecret
		botUsername = "koigo_m14_synth_bot"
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

	koipySrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-m14-bot.synthetic.yaml"))
	if err != nil {
		t.Fatalf("read koipy-m14-bot.synthetic.yaml: %v", err)
	}
	serveSrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "serve-telegram-m14.synthetic.yaml"))
	if err != nil {
		t.Fatalf("read serve-telegram-m14.synthetic.yaml: %v", err)
	}

	koipyDst := filepath.Join(dir, "koipy-m14-bot.synthetic.yaml")
	serveDst := filepath.Join(dir, "serve-telegram-m14.synthetic.yaml")
	if err := os.WriteFile(koipyDst, koipySrc, 0o600); err != nil {
		t.Fatalf("write koipy copy: %v", err)
	}

	// Provision strictly local CJK synthetic font inside configured telegram.resources_root/fonts/!
	fontsDir := filepath.Join(dir, "private", "resources", "fonts")
	if err := os.MkdirAll(fontsDir, 0o700); err != nil {
		t.Fatalf("mkdir fontsDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fontsDir, "NotoSansSC-Regular.otf"), testfont.BuildSyntheticCJKTTF(), 0o600); err != nil {
		t.Fatalf("write synthetic CJK font: %v", err)
	}

	dbPath := filepath.Join(dir, "private", "m14-trial.db")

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
		t.Fatalf("write serve config: %v", err)
	}

	tgTestMigrateM12DB(t, koipyDst, dbPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken: botToken,
		Me: telegram.User{
			ID:        tgServeTestBotID,
			IsBot:     true,
			FirstName: "KoiGo M14 Synth Bot",
			Username:  botUsername,
		},
		BlockWhenEmpty:        true,
		AutoDetectNotModified: true,
		StrictOffsetMode:      true,
		AllowGetFile:          true,
		AllowMedia:            true,
	})
	if err != nil {
		t.Fatalf("fakeapi.NewServer: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	const docFileID = "doc_m14_serve_hk5"
	fakeSrv.RegisterFile(fakeapi.RegisteredFile{
		FileID:           docFileID,
		FileUniqueID:     "uniq_" + docFileID,
		FilePath:         "documents/SYNTH_M14_SECRET_PATH_hk5.yaml",
		Content:          []byte(m13ServeSyntheticNodesYAML),
		ReportedFileSize: int64(len(m13ServeSyntheticNodesYAML)),
	})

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
		return stderr, func() string {
			ensureStopped()
			if timedOut {
				t.Fatalf("koigo serve M14 did not shut down within 10s; stderr=%s", stderr.String())
			}
			if exitCode != exitOK {
				t.Fatalf("koigo serve M14 exited %d, want 0; stderr=%s", exitCode, stderr.String())
			}
			return stderr.String()
		}
	}

	var updSeq int64 = 100
	var msgSeq int64 = 500
	nextUpd := func() int64 { updSeq++; return updSeq }
	nextMsg := func() int64 { msgSeq++; return msgSeq }

	runTaskAndConfirm := func(cmd string, wantUploads int) {
		t.Helper()
		a0 := fakeSrv.Audit()
		minEdit := len(a0.EditedMessages)
		minSent := len(a0.SentMessages)

		fakeSrv.PushUpdates(tgTestDMReplyDocUpdate(nextUpd(), nextMsg(), m14ServeAdminUID, cmd, telegram.Document{
			FileID:   docFileID,
			FileName: "nodes.yaml",
			FileSize: int64(len(m13ServeSyntheticNodesYAML)),
		}))

		wCtx, wCancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer wCancel()
		var panelID int64
		var confData string
		_, err := fakeSrv.WaitForAudit(wCtx, func(a fakeapi.AuditSnapshot) bool {
			for i := len(a.EditedMessages) - 1; i >= minEdit; i-- {
				if d := m14ServeFindButton(a.EditedMessages[i].Params.ReplyMarkup, "确认测速"); d != "" {
					panelID = a.EditedMessages[i].Params.MessageID
					confData = d
					return true
				}
			}
			for i := len(a.SentMessages) - 1; i >= minSent; i-- {
				if d := m14ServeFindButton(a.SentMessages[i].Params.ReplyMarkup, "确认测速"); d != "" {
					panelID = a.SentMessages[i].MessageID
					confData = d
					return true
				}
			}
			return false
		})
		if err != nil {
			t.Fatalf("wait confirm panel for %s: %v", cmd, err)
		}

		fakeSrv.PushUpdates(m14ServeDMCallback(nextUpd(), fmt.Sprintf("cb_m14_%d", updSeq), m14ServeAdminUID, panelID, confData))

		uCtx, uCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer uCancel()
		if _, err := fakeSrv.WaitForAudit(uCtx, func(a fakeapi.AuditSnapshot) bool {
			return len(a.UploadedMedia) >= wantUploads
		}); err != nil {
			t.Fatalf("wait %d PNG uploads for %s: %v (got=%d)", wantUploads, cmd, err, len(fakeSrv.Audit().UploadedMedia))
		}
	}

	_, stop1 := startServe()
	bootCtx, bootCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer bootCancel()
	if _, err := fakeSrv.WaitForAudit(bootCtx, func(a fakeapi.AuditSnapshot) bool {
		return a.GetUpdatesCalls >= 1
	}); err != nil {
		t.Fatalf("wait serve boot: %v", err)
	}

	// 1. Latency task: /ping?s=beA,beB&sort=rtt&include=HK (5 -> 3 nodes, 6/0, 2 latency PNGs)
	runTaskAndConfirm("/ping?s=beA,beB&sort=rtt&include=HK", 2)
	// 2. Download task: /speed?s=beA,beB&sort=ras&include=HK (5 -> 3 nodes, 6/54, 2 download PNGs)
	runTaskAndConfirm("/speed?s=beA,beB&sort=ras&include=HK", 4)

	stderr1 := stop1()

	// Verify all 4 uploaded PNGs are real, decodable, protected, have safe filenames, and leak ZERO secrets/text chunks!
	audit1 := fakeSrv.Audit()
	if audit1.ForbiddenCalls != 0 || audit1.UnauthorizedCalls != 0 {
		t.Fatalf("unexpected forbidden=%d unauth=%d", audit1.ForbiddenCalls, audit1.UnauthorizedCalls)
	}
	if beA.sigValidCount.Load() != 2 || beB.sigValidCount.Load() != 2 {
		t.Fatalf("expected 2 valid signed requests per backend, got beA=%d beB=%d", beA.sigValidCount.Load(), beB.sigValidCount.Load())
	}
	secrets := []string{botSecret, hmacSecret, beATok, beBTok, dataKey, indexKey, "SYNTH_M14_SECRET_PATH", dir}
	for i, u := range audit1.UploadedMedia {
		if !u.ValidPNG || !u.ProtectContent || u.Width <= 0 || u.Height <= 0 {
			t.Fatalf("uploaded media[%d] invalid: %+v", i, u)
		}
		if _, err := png.Decode(bytes.NewReader(u.PNG)); err != nil {
			t.Fatalf("png.Decode media[%d]: %v", i, err)
		}
		// Zero ancillary PNG text chunks!
		off := 8
		for off+12 <= len(u.PNG) {
			cLen := int(binary.BigEndian.Uint32(u.PNG[off : off+4]))
			cType := string(u.PNG[off+4 : off+8])
			if cType == "tEXt" || cType == "zTXt" || cType == "iTXt" {
				t.Fatalf("media[%d] contained forbidden PNG chunk %q", i, cType)
			}
			off += 12 + cLen
			if cType == "IEND" {
				break
			}
		}
		for _, sec := range secrets {
			if bytes.Contains(u.PNG, []byte(sec)) || strings.Contains(u.Caption, sec) {
				t.Fatalf("media[%d] leaked secret %q", i, sec)
			}
		}
	}
	for _, sec := range []string{botSecret, hmacSecret, beATok, beBTok, dataKey, indexKey} {
		if strings.Contains(stderr1, sec) {
			t.Fatalf("stderr leaked secret %q", sec)
		}
	}

	// Verify SQLite quota reconciliation: 12 nodes used, 54 work used, 0/0 reserved!
	sqlDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = sqlDB.Close() }()
	var nodesUsed, workUsed, nodesRes, workRes int
	if err := sqlDB.QueryRow(`SELECT COALESCE(SUM(nodes_used),0), COALESCE(SUM(work_used),0), COALESCE(SUM(nodes_reserved),0), COALESCE(SUM(work_reserved),0) FROM quota_daily`).Scan(&nodesUsed, &workUsed, &nodesRes, &workRes); err != nil {
		t.Fatalf("query quota_daily: %v", err)
	}
	if nodesUsed != 12 || workUsed != 54 || nodesRes != 0 || workRes != 0 {
		t.Fatalf("quota_daily = used %d/%d reserved %d/%d, want 12/54 and 0/0", nodesUsed, workUsed, nodesRes, workRes)
	}

	// 3. Restart koigo serve & verify /status re-view delivers PNGs purely from SQLite with 0 new dials!
	dialsA := beA.dials.Load()
	dialsB := beB.dials.Load()
	_, stop2 := startServe()
	boot2Ctx, boot2Cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer boot2Cancel()
	if _, err := fakeSrv.WaitForAudit(boot2Ctx, func(a fakeapi.AuditSnapshot) bool {
		return a.GetUpdatesCalls > audit1.GetUpdatesCalls
	}); err != nil {
		t.Fatalf("wait serve restart boot: %v", err)
	}

	sentBefore := len(fakeSrv.Audit().SentMessages)
	fakeSrv.PushUpdates(tgTestDMUpdate(nextUpd(), nextMsg(), m14ServeAdminUID, "/status"))

	stCtx, stCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer stCancel()
	var stMsgID int64
	var viewData string
	if _, err := fakeSrv.WaitForAudit(stCtx, func(a fakeapi.AuditSnapshot) bool {
		for i := len(a.SentMessages) - 1; i >= sentBefore; i-- {
			if d := m14ServeFindButton(a.SentMessages[i].Params.ReplyMarkup, "#1 查看已持久化结果"); d != "" {
				stMsgID = a.SentMessages[i].MessageID
				viewData = d
				return true
			}
		}
		return false
	}); err != nil {
		t.Fatalf("wait /status after restart: %v", err)
	}

	fakeSrv.PushUpdates(m14ServeDMCallback(nextUpd(), "cb_m14_serve_review", m14ServeAdminUID, stMsgID, viewData))
	revCtx, revCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer revCancel()
	if _, err := fakeSrv.WaitForAudit(revCtx, func(a fakeapi.AuditSnapshot) bool {
		return len(a.UploadedMedia) >= 6
	}); err != nil {
		t.Fatalf("wait 2 re-view PNG uploads after restart: %v", err)
	}
	_ = stop2()

	if beA.dials.Load() != dialsA || beB.dials.Load() != dialsB {
		t.Fatalf("restart /status re-view dialed backends! beA %d->%d beB %d->%d", dialsA, beA.dials.Load(), dialsB, beB.dials.Load())
	}
}
