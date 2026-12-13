package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
	_ "modernc.org/sqlite"
)

const (
	tgServeTestBotID       int64  = 900000001
	tgServeTestBotUsername string = "koigo_m12_synth_bot"

	// Lossless >2^53 synthetic UIDs matching examples/koipy-m12-bot.synthetic.yaml.
	tgServeAdminUID int64 = 9007199254740993
	tgServeUserBUID int64 = 9007199254740995
	tgServeGuestUID int64 = 9007199254740997
	tgServeGroupID  int64 = -100900719925474
)

func tgTestUTF16Len(s string) int {
	n := 0
	for _, r := range s {
		n += len(utf16.Encode([]rune{r}))
	}
	return n
}

func tgTestDMUpdate(updateID, msgID, uid int64, text string) telegram.Update {
	var entities []telegram.MessageEntity
	if strings.HasPrefix(text, "/") {
		end := strings.IndexAny(text, " \t\n?")
		if end < 0 {
			end = len(text)
		}
		entities = []telegram.MessageEntity{{
			Type:   "bot_command",
			Offset: 0,
			Length: tgTestUTF16Len(text[:end]),
		}}
	}
	return telegram.Update{
		UpdateID: updateID,
		Message: &telegram.Message{
			MessageID: msgID,
			From:      &telegram.User{ID: uid, IsBot: false, FirstName: "SynthUser"},
			Date:      1734000000 + updateID,
			Chat:      telegram.Chat{ID: uid, Type: "private"},
			Text:      text,
			Entities:  entities,
		},
	}
}

func tgTestGroupUpdate(updateID, msgID, chatID, threadID, uid int64, text string) telegram.Update {
	var entities []telegram.MessageEntity
	if strings.HasPrefix(text, "/") {
		end := strings.IndexAny(text, " \t\n?")
		if end < 0 {
			end = len(text)
		}
		entities = []telegram.MessageEntity{{
			Type:   "bot_command",
			Offset: 0,
			Length: tgTestUTF16Len(text[:end]),
		}}
	}
	return telegram.Update{
		UpdateID: updateID,
		Message: &telegram.Message{
			MessageID:       msgID,
			MessageThreadID: threadID,
			IsTopicMessage:  threadID > 0,
			From:            &telegram.User{ID: uid, IsBot: false, FirstName: "GroupUser"},
			Date:            1734000000 + updateID,
			Chat:            telegram.Chat{ID: chatID, Type: "supergroup", IsForum: threadID > 0},
			Text:            text,
			Entities:        entities,
		},
	}
}

func tgTestCallbackUpdate(
	updateID int64,
	cbID string,
	clickerUID, chatID int64,
	chatType string,
	threadID, panelMsgID int64,
	data string,
) telegram.Update {
	return telegram.Update{
		UpdateID: updateID,
		CallbackQuery: &telegram.CallbackQuery{
			ID:   cbID,
			From: &telegram.User{ID: clickerUID, IsBot: false, FirstName: "Clicker"},
			Message: &telegram.Message{
				MessageID:       panelMsgID,
				MessageThreadID: threadID,
				IsTopicMessage:  threadID > 0,
				From:            &telegram.User{ID: tgServeTestBotID, IsBot: true, FirstName: "Bot", Username: tgServeTestBotUsername},
				Date:            1734000000,
				Chat:            telegram.Chat{ID: chatID, Type: chatType, IsForum: threadID > 0},
				Text:            "panel",
			},
			Data: data,
		},
	}
}

func tgTestFindButtonData(t *testing.T, markup *telegram.InlineKeyboardMarkup, labelSubstr string) string {
	t.Helper()
	if markup == nil {
		t.Fatalf("expected non-nil InlineKeyboardMarkup while searching for %q", labelSubstr)
	}
	for _, row := range markup.InlineKeyboard {
		for _, btn := range row {
			if strings.Contains(btn.Text, labelSubstr) {
				return btn.CallbackData
			}
		}
	}
	t.Fatalf("button containing %q not found in markup: %+v", labelSubstr, markup)
	return ""
}

func tgTestWaitAudit(t *testing.T, srv *fakeapi.Server, desc string, pred func(fakeapi.AuditSnapshot) bool) fakeapi.AuditSnapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := srv.WaitForAudit(ctx, pred)
	if err != nil {
		t.Fatalf("timed out waiting for %s (sent=%d, edited=%d, answered=%d, getUpdates=%d): %v",
			desc, snap.SendMessageCalls, snap.EditMessageTextCalls, snap.AnswerCallbackCalls, snap.GetUpdatesCalls, err)
	}
	return snap
}

func tgTestAssertZeroForbidden(t *testing.T, snap fakeapi.AuditSnapshot) {
	t.Helper()
	if snap.ForbiddenCalls != 0 {
		t.Fatalf("expected 0 forbidden Bot API calls (deleteWebhook/setMyCommands/getFile/etc.), got %d: %v",
			snap.ForbiddenCalls, snap.ForbiddenMethods)
	}
	if snap.NegativeOffsetCalls != 0 {
		t.Fatalf("expected 0 negative getUpdates offset calls, got %d", snap.NegativeOffsetCalls)
	}
	if snap.MaxCallbackDataBytes > telegram.MaxCallbackDataBytes {
		t.Fatalf("callback_data exceeded %d bytes: max=%d", telegram.MaxCallbackDataBytes, snap.MaxCallbackDataBytes)
	}
}

func tgTestClientFactory(fakeBaseURL string) func(config.ResolvedTelegramConfig) (telegram.BotAPI, error) {
	return func(cfg config.ResolvedTelegramConfig) (telegram.BotAPI, error) {
		return telegram.NewHTTPClient(telegram.ClientOptions{
			Token:          cfg.Token,
			BaseURL:        fakeBaseURL,
			HTTPProxy:      cfg.HTTPProxy,
			RequestTimeout: 5 * time.Second,
		})
	}
}

func tgTestMigrateM12DB(t *testing.T, koipyPath, dbPath, dataKeyEnv, indexKeyEnv string) {
	t.Helper()
	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  koipyPath,
		TargetPath:  dbPath,
		KeyEnv:      dataKeyEnv,
		IndexKeyEnv: indexKeyEnv,
	})
	if planCode != migrate.ExitOK || planRep.PlanID == "" {
		t.Fatalf("migrate.Plan failed (code=%d status=%s findings=%+v)", planCode, planRep.Status, planRep.Findings)
	}
	applyRep, applyCode := migrate.Apply(context.Background(), migrate.ApplyOptions{
		ConfigPath:   koipyPath,
		TargetPath:   dbPath,
		KeyEnv:       dataKeyEnv,
		IndexKeyEnv:  indexKeyEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != migrate.ExitOK || applyRep.Status != migrate.ApplyStatusApplied {
		t.Fatalf("migrate.Apply failed (code=%d status=%s findings=%+v)", applyCode, applyRep.Status, applyRep.Findings)
	}
}

func tgTestHTTPGet(t *testing.T, url, bearer string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("NewRequest GET %s: %v", url, err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func tgTestCountSQLiteTasks(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", dbPath, err)
	}
	defer func() { _ = db.Close() }()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM tasks`).Scan(&count); err != nil {
		t.Fatalf("SELECT COUNT(*) FROM tasks: %v", err)
	}
	return count
}

func tgTestCopyExamplesAndBuildServeConfig(
	t *testing.T,
	dir string,
	dbRelPath string,
	enableTelegram bool,
	dataKeyEnv string,
	indexKeyEnv string,
	tokenEnv string,
) (koipyDst, serveDst, dbPath string) {
	t.Helper()
	koipySrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-m12-bot.synthetic.yaml"))
	if err != nil {
		t.Fatalf("read examples/koipy-m12-bot.synthetic.yaml: %v", err)
	}
	serveSrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "serve-telegram-m12.synthetic.yaml"))
	if err != nil {
		t.Fatalf("read examples/serve-telegram-m12.synthetic.yaml: %v", err)
	}

	koipyDst = filepath.Join(dir, "koipy-m12-bot.synthetic.yaml")
	serveDst = filepath.Join(dir, "serve-telegram-m12.synthetic.yaml")
	if err := os.WriteFile(koipyDst, koipySrc, 0o600); err != nil {
		t.Fatalf("write koipy copy: %v", err)
	}

	yamlText := string(serveSrc)
	yamlText = strings.Replace(yamlText, `listen: "127.0.0.1:8787"`, `listen: "127.0.0.1:0"`, 1)
	yamlText = strings.ReplaceAll(yamlText, `"./private/m12-trial.db"`, fmt.Sprintf("%q", dbRelPath))
	if enableTelegram {
		yamlText = strings.Replace(yamlText, "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
		yamlText = strings.Replace(yamlText, "telegram:\r\n  enabled: false", "telegram:\r\n  enabled: true", 1)
	}
	yamlText = strings.Replace(yamlText, `poll_timeout: "25s"`, `poll_timeout: "2s"`, 1)
	if dataKeyEnv != "" && dataKeyEnv != "KOIGO_TEST_DATA_KEY" {
		yamlText = strings.Replace(yamlText, `data_key_env: "KOIGO_TEST_DATA_KEY"`, fmt.Sprintf("data_key_env: %q", dataKeyEnv), 1)
	}
	if indexKeyEnv != "" && indexKeyEnv != "KOIGO_TEST_INDEX_KEY" {
		yamlText = strings.Replace(yamlText, `index_key_env: "KOIGO_TEST_INDEX_KEY"`, fmt.Sprintf("index_key_env: %q", indexKeyEnv), 1)
	}
	if tokenEnv != "" && tokenEnv != "KOIGO_TEST_BOT_TOKEN" {
		yamlText = strings.Replace(yamlText, `token_env: "KOIGO_TEST_BOT_TOKEN"`, fmt.Sprintf("token_env: %q", tokenEnv), 1)
	}

	if err := os.WriteFile(serveDst, []byte(yamlText), 0o600); err != nil {
		t.Fatalf("write serve config copy: %v", err)
	}
	dbPath = filepath.Join(dir, filepath.FromSlash(dbRelPath))
	return koipyDst, serveDst, dbPath
}

// ---------------------------------------------------------------------------
// Test 1 (A15 Default-Off Isolation)
// ---------------------------------------------------------------------------

func TestServeTelegramDefaultOffIsolation(t *testing.T) {
	t.Setenv("TEST_A15_OFF_HMAC", "synth-a15-default-off-hmac-0123456789")
	t.Setenv("TEST_A15_OFF_API_TOK", "synth-a15-default-off-api-token-001")
	t.Setenv("TEST_A15_OFF_BE_TOK", "synth-a15-default-off-be-token-001")

	cases := []struct {
		name          string
		telegramBlock string
	}{
		{
			name:          "without_telegram_section",
			telegramBlock: "",
		},
		{
			name: "explicit_telegram_disabled_with_unset_envs_and_missing_catalog",
			telegramBlock: `
telegram:
  enabled: false
  token_env: "UNSET_TELEGRAM_BOT_TOKEN_MUST_NOT_BE_REQUIRED"
  expected_bot_id: "900000001"
  catalog_path: "./does-not-exist-koipy.yaml"
  data_key_env: "UNSET_TELEGRAM_DATA_KEY_MUST_NOT_BE_REQUIRED"
  index_key_env: "UNSET_TELEGRAM_INDEX_KEY_MUST_NOT_BE_REQUIRED"
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "private", "plain-v02.db")
			cfgPath := filepath.Join(dir, "serve.yaml")

			cfgYAML := fmt.Sprintf(`listen: "127.0.0.1:0"
db_path: %q
hmac_secret_env: TEST_A15_OFF_HMAC
principals:
  - id: alice
    name: Alice
    role: user
    token_env: TEST_A15_OFF_API_TOK
    allowed_backends: ["east"]
    allowed_modes: ["ping"]
backends:
  - id: east
    name: East
    api_version: 1
    invoker: "100001"
    address: "127.0.0.1:19999"
    tls: false
    token_env: TEST_A15_OFF_BE_TOK
%s`, dbPath, tc.telegramBlock)
			if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			factoryCalled := false
			hooks := serveRuntimeHooks{
				telegramClientFactory: func(config.ResolvedTelegramConfig) (telegram.BotAPI, error) {
					factoryCalled = true
					return nil, fmt.Errorf("unexpected telegram client init when disabled")
				},
			}

			ctx, cancel := context.WithCancel(context.Background())
			var stdout, stderr lockedBuffer
			doneCh := make(chan int, 1)
			go func() {
				doneCh <- serveCommandWithHooks(ctx, []string{"--config", cfgPath}, &stdout, &stderr, hooks)
			}()

			mainAddr := waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] listening on (127\.0\.0\.1:\d+)`), 5*time.Second)

			if factoryCalled {
				cancel()
				<-doneCh
				t.Fatal("telegramClientFactory must NEVER be invoked when telegram is disabled")
			}
			stderrText := stderr.String()
			if strings.Contains(strings.ToLower(stderrText), "telegram") {
				cancel()
				<-doneCh
				t.Fatalf("default-off serve must emit zero telegram startup logs; stderr:\n%s", stderrText)
			}
			if strings.Contains(stderrText, "management listening") {
				cancel()
				<-doneCh
				t.Fatalf("default-off serve must not open management listener; stderr:\n%s", stderrText)
			}

			status, body := tgTestHTTPGet(t, "http://"+mainAddr+"/v1/backends", "synth-a15-default-off-api-token-001")
			if status != http.StatusOK || !strings.Contains(string(body), `"east"`) {
				cancel()
				<-doneCh
				t.Fatalf("GET /v1/backends expected 200 containing east, got status=%d body=%s", status, string(body))
			}

			cancel()
			if code := <-doneCh; code != exitOK {
				t.Fatalf("serveCommandWithHooks exit=%d, want 0; stderr:\n%s", code, stderr.String())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Test 2 (A15 Startup Preflight Failure Matrix through real serveCommandWithHooks)
// ---------------------------------------------------------------------------

func TestServeTelegramStartupPreflightFailureMatrix(t *testing.T) {
	dir := t.TempDir()

	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	wrongDataKey := randBase64Key32(t)

	const (
		hmacSecret    = "synth-a15-matrix-hmac-secret-0123456789"
		apiDemoTok    = "synth-a15-matrix-api-demo-token-001"
		beATok        = "synth-a15-matrix-bea-token-001"
		beBTok        = "synth-a15-matrix-beb-token-002"
		beHiddenTok   = "synth-a15-matrix-behidden-token-003"
		goodBotSecret = "SYNTH_A15_GOOD_BOT_SECRET_7701"
		badBotSecret  = "SYNTH_A15_BAD_BOT_SECRET_7702"
		goodBotToken  = "900000001:" + goodBotSecret
		wrongBotToken = "900000001:" + badBotSecret
	)

	t.Setenv("KOIGO_SERVE_HMAC_SECRET", hmacSecret)
	t.Setenv("KOIGO_API_DEMO_TOKEN", apiDemoTok)
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", beATok)
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", beBTok)
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", beHiddenTok)
	t.Setenv("KOIGO_TEST_BOT_TOKEN", goodBotToken)
	t.Setenv("KOIGO_TEST_WRONG_BOT_TOKEN", wrongBotToken)
	t.Setenv("KOIGO_TEST_DATA_KEY", dataKey)
	t.Setenv("KOIGO_TEST_INDEX_KEY", indexKey)
	t.Setenv("KOIGO_TEST_WRONG_DATA_KEY", wrongDataKey)

	koipyDst, goodServeCfg, initDBPath := tgTestCopyExamplesAndBuildServeConfig(
		t, dir, "./private/m12-init.db", true, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY", "KOIGO_TEST_BOT_TOKEN",
	)
	tgTestMigrateM12DB(t, koipyDst, initDBPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	// Prepare an uninitialized plain v0.2 DB (no M06 db_metadata key checks).
	uninitDir := t.TempDir()
	_, uninitServeCfg, uninitDBPath := tgTestCopyExamplesAndBuildServeConfig(
		t, uninitDir, "./private/plain-uninit.db", true, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY", "KOIGO_TEST_BOT_TOKEN",
	)
	stPlain, err := store.Open(context.Background(), uninitDBPath)
	if err != nil {
		t.Fatalf("open plain db: %v", err)
	}
	if err := stPlain.Close(); err != nil {
		t.Fatalf("close plain db: %v", err)
	}

	// Prepare configs for wrong DB key, wrong bot token (401), and missing DB.
	wrongKeyDir := t.TempDir()
	_, wrongKeyServeCfg, wrongKeyDBPath := tgTestCopyExamplesAndBuildServeConfig(
		t, wrongKeyDir, "./private/m12-wrongkey.db", true, "KOIGO_TEST_WRONG_DATA_KEY", "KOIGO_TEST_INDEX_KEY", "KOIGO_TEST_BOT_TOKEN",
	)
	tgTestMigrateM12DB(t, filepath.Join(wrongKeyDir, "koipy-m12-bot.synthetic.yaml"), wrongKeyDBPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	unauthDir := t.TempDir()
	_, unauthServeCfg, unauthDBPath := tgTestCopyExamplesAndBuildServeConfig(
		t, unauthDir, "./private/m12-unauth.db", true, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY", "KOIGO_TEST_WRONG_BOT_TOKEN",
	)
	tgTestMigrateM12DB(t, filepath.Join(unauthDir, "koipy-m12-bot.synthetic.yaml"), unauthDBPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	missingDir := t.TempDir()
	_, missingServeCfg, missingDBPath := tgTestCopyExamplesAndBuildServeConfig(
		t, missingDir, "./private/must-not-exist.db", true, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY", "KOIGO_TEST_BOT_TOKEN",
	)

	secretMarkers := []string{
		goodBotToken, goodBotSecret, wrongBotToken, badBotSecret,
		dataKey, indexKey, wrongDataKey, hmacSecret, apiDemoTok,
	}

	assertNoSecretOrReadyLeak := func(t *testing.T, stderrText string) {
		t.Helper()
		if strings.Contains(stderrText, "telegram bot polling ready") {
			t.Fatalf("failed preflight MUST NEVER claim bot ready; stderr:\n%s", stderrText)
		}
		if strings.Contains(stderrText, "[serve] listening on") {
			t.Fatalf("failed preflight MUST NOT claim HTTP server listening; stderr:\n%s", stderrText)
		}
		for _, sec := range secretMarkers {
			if strings.Contains(stderrText, sec) {
				t.Fatalf("SECRET LEAK: %q appeared in stderr:\n%s", sec, stderrText)
			}
		}
	}

	t.Run("wrong_expected_bot_id", func(t *testing.T) {
		fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
			ExpectedToken: goodBotToken,
			Me: telegram.User{
				ID:        tgServeTestBotID + 99,
				IsBot:     true,
				FirstName: "Wrong Bot",
				Username:  "wrong_synth_bot",
			},
			BlockWhenEmpty: true,
		})
		if err != nil {
			t.Fatalf("fakeapi.NewServer: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		var stdout, stderr bytes.Buffer
		code := serveCommandWithHooks(context.Background(), []string{"--config", goodServeCfg}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
		if code != exitFailed {
			t.Fatalf("expected exitFailed, got %d; stderr:\n%s", code, stderr.String())
		}
		assertNoSecretOrReadyLeak(t, stderr.String())
		snap := fakeSrv.Audit()
		tgTestAssertZeroForbidden(t, snap)
		if snap.GetMeCalls != 1 || snap.GetWebhookInfoCalls != 0 || snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected getMe=1 getWebhookInfo=0 getUpdates=0, got %d/%d/%d",
				snap.GetMeCalls, snap.GetWebhookInfoCalls, snap.GetUpdatesCalls)
		}
	})

	t.Run("is_bot_false", func(t *testing.T) {
		fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
			ExpectedToken: goodBotToken,
			Me: telegram.User{
				ID:        tgServeTestBotID,
				IsBot:     false,
				FirstName: "Human Account",
				Username:  tgServeTestBotUsername,
			},
			BlockWhenEmpty: true,
		})
		if err != nil {
			t.Fatalf("fakeapi.NewServer: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		var stdout, stderr bytes.Buffer
		code := serveCommandWithHooks(context.Background(), []string{"--config", goodServeCfg}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
		if code != exitFailed {
			t.Fatalf("expected exitFailed, got %d; stderr:\n%s", code, stderr.String())
		}
		assertNoSecretOrReadyLeak(t, stderr.String())
		snap := fakeSrv.Audit()
		tgTestAssertZeroForbidden(t, snap)
		if snap.GetMeCalls != 1 || snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected getMe=1 getUpdates=0, got %d/%d", snap.GetMeCalls, snap.GetUpdatesCalls)
		}
	})

	t.Run("active_webhook_zero_deleteWebhook", func(t *testing.T) {
		fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
			ExpectedToken: goodBotToken,
			Me: telegram.User{
				ID:        tgServeTestBotID,
				IsBot:     true,
				FirstName: "Synth Bot",
				Username:  tgServeTestBotUsername,
			},
			Webhook: telegram.WebhookInfo{
				URL:                "https://prod-bot.example.invalid/webhook",
				PendingUpdateCount: 7,
			},
			BlockWhenEmpty: true,
		})
		if err != nil {
			t.Fatalf("fakeapi.NewServer: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		var stdout, stderr bytes.Buffer
		code := serveCommandWithHooks(context.Background(), []string{"--config", goodServeCfg}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
		if code != exitFailed {
			t.Fatalf("expected exitFailed, got %d; stderr:\n%s", code, stderr.String())
		}
		assertNoSecretOrReadyLeak(t, stderr.String())
		snap := fakeSrv.Audit()
		tgTestAssertZeroForbidden(t, snap)
		if snap.GetMeCalls != 1 || snap.GetWebhookInfoCalls != 1 || snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected getMe=1 getWebhookInfo=1 getUpdates=0, got %d/%d/%d",
				snap.GetMeCalls, snap.GetWebhookInfoCalls, snap.GetUpdatesCalls)
		}
	})

	t.Run("unauthorized_401_zero_retry_no_token_leak", func(t *testing.T) {
		fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
			ExpectedToken: goodBotToken,
			Me: telegram.User{
				ID:        tgServeTestBotID,
				IsBot:     true,
				FirstName: "Synth Bot",
				Username:  tgServeTestBotUsername,
			},
			BlockWhenEmpty: true,
		})
		if err != nil {
			t.Fatalf("fakeapi.NewServer: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		var stdout, stderr bytes.Buffer
		code := serveCommandWithHooks(context.Background(), []string{"--config", unauthServeCfg}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
		if code != exitFailed {
			t.Fatalf("expected exitFailed, got %d; stderr:\n%s", code, stderr.String())
		}
		assertNoSecretOrReadyLeak(t, stderr.String())
		snap := fakeSrv.Audit()
		tgTestAssertZeroForbidden(t, snap)
		if snap.UnauthorizedCalls != 1 || snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected strictly 1 unauthorized call (zero auth retry loop) and 0 getUpdates, got unauth=%d getUpdates=%d",
				snap.UnauthorizedCalls, snap.GetUpdatesCalls)
		}
	})

	t.Run("conflict_409_zero_takeover", func(t *testing.T) {
		fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
			ExpectedToken: goodBotToken,
			Me: telegram.User{
				ID:        tgServeTestBotID,
				IsBot:     true,
				FirstName: "Synth Bot",
				Username:  tgServeTestBotUsername,
			},
			BlockWhenEmpty: true,
		})
		if err != nil {
			t.Fatalf("fakeapi.NewServer: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.EnqueueGetMeFault(fakeapi.FaultConflict(""))

		var stdout, stderr bytes.Buffer
		code := serveCommandWithHooks(context.Background(), []string{"--config", goodServeCfg}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
		if code != exitFailed {
			t.Fatalf("expected exitFailed, got %d; stderr:\n%s", code, stderr.String())
		}
		assertNoSecretOrReadyLeak(t, stderr.String())
		snap := fakeSrv.Audit()
		tgTestAssertZeroForbidden(t, snap)
		if snap.GetMeCalls != 1 || snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected getMe=1 and getUpdates=0 on 409 conflict, got %d/%d",
				snap.GetMeCalls, snap.GetUpdatesCalls)
		}
	})

	t.Run("wrong_db_encryption_keys_before_http_or_polling", func(t *testing.T) {
		fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
			ExpectedToken: goodBotToken,
			Me: telegram.User{
				ID:        tgServeTestBotID,
				IsBot:     true,
				FirstName: "Synth Bot",
				Username:  tgServeTestBotUsername,
			},
			BlockWhenEmpty: true,
		})
		if err != nil {
			t.Fatalf("fakeapi.NewServer: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		var stdout, stderr bytes.Buffer
		code := serveCommandWithHooks(context.Background(), []string{"--config", wrongKeyServeCfg}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
		if code != exitFailed {
			t.Fatalf("expected exitFailed, got %d; stderr:\n%s", code, stderr.String())
		}
		assertNoSecretOrReadyLeak(t, stderr.String())
		snap := fakeSrv.Audit()
		if snap.GetMeCalls != 0 || snap.GetWebhookInfoCalls != 0 || snap.GetUpdatesCalls != 0 || snap.ForbiddenCalls != 0 {
			t.Fatalf("wrong DB keys must fail locally before any Telegram API call; got getMe=%d wh=%d upd=%d forb=%d",
				snap.GetMeCalls, snap.GetWebhookInfoCalls, snap.GetUpdatesCalls, snap.ForbiddenCalls)
		}
	})

	t.Run("uninitialized_db_before_http_or_polling", func(t *testing.T) {
		fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
			ExpectedToken: goodBotToken,
			Me: telegram.User{
				ID:        tgServeTestBotID,
				IsBot:     true,
				FirstName: "Synth Bot",
				Username:  tgServeTestBotUsername,
			},
			BlockWhenEmpty: true,
		})
		if err != nil {
			t.Fatalf("fakeapi.NewServer: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		var stdout, stderr bytes.Buffer
		code := serveCommandWithHooks(context.Background(), []string{"--config", uninitServeCfg}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
		if code != exitFailed {
			t.Fatalf("expected exitFailed, got %d; stderr:\n%s", code, stderr.String())
		}
		assertNoSecretOrReadyLeak(t, stderr.String())
		snap := fakeSrv.Audit()
		if snap.GetMeCalls != 0 || snap.GetUpdatesCalls != 0 || snap.ForbiddenCalls != 0 {
			t.Fatalf("uninitialized DB must fail locally before any Telegram API call; got getMe=%d upd=%d forb=%d",
				snap.GetMeCalls, snap.GetUpdatesCalls, snap.ForbiddenCalls)
		}
	})

	t.Run("missing_db_not_created_and_zero_calls", func(t *testing.T) {
		fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
			ExpectedToken: goodBotToken,
			Me: telegram.User{
				ID:        tgServeTestBotID,
				IsBot:     true,
				FirstName: "Synth Bot",
				Username:  tgServeTestBotUsername,
			},
			BlockWhenEmpty: true,
		})
		if err != nil {
			t.Fatalf("fakeapi.NewServer: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()

		var stdout, stderr bytes.Buffer
		code := serveCommandWithHooks(context.Background(), []string{"--config", missingServeCfg}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
		if code != exitFailed {
			t.Fatalf("expected exitFailed, got %d; stderr:\n%s", code, stderr.String())
		}
		assertNoSecretOrReadyLeak(t, stderr.String())
		if _, statErr := os.Lstat(missingDBPath); !os.IsNotExist(statErr) {
			t.Fatalf("missing DB must never be created by telegram precheck; stat err=%v", statErr)
		}
		if _, statErr := os.Lstat(missingDBPath + ".lock"); !os.IsNotExist(statErr) {
			t.Fatalf("missing DB .lock must never be created by telegram precheck; stat err=%v", statErr)
		}
		snap := fakeSrv.Audit()
		if snap.GetMeCalls != 0 || snap.GetUpdatesCalls != 0 || snap.ForbiddenCalls != 0 {
			t.Fatalf("missing DB must fail before Telegram API calls; got getMe=%d upd=%d forb=%d",
				snap.GetMeCalls, snap.GetUpdatesCalls, snap.ForbiddenCalls)
		}
	})
}

// ---------------------------------------------------------------------------
// Test 3 (A15 + A16 + A17 Full End-to-End `koigo serve --config` + Restart)
// ---------------------------------------------------------------------------

func TestServeTelegramM12EndToEndAndRestart(t *testing.T) {
	dir := t.TempDir()

	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	const (
		hmacSecret   = "synth-m12-e2e-hmac-secret-0123456789"
		apiDemoTok   = "synth-m12-e2e-api-demo-token-001"
		beATok       = "synth-m12-e2e-bea-token-001"
		beBTok       = "synth-m12-e2e-beb-token-002"
		beHiddenTok  = "synth-m12-e2e-behidden-token-003"
		botSecret    = "SYNTH_M12_E2E_BOT_TOKEN_SECRET_8801"
		botToken     = "900000001:" + botSecret
		legacySecret = "SYNTHETIC_LEGACY_KOIPY_PLACEHOLDER_NEVER_REUSE"
		privSecretA  = "SYNTHETIC_M12_PRIV_SECRET_A"
		privSecretB  = "SYNTHETIC_M12_PRIV_SECRET_B"
	)

	t.Setenv("KOIGO_SERVE_HMAC_SECRET", hmacSecret)
	t.Setenv("KOIGO_API_DEMO_TOKEN", apiDemoTok)
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", beATok)
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", beBTok)
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", beHiddenTok)
	t.Setenv("KOIGO_TEST_BOT_TOKEN", botToken)
	t.Setenv("KOIGO_TEST_DATA_KEY", dataKey)
	t.Setenv("KOIGO_TEST_INDEX_KEY", indexKey)

	koipyDst, serveDst, dbPath := tgTestCopyExamplesAndBuildServeConfig(
		t, dir, "./private/m12-trial.db", true, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY", "KOIGO_TEST_BOT_TOKEN",
	)

	// Migrate examples/koipy-m12-bot.synthetic.yaml via real M06 migrate.Plan + migrate.Apply.
	tgTestMigrateM12DB(t, koipyDst, dbPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	// Start loopback fake Telegram Bot API server.
	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken: botToken,
		Me: telegram.User{
			ID:        tgServeTestBotID,
			IsBot:     true,
			FirstName: "KoiGo M12 Synth Bot",
			Username:  tgServeTestBotUsername,
		},
		BlockWhenEmpty:        true,
		AutoDetectNotModified: true,
	})
	if err != nil {
		t.Fatalf("fakeapi.NewServer: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	// Use telegramPageSize=1 so the 2 public authorized backends (beA, beB) form 2 real pages.
	// Explicitly retain M12 preview-only mode for this M12 regression test (production serve defaults to M13 execution).
	hooks := serveRuntimeHooks{
		telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		telegramPageSize:      1,
		telegramPreviewOnly:   true,
	}

	startServe := func() (mainAddr string, stderr *lockedBuffer, stop func() string) {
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
				case <-time.After(8 * time.Second):
					timedOut = true
				}
			})
		}
		t.Cleanup(ensureStopped)

		readyHandle := waitForStderrMatch(t, stderr, regexp.MustCompile(`\[serve\] telegram bot polling ready \(bot=@([A-Za-z0-9_]+), protect_content=true\)`), 5*time.Second)
		if readyHandle != tgServeTestBotUsername {
			ensureStopped()
			t.Fatalf("unexpected bot handle %q, want %q", readyHandle, tgServeTestBotUsername)
		}
		mainAddr = waitForStderrMatch(t, stderr, regexp.MustCompile(`\[serve\] listening on (127\.0\.0\.1:\d+)`), 5*time.Second)

		if strings.Contains(stderr.String(), "management listening") {
			ensureStopped()
			t.Fatalf("management.enabled=false must NEVER open management listener; stderr:\n%s", stderr.String())
		}

		stop = func() string {
			ensureStopped()
			if timedOut {
				t.Fatalf("timed out waiting for serveCommandWithHooks graceful shutdown; stderr:\n%s", stderr.String())
			}
			if exitCode != exitOK {
				t.Fatalf("serveCommandWithHooks exit=%d, want 0; stderr:\n%s", exitCode, stderr.String())
			}
			return stderr.String()
		}
		return mainAddr, stderr, stop
	}

	// ---- Instance #1 ----
	mainAddr1, _, stop1 := startServe()

	// Concurrent HTTP v1 endpoint works normally while management remains disabled (404).
	stBackends, bodyBackends := tgTestHTTPGet(t, "http://"+mainAddr1+"/v1/backends", apiDemoTok)
	if stBackends != http.StatusOK || !strings.Contains(string(bodyBackends), `"beA"`) || !strings.Contains(string(bodyBackends), `"beB"`) || strings.Contains(string(bodyBackends), `"beHidden"`) {
		t.Fatalf("GET /v1/backends mismatch: status=%d body=%s", stBackends, string(bodyBackends))
	}
	stMgmt, _ := tgTestHTTPGet(t, "http://"+mainAddr1+"/management/v1/grants/lookup", apiDemoTok)
	if stMgmt != http.StatusNotFound {
		t.Fatalf("expected 404 for /management on main listener, got %d", stMgmt)
	}

	// 1. /start (no args -> authorized help for userB), /help (guest), /id (DM + Group).
	fakeSrv.EnqueueUpdates(
		tgTestDMUpdate(100, 1001, tgServeUserBUID, "/start"),
		tgTestDMUpdate(101, 1002, tgServeGuestUID, "/help"),
		tgTestDMUpdate(102, 1003, tgServeUserBUID, "/id"),
		tgTestGroupUpdate(103, 1004, tgServeGroupID, 55, tgServeUserBUID, "/id"),
	)
	snap := tgTestWaitAudit(t, fakeSrv, "basic commands /start /help /id(DM) /id(group)", func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls >= 4
	})

	var sawUserStart, sawGuestHelp, sawDMID, sawGroupID bool
	for _, m := range snap.SentMessages {
		if !m.Params.ProtectContent {
			t.Fatalf("expected protect_content=true on sent message: %+v", m.Params)
		}
		switch {
		case m.Params.ChatID == tgServeUserBUID && strings.Contains(m.Params.Text, "已授权用户") && strings.Contains(m.Params.Text, "/ping"):
			sawUserStart = true
			if strings.Contains(m.Params.Text, "beHidden") || strings.Contains(m.Params.Text, "probe_user") {
				t.Fatalf("help must not expose hidden backend or private rule: %s", m.Params.Text)
			}
		case m.Params.ChatID == tgServeGuestUID && strings.Contains(m.Params.Text, "未授权访客"):
			sawGuestHelp = true
			if strings.Contains(m.Params.Text, "/ping") || strings.Contains(m.Params.Text, "beHidden") {
				t.Fatalf("guest help must not expose custom test commands or hidden backends: %s", m.Params.Text)
			}
		case m.Params.ChatID == tgServeUserBUID && strings.Contains(m.Params.Text, "用户 ID：9007199254740995") && strings.Contains(m.Params.Text, "会话 ID：9007199254740995"):
			sawDMID = true
		case m.Params.ChatID == tgServeGroupID && m.Params.MessageThreadID == 55 && strings.Contains(m.Params.Text, "群组 ID：-100900719925474"):
			sawGroupID = true
			if strings.Contains(m.Params.Text, strconv.FormatInt(tgServeUserBUID, 10)) {
				t.Fatalf("group /id MUST NOT disclose personal UID: %s", m.Params.Text)
			}
		}
	}
	if !sawUserStart || !sawGuestHelp || !sawDMID || !sawGroupID {
		t.Fatalf("missing expected basic command replies: start=%t guestHelp=%t dmID=%t groupID=%t",
			sawUserStart, sawGuestHelp, sawDMID, sawGroupID)
	}

	// 2. /ping by admin in allowlisted synthetic group (topic 55): M09 preview ("暂未提交"),
	// 2-page pagination, wrong-user rejection in the same group/topic, and owner confirmation!
	sentBeforePing := snap.SendMessageCalls
	fakeSrv.EnqueueUpdates(tgTestGroupUpdate(110, 1010, tgServeGroupID, 55, tgServeAdminUID, "/ping"))
	snap = tgTestWaitAudit(t, fakeSrv, "/ping preview panel", func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls == sentBeforePing+1
	})
	pingPanel := snap.SentMessages[len(snap.SentMessages)-1]
	if pingPanel.Params.ChatID != tgServeGroupID || pingPanel.Params.MessageThreadID != 55 {
		t.Fatalf("expected /ping panel routed to original group/topic (%d/%d), got (%d/%d)",
			tgServeGroupID, 55, pingPanel.Params.ChatID, pingPanel.Params.MessageThreadID)
	}
	if !strings.Contains(pingPanel.Params.Text, "暂未提交") || !strings.Contains(pingPanel.Params.Text, "第 1/2 页") {
		t.Fatalf("unexpected /ping preview panel text:\n%s", pingPanel.Params.Text)
	}
	if strings.Contains(pingPanel.Params.Text, "beHidden") {
		t.Fatalf("panel must not expose hidden backend:\n%s", pingPanel.Params.Text)
	}

	nextPageData := tgTestFindButtonData(t, pingPanel.Params.ReplyMarkup, "下一页")

	// 2a. Wrong user (userB) clicks "下一页" on admin's group panel -> rejected with "仅发起人", ZERO panel edits!
	fakeSrv.EnqueueUpdates(tgTestCallbackUpdate(111, "cb_wrong_user_page", tgServeUserBUID, tgServeGroupID, "supergroup", 55, pingPanel.MessageID, nextPageData))
	snap = tgTestWaitAudit(t, fakeSrv, "wrong user pagination rejection", func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls == 1
	})
	if !strings.Contains(snap.AnsweredCallbacks[0].Params.Text, "仅发起人") {
		t.Fatalf("expected owner-only rejection, got %q", snap.AnsweredCallbacks[0].Params.Text)
	}
	if snap.EditMessageTextCalls != 0 {
		t.Fatalf("wrong user click must NOT edit panel; got %d edits", snap.EditMessageTextCalls)
	}

	// 2b. Owner (admin) clicks "下一页" -> panel flips to 第 2/2 页 showing beB!
	fakeSrv.EnqueueUpdates(tgTestCallbackUpdate(112, "cb_owner_next_page", tgServeAdminUID, tgServeGroupID, "supergroup", 55, pingPanel.MessageID, nextPageData))
	snap = tgTestWaitAudit(t, fakeSrv, "owner page 2 edit", func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls == 2 && a.EditMessageTextCalls == 1
	})
	page2Edit := snap.EditedMessages[0]
	if !strings.Contains(page2Edit.Params.Text, "第 2/2 页") {
		t.Fatalf("expected page 2 text, got:\n%s", page2Edit.Params.Text)
	}
	_ = tgTestFindButtonData(t, page2Edit.Params.ReplyMarkup, "beB")
	reviewData := tgTestFindButtonData(t, page2Edit.Params.ReplyMarkup, "下一步·预览确认")

	// 2c. Owner clicks "下一步·预览确认" -> confirmation page ("暂未提交").
	fakeSrv.EnqueueUpdates(tgTestCallbackUpdate(113, "cb_owner_review", tgServeAdminUID, tgServeGroupID, "supergroup", 55, pingPanel.MessageID, reviewData))
	snap = tgTestWaitAudit(t, fakeSrv, "owner review page edit", func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls == 3 && a.EditMessageTextCalls == 2
	})
	confirmPage := snap.EditedMessages[1]
	if !strings.Contains(confirmPage.Params.Text, "候选预览确认 · 暂未提交") {
		t.Fatalf("expected awaiting confirm preview text, got:\n%s", confirmPage.Params.Text)
	}
	confirmData := tgTestFindButtonData(t, confirmPage.Params.ReplyMarkup, "确认预览（暂未提交）")

	// 2d. Wrong user attempts to confirm -> rejected with "仅发起人", ZERO panel edit!
	fakeSrv.EnqueueUpdates(tgTestCallbackUpdate(114, "cb_wrong_user_confirm", tgServeUserBUID, tgServeGroupID, "supergroup", 55, pingPanel.MessageID, confirmData))
	snap = tgTestWaitAudit(t, fakeSrv, "wrong user confirm rejection", func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls == 4
	})
	if !strings.Contains(snap.AnsweredCallbacks[3].Params.Text, "仅发起人") {
		t.Fatalf("expected owner-only rejection on confirm, got %q", snap.AnsweredCallbacks[3].Params.Text)
	}
	if snap.EditMessageTextCalls != 2 {
		t.Fatalf("wrong user confirm must NOT edit panel; got %d edits", snap.EditMessageTextCalls)
	}

	// 2e. Owner clicks confirm -> confirmed_preview ("暂未提交"), zero task created!
	fakeSrv.EnqueueUpdates(tgTestCallbackUpdate(115, "cb_owner_confirm", tgServeAdminUID, tgServeGroupID, "supergroup", 55, pingPanel.MessageID, confirmData))
	snap = tgTestWaitAudit(t, fakeSrv, "owner confirm edit", func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls == 5 && a.EditMessageTextCalls == 3
	})
	if !strings.Contains(snap.AnsweredCallbacks[4].Params.Text, "暂未提交") {
		t.Fatalf("expected confirm callback answer containing 暂未提交, got %q", snap.AnsweredCallbacks[4].Params.Text)
	}
	confirmedEdit := snap.EditedMessages[2]
	if !strings.Contains(confirmedEdit.Params.Text, "已确认候选预览 · 暂未提交") {
		t.Fatalf("expected confirmed preview panel text, got:\n%s", confirmedEdit.Params.Text)
	}

	// 3. Open a private DM session via `/ping probe` (owned private rule) and leave it uncommitted across restart!
	sentBeforeRestartSession := snap.SendMessageCalls
	fakeSrv.EnqueueUpdates(tgTestDMUpdate(120, 1020, tgServeAdminUID, "/ping probe"))
	snap = tgTestWaitAudit(t, fakeSrv, "pre-restart /ping probe session", func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls == sentBeforeRestartSession+1
	})
	preRestartPanel := snap.SentMessages[len(snap.SentMessages)-1]
	if strings.Contains(preRestartPanel.Params.Text, privSecretA) || strings.Contains(preRestartPanel.Params.Text, "sub-a.example.invalid") {
		t.Fatalf("private rule secret leaked in preview panel:\n%s", preRestartPanel.Params.Text)
	}
	preRestartBtnData := tgTestFindButtonData(t, preRestartPanel.Params.ReplyMarkup, "确认预览（暂未提交）")

	// Ensure cursor has advanced past update 120 before stopping Instance #1.
	tgTestWaitAudit(t, fakeSrv, "cursor advanced to 121", func(a fakeapi.AuditSnapshot) bool {
		if len(a.GetUpdatesPayloads) == 0 {
			return false
		}
		return a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset >= 121
	})

	// Capture WAL while Instance #1 is still open, then shut down gracefully.
	walBytesInstance1, _ := os.ReadFile(dbPath + "-wal")
	stderr1 := stop1()

	// ---- Instance #2 (Restart on the EXACT SAME DB) ----
	mainAddr2, _, stop2 := startServe()

	// HTTP v1 works after restart (RecoverOnStartup ran cleanly).
	stBackends2, _ := tgTestHTTPGet(t, "http://"+mainAddr2+"/v1/backends", apiDemoTok)
	if stBackends2 != http.StatusOK {
		t.Fatalf("post-restart GET /v1/backends status=%d, want 200", stBackends2)
	}

	// Click the old button from BEFORE restart -> must receive clear restart/expired prompt without re-fetching!
	editsBeforeOldBtn := fakeSrv.Audit().EditMessageTextCalls
	answersBeforeOldBtn := fakeSrv.Audit().AnswerCallbackCalls
	fakeSrv.EnqueueUpdates(tgTestCallbackUpdate(130, "cb_post_restart_old_btn", tgServeAdminUID, tgServeAdminUID, "private", 0, preRestartPanel.MessageID, preRestartBtnData))
	snap = tgTestWaitAudit(t, fakeSrv, "post-restart old button rejection", func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls == answersBeforeOldBtn+1
	})
	oldBtnAnswer := snap.AnsweredCallbacks[len(snap.AnsweredCallbacks)-1].Params.Text
	if !strings.Contains(oldBtnAnswer, "服务已重启") || !strings.Contains(oldBtnAnswer, "请重新发送指令") {
		t.Fatalf("expected clear restart/expired prompt for pre-restart button, got %q", oldBtnAnswer)
	}
	if snap.EditMessageTextCalls != editsBeforeOldBtn {
		t.Fatalf("pre-restart button must NOT mutate panel; edits before=%d after=%d", editsBeforeOldBtn, snap.EditMessageTextCalls)
	}

	walBytesInstance2, _ := os.ReadFile(dbPath + "-wal")
	stderr2 := stop2()

	// Final A15-A17 invariants:
	// 1. Zero tasks created in SQLite.
	if taskCount := tgTestCountSQLiteTasks(t, dbPath); taskCount != 0 {
		t.Fatalf("M12 MUST create zero tasks in SQLite; got tasks count=%d", taskCount)
	}

	// 2. Zero forbidden Bot API calls, zero negative offsets, callback_data <= 64 bytes.
	finalAudit := fakeSrv.Audit()
	tgTestAssertZeroForbidden(t, finalAudit)

	// 3. Collect all callback_data payloads for secret-leak audit.
	var allCB strings.Builder
	for _, m := range finalAudit.SentMessages {
		if m.Params.ReplyMarkup != nil {
			for _, row := range m.Params.ReplyMarkup.InlineKeyboard {
				for _, btn := range row {
					allCB.WriteString(btn.CallbackData)
					allCB.WriteByte('\n')
				}
			}
		}
	}
	for _, e := range finalAudit.EditedMessages {
		if e.Params.ReplyMarkup != nil {
			for _, row := range e.Params.ReplyMarkup.InlineKeyboard {
				for _, btn := range row {
					allCB.WriteString(btn.CallbackData)
					allCB.WriteByte('\n')
				}
			}
		}
	}
	cbText := allCB.String()

	// 4. Zero secret / token / key / private URL / raw UID leakage in stderr, callback_data, DB, and WAL!
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read closed DB file: %v", err)
	}
	secretMarkers := []string{
		botToken,
		botSecret,
		legacySecret,
		dataKey,
		indexKey,
		hmacSecret,
		apiDemoTok,
		beATok,
		beBTok,
		beHiddenTok,
		privSecretA,
		privSecretB,
		"sub-a.example.invalid",
		"sub-b.example.invalid",
		strconv.FormatInt(tgServeAdminUID, 10),
		strconv.FormatInt(tgServeUserBUID, 10),
		strconv.FormatInt(tgServeGuestUID, 10),
		strconv.FormatInt(tgServeGroupID, 10),
	}
	for _, marker := range secretMarkers {
		mb := []byte(marker)
		if strings.Contains(stderr1, marker) || strings.Contains(stderr2, marker) {
			t.Fatalf("SECRET/PII LEAK: marker %q found in serve stderr", marker)
		}
		if strings.Contains(cbText, marker) {
			t.Fatalf("SECRET/PII LEAK: marker %q found in callback_data", marker)
		}
		if bytes.Contains(dbBytes, mb) {
			t.Fatalf("SECRET/PII LEAK: marker %q found in raw SQLite DB file", marker)
		}
		if len(walBytesInstance1) > 0 && bytes.Contains(walBytesInstance1, mb) {
			t.Fatalf("SECRET/PII LEAK: marker %q found in SQLite WAL (instance 1)", marker)
		}
		if len(walBytesInstance2) > 0 && bytes.Contains(walBytesInstance2, mb) {
			t.Fatalf("SECRET/PII LEAK: marker %q found in SQLite WAL (instance 2)", marker)
		}
	}
}

// ---------------------------------------------------------------------------
// Test 4 (A15 Non-Bot Isolation on Runtime Bot Faults)
// ---------------------------------------------------------------------------

func TestServeTelegramNonBotIsolationOnRuntimeFaults(t *testing.T) {
	dir := t.TempDir()

	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	const (
		hmacSecret  = "synth-a15-iso-hmac-secret-0123456789"
		apiDemoTok  = "synth-a15-iso-api-demo-token-001"
		beATok      = "synth-a15-iso-bea-token-001"
		beBTok      = "synth-a15-iso-beb-token-002"
		beHiddenTok = "synth-a15-iso-behidden-token-003"
		botSecret   = "SYNTH_A15_ISO_BOT_SECRET_9901"
		botToken    = "900000001:" + botSecret
	)

	t.Setenv("KOIGO_SERVE_HMAC_SECRET", hmacSecret)
	t.Setenv("KOIGO_API_DEMO_TOKEN", apiDemoTok)
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", beATok)
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", beBTok)
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", beHiddenTok)
	t.Setenv("KOIGO_TEST_BOT_TOKEN", botToken)
	t.Setenv("KOIGO_TEST_DATA_KEY", dataKey)
	t.Setenv("KOIGO_TEST_INDEX_KEY", indexKey)

	koipyDst, serveDst, dbPath := tgTestCopyExamplesAndBuildServeConfig(
		t, dir, "./private/m12-iso.db", true, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY", "KOIGO_TEST_BOT_TOKEN",
	)
	tgTestMigrateM12DB(t, koipyDst, dbPath, "KOIGO_TEST_DATA_KEY", "KOIGO_TEST_INDEX_KEY")

	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken: botToken,
		Me: telegram.User{
			ID:        tgServeTestBotID,
			IsBot:     true,
			FirstName: "KoiGo Isolation Bot",
			Username:  tgServeTestBotUsername,
		},
		BlockWhenEmpty:        true,
		AutoDetectNotModified: true,
	})
	if err != nil {
		t.Fatalf("fakeapi.NewServer: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr lockedBuffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- serveCommandWithHooks(ctx, []string{"--config", serveDst}, &stdout, &stderr, serveRuntimeHooks{
			telegramClientFactory: tgTestClientFactory(fakeSrv.URL()),
		})
	}()
	stopped := false
	defer func() {
		if !stopped {
			cancel()
			<-doneCh
		}
	}()

	_ = waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] telegram bot polling ready \(bot=@([A-Za-z0-9_]+), protect_content=true\)`), 5*time.Second)
	mainAddr := waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] listening on (127\.0\.0\.1:\d+)`), 5*time.Second)

	// Confirm HTTP v1 is healthy initially.
	if st, _ := tgTestHTTPGet(t, "http://"+mainAddr+"/v1/backends", apiDemoTok); st != http.StatusOK {
		t.Fatalf("initial GET /v1/backends status=%d, want 200", st)
	}

	// Step 1: Inject a single sendMessage failure (502 Bad Gateway) and verify neither Bot nor HTTP crashes.
	fakeSrv.EnqueueSendMessageFault(fakeapi.FaultBadGateway())
	fakeSrv.EnqueueUpdates(tgTestDMUpdate(1, 2001, tgServeGuestUID, "/version"))
	tgTestWaitAudit(t, fakeSrv, "failed sendMessage attempt", func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls == 1
	})

	// Follow-up update still succeeds, and HTTP v1 remains 200 OK!
	fakeSrv.EnqueueUpdates(tgTestDMUpdate(2, 2002, tgServeGuestUID, "/about"))
	tgTestWaitAudit(t, fakeSrv, "subsequent sendMessage succeeds after single fault", func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls == 2
	})
	if st, body := tgTestHTTPGet(t, "http://"+mainAddr+"/v1/backends", apiDemoTok); st != http.StatusOK || !strings.Contains(string(body), `"beA"`) {
		t.Fatalf("GET /v1/backends after sendMessage fault: status=%d body=%s", st, string(body))
	}

	// Step 2: Inject a runtime 409 Conflict on getUpdates -> Bot stops cleanly WITHOUT crashing HTTP!
	fakeSrv.EnqueueGetUpdatesFault(fakeapi.FaultConflict(""))
	_ = waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] telegram bot stopped due to fatal error \(non-bot listeners unaffected\): (.+)`), 5*time.Second)

	// Confirm Bot stopped polling cleanly without retry-looping or taking over.
	callsAfter409 := fakeSrv.Audit().GetUpdatesCalls
	time.Sleep(150 * time.Millisecond)
	snapAfterWait := fakeSrv.Audit()
	if snapAfterWait.GetUpdatesCalls != callsAfter409 {
		t.Fatalf("Bot must stop polling immediately on runtime 409 (no retry loop): before=%d after=%d",
			callsAfter409, snapAfterWait.GetUpdatesCalls)
	}
	tgTestAssertZeroForbidden(t, snapAfterWait)

	// Confirm serve process is STILL running (did not exit on Bot 409) and HTTP v1 stays 200 OK!
	select {
	case code := <-doneCh:
		stopped = true
		t.Fatalf("serve MUST NOT exit when Bot encounters runtime 409; exited with code=%d, stderr:\n%s", code, stderr.String())
	default:
	}
	for i := 0; i < 3; i++ {
		st, body := tgTestHTTPGet(t, "http://"+mainAddr+"/v1/backends", apiDemoTok)
		if st != http.StatusOK || !strings.Contains(string(body), `"beA"`) {
			t.Fatalf("HTTP /v1/backends attempt %d affected by Bot 409: status=%d body=%s", i+1, st, string(body))
		}
	}

	// Graceful shutdown via context cancellation exits cleanly with exitOK.
	cancel()
	select {
	case code := <-doneCh:
		stopped = true
		if code != exitOK {
			t.Fatalf("serveCommandWithHooks exit=%d after runtime 409 + cancel, want 0; stderr:\n%s", code, stderr.String())
		}
	case <-time.After(8 * time.Second):
		t.Fatalf("timed out waiting for graceful shutdown after runtime 409; stderr:\n%s", stderr.String())
	}

	stderrFinal := stderr.String()
	for _, secret := range []string{botToken, botSecret, dataKey, indexKey, hmacSecret, apiDemoTok} {
		if strings.Contains(stderrFinal, secret) {
			t.Fatalf("SECRET LEAK: %q found in stderr:\n%s", secret, stderrFinal)
		}
	}
}
