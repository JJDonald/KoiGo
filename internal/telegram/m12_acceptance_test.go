package telegram_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

const (
	m12BotID       int64  = 9007199254740991
	m12BotUsername string = "koigo_synth_bot"
	m12BotToken    string = "9007199254740991:SYNTH_M12_BOT_SECRET_TOKEN_9981"
	m12ProxyURL    string = "http://proxyuser:SYNTH_PROXY_PASS_9982@127.0.0.1:18080"

	// Lossless > 2^53 synthetic personal UIDs and negative supergroup ID.
	m12AdminUID int64 = 9007199254740993
	m12UserBUID int64 = 9007199254740995
	m12GuestUID int64 = 9007199254740997
	m12GroupID  int64 = -100900719925474
	m12OtherGrp int64 = -100900719925499
	m12TopicID  int64 = 777
	m12OtherTop int64 = 888

	// Secret/PII audit markers that MUST NEVER leak into DB/WAL/logs/callbacks/wrong chats.
	m12MarkBotSecret   = "SYNTH_M12_BOT_SECRET_TOKEN_9981"
	m12MarkProxyPass   = "SYNTH_PROXY_PASS_9982"
	m12MarkPrivateURL  = "SYNTH_PRIVATE_SUB_URL_9983"
	m12MarkPrivateRule = "SYNTH_PRIVATE_RULE_NAME_9984"
	m12MarkHiddenBE    = "beHiddenSecret9985"
	m12MarkReplyFile   = "SYNTH_REPLY_FILE_9986.yaml"
	m12MarkCallbackID  = "SYNTH_CBQ_ID_9987"
	m12MarkDMInput     = "SYNTH_DM_RAW_INPUT_9988"
	m12MarkStartArg    = "SYNTH_START_ARG_9989"
	m12MarkNoticeBody  = "SYNTH_STATIC_NOTICE_BODY_ONLY_9990"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type atomicTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(start time.Time) *atomicTestClock {
	return &atomicTestClock{now: start.UTC()}
}

func (c *atomicTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *atomicTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type m12Harness struct {
	t           *testing.T
	tmpDir      string
	dbPath      string
	catalogPath string
	keys        *store.CryptoKeyRing
	hmacRoot    []byte
	st          *store.Store
	catalog     *migrate.StaticCatalog
	authorizer  *access.TelegramAuthorizer
	resolver    *command.Resolver
	fakeSrv     *fakeapi.Server
	client      *telegram.HTTPClient
	cfg         config.ResolvedTelegramConfig
	logBuf      *syncBuffer
	clock       *atomicTestClock
	backendIDs  []string
}

type m12HarnessOptions struct {
	NonStrictCompat bool
	AllowedGroups   []int64
	WebhookURL      string
	MeOverride      *telegram.User
	WrongKeys       bool
	ExtraBackends   int // number of public authorized backends be01..beNN (default 18 for 3 pages)
	SessionTTL      time.Duration
	ConfirmTTL      time.Duration
	DraftMaxTTL     time.Duration
}

func newM12Harness(t *testing.T, opts m12HarnessOptions) *m12Harness {
	t.Helper()
	ctx := context.Background()

	if opts.ExtraBackends <= 0 {
		opts.ExtraBackends = 18
	}
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = 10 * time.Minute
	}
	if opts.ConfirmTTL <= 0 {
		opts.ConfirmTTL = 2 * time.Minute
	}
	if opts.DraftMaxTTL <= 0 {
		opts.DraftMaxTTL = 30 * time.Minute
	}

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "private", "m12-test.db")
	catalogPath := filepath.Join(tmpDir, "koipy-synth.yaml")

	keys := makeTestKeyRing(t, "M12_DATA_KEY", "M12_INDEX_KEY")
	hmacRoot := config.DeriveTelegramDomainSecret([]byte("synthetic-service-hmac-root-for-m12-tests"), config.TelegramHMACDomainRoot)

	strictVal := "true"
	if opts.NonStrictCompat {
		strictVal = "false"
	}

	var backendYAML strings.Builder
	backendIDs := make([]string, 0, opts.ExtraBackends)
	for i := 1; i <= opts.ExtraBackends; i++ {
		id := fmt.Sprintf("be%02d", i)
		backendIDs = append(backendIDs, id)
		fmt.Fprintf(&backendYAML, `    - id: %q
      type: miaospeed
      address: "%s.example.invalid:443"
      path: "/ws"
      tls: true
      invoker: "100001"
      token: "SYNTH_BACKEND_TOKEN_%02d"
      option:
        apiVersion: 2
        downloadDuration: 8
        downloadThreading: 1
`, id, id, i)
	}
	fmt.Fprintf(&backendYAML, `    - id: %q
      type: miaospeed
      address: "hidden.example.invalid:443"
      path: "/ws"
      tls: true
      hidden: true
      invoker: "100001"
      token: "SYNTH_HIDDEN_BE_TOKEN"
      option:
        apiVersion: 2
`, m12MarkHiddenBE)

	koipyYAML := fmt.Sprintf(`log-level: info
bot:
  bot-token: "111111111:SYNTH_KOIPY_YAML_IGNORED_TOKEN"
  strictMode: %s
  autoResetCommands: false
  cacheTime: 0
  echoLimit: 0
  commands:
    - name: ping
      title: "Latency Probe"
      rule: LatencyProbe
      enable: true
      pin: true
      attachToInvite: false
    - name: notice
      title: "Static Notice"
      text: %q
      enable: true
    - name: disabled_probe
      rule: LatencyProbe
      enable: false

rules:
  - name: LatencyProbe
    slaveid: "be01"
    script:
      - TEST_PING_RTT
      - TEST_PING_CONN
    runtime:
      sort: "rtt"

runtime:
  duration: 8
  speedThreads: 1
  sort: "origin"

scriptConfig:
  scripts:
    - name: TEST_PING_RTT
      type: gofunc
      rank: 10
      enable: true
    - name: TEST_PING_CONN
      type: gofunc
      rank: 20
      enable: true

slaveConfig:
  speedScheduling: pipeline
  slaves:
%s
`, strictVal, m12MarkNoticeBody, backendYAML.String())

	if err := os.WriteFile(catalogPath, []byte(koipyYAML), 0o600); err != nil {
		t.Fatalf("write synthetic koipy yaml: %v", err)
	}
	cat, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: catalogPath})
	if err != nil {
		t.Fatalf("LoadStaticCatalog: %v", err)
	}

	adminUIDStr := strconv.FormatInt(m12AdminUID, 10)
	userBUIDStr := strconv.FormatInt(m12UserBUID, 10)
	groupIDStr := strconv.FormatInt(m12GroupID, 10)
	sortRTT := "rtt"
	sortRAS := "ras"

	if _, err := store.ApplyTrialMigration(ctx, dbPath, catalogPath, keys, store.TrialMigrationBatch{
		PlanID:        "mp1_m12_accept_seed_0001",
		PolicyVersion: "m06-v2",
		SourceSHA256:  "m12-synth-seed",
		CountsJSON:    `{"identities":3,"private_rules":2}`,
		BuildReceipt: func(runID string, appliedAt time.Time, auditOps int) (string, error) {
			b, err := json.Marshal(map[string]any{"run_id": runID, "audit_ops": auditOps})
			return string(b), err
		},
		Identities: []store.TrialIdentityInput{
			{
				Key: "admin", Kind: store.IdentityKindTelegramUID, LookupValue: adminUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: adminUIDStr},
				Source:  "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionAdmin, Enabled: true, Source: "koipy_yaml:admin", ReasonCode: "seed"},
					{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"},
				},
			},
			{
				Key: "userB", Kind: store.IdentityKindTelegramUID, LookupValue: userBUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: userBUIDStr},
				Source:  "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"},
				},
			},
			{
				Key: "invGrp", Kind: store.IdentityKindTelegramGroup, LookupValue: groupIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramGroup, ChatID: groupIDStr},
				Source:  "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionInviteGroup, Enabled: true, Source: "koipy_yaml:inviteGroup", ReasonCode: "seed"},
				},
			},
		},
		PrivateRules: []store.TrialPrivateRuleInput{
			{
				OwnerKey:  "admin",
				ExactName: "admin_rule",
				Status:    store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "admin_rule",
					URL:            "https://sub.example.invalid/admin-sub?tok=SYNTH_ADMIN_TOK",
					SlaveIDs:       []string{"be01"},
					Scripts:        []string{"TEST_PING_RTT", "TEST_PING_CONN"},
					Runtime:        &store.PrivateRuleRuntime{Sort: &sortRTT},
				},
			},
			{
				OwnerKey:  "userB",
				ExactName: m12MarkPrivateRule,
				Status:    store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           m12MarkPrivateRule,
					URL:            "https://sub.example.invalid/" + m12MarkPrivateURL,
					SlaveIDs:       []string{"be01"},
					Runtime:        &store.PrivateRuleRuntime{Sort: &sortRAS},
				},
			},
		},
	}); err != nil {
		t.Fatalf("ApplyTrialMigration: %v", err)
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})

	policy := access.TelegramPolicy{
		AllowedBackends:      backendIDs,
		AllowedModes:         []string{"ping", "speed"},
		MaxConcurrency:       2,
		MaxQueueDepth:        4,
		MaxNodesPerTask:      20,
		DailyNodeUnitLimit:   100,
		DailyWorkLimit:       500,
		MaxDownloadDurationS: 15,
		MaxDownloadThreads:   4,
	}
	authKeys := keys
	if opts.WrongKeys {
		authKeys = makeTestKeyRing(t, "M12_WRONG_DATA_KEY", "M12_WRONG_INDEX_KEY")
	}
	authorizer, err := access.NewTelegramAuthorizer(st, keys, policy)
	if err != nil {
		t.Fatalf("NewTelegramAuthorizer: %v", err)
	}
	resolver, err := command.NewResolver(cat, authorizer)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	me := telegram.User{
		ID:        m12BotID,
		IsBot:     true,
		FirstName: "KoiGo Synth Bot",
		Username:  m12BotUsername,
	}
	if opts.MeOverride != nil {
		me = *opts.MeOverride
	}

	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken:         m12BotToken,
		Me:                    me,
		Webhook:               telegram.WebhookInfo{URL: opts.WebhookURL},
		BlockWhenEmpty:        true,
		AutoDetectNotModified: true,
	})
	if err != nil {
		t.Fatalf("fakeapi.NewServer: %v", err)
	}
	t.Cleanup(func() {
		_ = fakeSrv.Close()
	})

	client, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:          m12BotToken,
		BaseURL:        fakeSrv.URL(),
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	cfg := config.ResolvedTelegramConfig{
		Enabled:             true,
		Transport:           config.DefaultTelegramTransport,
		Token:               m12BotToken,
		ExpectedBotID:       m12BotID,
		CatalogPath:         catalogPath,
		DBPath:              dbPath,
		Keys:                authKeys,
		HTTPProxy:           m12ProxyURL,
		HMACRoot:            hmacRoot,
		SessionTTL:          opts.SessionTTL,
		ConfirmTTL:          opts.ConfirmTTL,
		DraftMaxTTL:         opts.DraftMaxTTL,
		PollTimeout:         2 * time.Second,
		ProgressMinInterval: 3 * time.Second,
		AllowedGroupIDs:     append([]int64(nil), opts.AllowedGroups...),
		ProtectContent:      true,
		Policy: config.ResolvedTelegramPolicy{
			Access: policy,
		},
	}

	return &m12Harness{
		t:           t,
		tmpDir:      tmpDir,
		dbPath:      dbPath,
		catalogPath: catalogPath,
		keys:        keys,
		hmacRoot:    hmacRoot,
		st:          st,
		catalog:     cat,
		authorizer:  authorizer,
		resolver:    resolver,
		fakeSrv:     fakeSrv,
		client:      client,
		cfg:         cfg,
		logBuf:      &syncBuffer{},
		clock:       newTestClock(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)),
		backendIDs:  backendIDs,
	}
}

func (h *m12Harness) newService(clientOverride telegram.BotAPI) *telegram.Service {
	h.t.Helper()
	cl := clientOverride
	if cl == nil {
		cl = h.client
	}
	svc, err := telegram.NewService(telegram.ServiceOptions{
		Config:         h.cfg,
		Store:          h.st,
		Authorizer:     h.authorizer,
		Catalog:        h.catalog,
		Resolver:       h.resolver,
		Client:         cl,
		Logger:         h.logBuf,
		Clock:          h.clock.Now,
		PageSize:       8,
		WorkerCount:    4,
		RetryBaseDelay: 15 * time.Millisecond,
		RetryMaxDelay:  60 * time.Millisecond,
	})
	if err != nil {
		h.t.Fatalf("NewService: %v", err)
	}
	return svc
}

func makeTestKeyRing(t *testing.T, dataEnv, indexEnv string) *store.CryptoKeyRing {
	t.Helper()
	dk := make([]byte, 32)
	ik := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(ik); err != nil {
		t.Fatal(err)
	}
	t.Setenv(dataEnv, base64.StdEncoding.EncodeToString(dk))
	t.Setenv(indexEnv, base64.StdEncoding.EncodeToString(ik))
	kr, err := store.LoadCryptoKeyRingFromEnv(dataEnv, indexEnv)
	if err != nil {
		t.Fatalf("LoadCryptoKeyRingFromEnv: %v", err)
	}
	return kr
}

func dmMessageUpdate(updateID, msgID, uid int64, text string) telegram.Update {
	var entities []telegram.MessageEntity
	if strings.HasPrefix(text, "/") {
		end := strings.IndexAny(text, " \t\n?")
		if end < 0 {
			end = len(text)
		}
		entities = []telegram.MessageEntity{{
			Type:   "bot_command",
			Offset: 0,
			Length: utf16Len(text[:end]),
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

func groupMessageUpdate(updateID, msgID, chatID, threadID, uid int64, text string) telegram.Update {
	var entities []telegram.MessageEntity
	if strings.HasPrefix(text, "/") {
		end := strings.IndexAny(text, " \t\n?")
		if end < 0 {
			end = len(text)
		}
		entities = []telegram.MessageEntity{{
			Type:   "bot_command",
			Offset: 0,
			Length: utf16Len(text[:end]),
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

func callbackUpdate(updateID int64, cbID string, clickerUID int64, chatID int64, chatType string, threadID, panelMsgID int64, data string) telegram.Update {
	return telegram.Update{
		UpdateID: updateID,
		CallbackQuery: &telegram.CallbackQuery{
			ID:   cbID,
			From: &telegram.User{ID: clickerUID, IsBot: false, FirstName: "Clicker"},
			Message: &telegram.Message{
				MessageID:       panelMsgID,
				MessageThreadID: threadID,
				IsTopicMessage:  threadID > 0,
				From:            &telegram.User{ID: m12BotID, IsBot: true, FirstName: "Bot", Username: m12BotUsername},
				Date:            1734000000,
				Chat:            telegram.Chat{ID: chatID, Type: chatType, IsForum: threadID > 0},
				Text:            "panel",
			},
			Data: data,
		},
	}
}

func findButtonData(t *testing.T, markup *telegram.InlineKeyboardMarkup, labelSubstr string) string {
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

func waitAudit(t *testing.T, srv *fakeapi.Server, desc string, pred func(fakeapi.AuditSnapshot) bool) fakeapi.AuditSnapshot {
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

func assertZeroForbiddenAndNegativeOffsets(t *testing.T, snap fakeapi.AuditSnapshot) {
	t.Helper()
	if snap.ForbiddenCalls != 0 {
		t.Fatalf("expected 0 forbidden Bot API calls (deleteWebhook/setMyCommands/getFile/etc.), got %d: %v",
			snap.ForbiddenCalls, snap.ForbiddenMethods)
	}
	if snap.NegativeOffsetCalls != 0 {
		t.Fatalf("expected 0 negative getUpdates offset calls, got %d", snap.NegativeOffsetCalls)
	}
	if snap.MaxCallbackDataBytes > telegram.MaxCallbackDataBytes {
		t.Fatalf("callback_data exceeded 64 bytes: max=%d", snap.MaxCallbackDataBytes)
	}
}

// ---------------------------------------------------------------------------
// A15: Startup Preflight, Fail-Closed Isolation, Compatibility & Graceful Shutdown
// ---------------------------------------------------------------------------

func TestM12_A15_PreflightIsolationAndGracefulShutdown(t *testing.T) {
	t.Run("WrongBotID_FailClosed", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{
			MeOverride: &telegram.User{
				ID:        m12BotID + 100,
				IsBot:     true,
				FirstName: "Wrong Bot",
				Username:  "wrong_bot",
			},
		})
		svc := h.newService(nil)
		err := svc.Start(context.Background())
		if !errors.Is(err, telegram.ErrBotIDMismatch) {
			t.Fatalf("expected ErrBotIDMismatch, got %v", err)
		}
		if svc.Ready() {
			t.Fatal("service must not be Ready after preflight mismatch")
		}
		snap := h.fakeSrv.Audit()
		assertZeroForbiddenAndNegativeOffsets(t, snap)
		if snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected 0 getUpdates calls on failed preflight, got %d", snap.GetUpdatesCalls)
		}
	})

	t.Run("IsBotFalse_FailClosed", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{
			MeOverride: &telegram.User{
				ID:        m12BotID,
				IsBot:     false,
				FirstName: "Not A Bot",
				Username:  m12BotUsername,
			},
		})
		svc := h.newService(nil)
		err := svc.Start(context.Background())
		if !errors.Is(err, telegram.ErrNotBot) {
			t.Fatalf("expected ErrNotBot, got %v", err)
		}
		if svc.Ready() {
			t.Fatal("service must not be Ready when is_bot=false")
		}
		snap := h.fakeSrv.Audit()
		assertZeroForbiddenAndNegativeOffsets(t, snap)
		if snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected 0 getUpdates calls, got %d", snap.GetUpdatesCalls)
		}
	})

	t.Run("ActiveWebhook_FailClosed_ZeroDeleteWebhook", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{
			WebhookURL: "https://existing-prod.example.invalid/webhook",
		})
		svc := h.newService(nil)
		err := svc.Start(context.Background())
		if !errors.Is(err, telegram.ErrWebhookActive) {
			t.Fatalf("expected ErrWebhookActive, got %v", err)
		}
		if svc.Ready() {
			t.Fatal("service must not be Ready when active webhook exists")
		}
		snap := h.fakeSrv.Audit()
		assertZeroForbiddenAndNegativeOffsets(t, snap)
		if snap.GetWebhookInfoCalls != 1 || snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected getWebhookInfo=1 and getUpdates=0, got %d / %d", snap.GetWebhookInfoCalls, snap.GetUpdatesCalls)
		}
	})

	t.Run("Unauthorized401_ZeroRetries_NoTokenLeak", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		badClient, err := telegram.NewHTTPClient(telegram.ClientOptions{
			Token:          "9007199254740991:WRONG_TOKEN_SECRET_SHOULD_NOT_LEAK",
			BaseURL:        h.fakeSrv.URL(),
			RequestTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		svc := h.newService(badClient)
		err = svc.Start(context.Background())
		if !errors.Is(err, telegram.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized, got %v", err)
		}
		assertNoSecretLeak(t, err, "WRONG_TOKEN_SECRET_SHOULD_NOT_LEAK", m12MarkBotSecret)
		if svc.Ready() {
			t.Fatal("service must not be Ready on 401")
		}
		snap := h.fakeSrv.Audit()
		assertZeroForbiddenAndNegativeOffsets(t, snap)
		if snap.UnauthorizedCalls != 1 || snap.GetUpdatesCalls != 0 {
			t.Fatalf("expected exactly 1 auth attempt (0 retries) and 0 getUpdates, got unauth=%d getUpdates=%d",
				snap.UnauthorizedCalls, snap.GetUpdatesCalls)
		}
	})

	t.Run("PollingConflict409_PreflightAndRuntime_StopImmediately", func(t *testing.T) {
		// Preflight 409
		h1 := newM12Harness(t, m12HarnessOptions{})
		h1.fakeSrv.EnqueueGetMeFault(fakeapi.FaultConflict(""))
		svc1 := h1.newService(nil)
		if err := svc1.Start(context.Background()); !errors.Is(err, telegram.ErrPollingConflict) {
			t.Fatalf("expected preflight ErrPollingConflict, got %v", err)
		}
		if svc1.Ready() {
			t.Fatal("service must not be Ready on preflight 409")
		}
		assertZeroForbiddenAndNegativeOffsets(t, h1.fakeSrv.Audit())

		// Runtime polling 409
		h2 := newM12Harness(t, m12HarnessOptions{})
		h2.fakeSrv.EnqueueGetUpdatesFault(fakeapi.FaultConflict(""))
		svc2 := h2.newService(nil)
		if err := svc2.Start(context.Background()); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		select {
		case fatalErr := <-svc2.Err():
			if !errors.Is(fatalErr, telegram.ErrPollingConflict) {
				t.Fatalf("expected runtime ErrPollingConflict, got %v", fatalErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for fatal 409 error from poller")
		}
		if err := svc2.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown after 409 failed: %v", err)
		}
		if svc2.Ready() {
			t.Fatal("Ready() must be false after runtime 409 conflict")
		}
		snap := h2.fakeSrv.Audit()
		assertZeroForbiddenAndNegativeOffsets(t, snap)
		if snap.GetUpdatesCalls != 1 {
			t.Fatalf("expected exactly 1 getUpdates call before stopping on 409, got %d", snap.GetUpdatesCalls)
		}
	})

	t.Run("WrongDBKeys_FailClosed", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{WrongKeys: true})
		svc := h.newService(nil)
		err := svc.Start(context.Background())
		if !errors.Is(err, store.ErrTargetKeyMismatch) {
			t.Fatalf("expected store.ErrTargetKeyMismatch, got %v", err)
		}
		if svc.Ready() {
			t.Fatal("service must not be Ready with wrong DB keys")
		}
		snap := h.fakeSrv.Audit()
		if snap.GetMeCalls != 0 || snap.GetUpdatesCalls != 0 || snap.ForbiddenCalls != 0 {
			t.Fatalf("wrong DB keys must fail locally before any Telegram API call; got getMe=%d getUpdates=%d forbidden=%d",
				snap.GetMeCalls, snap.GetUpdatesCalls, snap.ForbiddenCalls)
		}
	})

	t.Run("CleanStart_CompatNotes_GracefulShutdown", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{
			NonStrictCompat: true,
			AllowedGroups:   []int64{m12GroupID},
		})
		svc := h.newService(nil)

		compat := svc.CompatInfo()
		if !compat.StrictModeSet || compat.StrictMode {
			t.Fatalf("expected StrictModeSet=true, StrictMode=false; got %+v", compat)
		}
		if !compat.CacheTimeSet || compat.CacheTime != 0 {
			t.Fatalf("expected CacheTimeSet=true, CacheTime=0; got %+v", compat)
		}
		if !compat.EchoLimitSet || compat.EchoLimit != 0 {
			t.Fatalf("expected EchoLimitSet=true, EchoLimit=0; got %+v", compat)
		}
		if !compat.AutoResetCommandsSet || compat.AutoResetCommands {
			t.Fatalf("expected AutoResetCommandsSet=true, AutoResetCommands=false; got %+v", compat)
		}
		notes := strings.Join(svc.CompatNotes(), "\n")
		for _, want := range []string{"strictMode=false", "cacheTime=0", "echoLimit=0", "autoResetCommands=false"} {
			if !strings.Contains(notes, want) {
				t.Fatalf("expected compat note mentioning %q, got:\n%s", want, notes)
			}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if !svc.Ready() {
			t.Fatal("expected Ready() == true after clean Start")
		}
		if svc.BotUser().ID != m12BotID || svc.BotUser().Username != m12BotUsername {
			t.Fatalf("unexpected BotUser: %+v", svc.BotUser())
		}

		// Open one interactive session in an allowlisted group, verify strictMode=false still
		// strictly enforces owner-only (rejecting admin clicking userB's panel),
		// and verify Shutdown clears all in-memory sessions cleanly.
		h.fakeSrv.EnqueueUpdates(groupMessageUpdate(1, 10, m12GroupID, m12TopicID, m12UserBUID, "/ping"))
		snap := waitAudit(t, h.fakeSrv, "initial group /ping panel", func(a fakeapi.AuditSnapshot) bool {
			return len(a.SentMessages) == 1
		})
		if svc.ActiveSessionCount() != 1 {
			t.Fatalf("expected 1 active session, got %d", svc.ActiveSessionCount())
		}
		panel := snap.SentMessages[0]
		btnData := findButtonData(t, panel.Params.ReplyMarkup, "be01")

		// Even with Koipy strictMode=false, admin clicking userB's group panel MUST be rejected!
		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_nonstrict_wrong_owner", m12AdminUID, m12GroupID, "supergroup", m12TopicID, panel.MessageID, btnData))
		snap = waitAudit(t, h.fakeSrv, "wrong owner answer", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1
		})
		if !strings.Contains(snap.AnsweredCallbacks[0].Params.Text, "仅发起人") {
			t.Fatalf("expected owner-only refusal even with strictMode=false, got %q", snap.AnsweredCallbacks[0].Params.Text)
		}
		if snap.EditMessageTextCalls != 0 {
			t.Fatalf("wrong owner click must not edit panel even when strictMode=false; got %d edits", snap.EditMessageTextCalls)
		}

		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		if err := svc.Shutdown(shutCtx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if svc.Ready() {
			t.Fatal("Ready() must be false after Shutdown")
		}
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("Shutdown must clear all active sessions, remaining=%d", svc.ActiveSessionCount())
		}
		assertZeroForbiddenAndNegativeOffsets(t, h.fakeSrv.Audit())
	})
}

// ---------------------------------------------------------------------------
// A16: Trusted Identity, Basic Commands, Target-Bot, UTF-16, Group Privacy & M09 Boundary
// ---------------------------------------------------------------------------

func TestM12_A16_TrustedIdentityAndCommands(t *testing.T) {
	// 1. Unit checks for ExtractMessageActor / ExtractCallbackActor edge cases.
	t.Run("IdentityAdapter_StrictRejections", func(t *testing.T) {
		// Private DM mismatch (chat.id != from.id)
		_, err := telegram.ExtractMessageActor(m12BotID, &telegram.Message{
			MessageID: 1, Date: 100,
			From: &telegram.User{ID: m12UserBUID},
			Chat: telegram.Chat{ID: m12AdminUID, Type: "private"},
		})
		if !errors.Is(err, telegram.ErrNonPersonalActor) {
			t.Fatalf("expected ErrNonPersonalActor on private chat_id!=from.id, got %v", err)
		}

		// Forward & Reply author spoofing: actor MUST be msg.From, never ForwardFrom or ReplyToMessage.From!
		actor, err := telegram.ExtractMessageActor(m12BotID, &telegram.Message{
			MessageID:   2,
			Date:        100,
			From:        &telegram.User{ID: m12GuestUID},
			ForwardFrom: &telegram.User{ID: m12AdminUID},
			ReplyToMessage: &telegram.Message{
				MessageID: 1,
				Date:      90,
				From:      &telegram.User{ID: m12AdminUID},
				Chat:      telegram.Chat{ID: m12GuestUID, Type: "private"},
			},
			Chat: telegram.Chat{ID: m12GuestUID, Type: "private"},
		})
		if err != nil || !actor.Personal || actor.Identity.UserID != m12GuestUID {
			t.Fatalf("spoofed forward/reply must still attribute strictly to msg.From=%d; got %+v, err=%v", m12GuestUID, actor, err)
		}

		// CallbackQuery actor MUST be cq.From, never cq.Message.From (which is the Bot)!
		cbActor, err := telegram.ExtractCallbackActor(m12BotID, &telegram.CallbackQuery{
			ID:   "cb_ok",
			From: &telegram.User{ID: m12UserBUID},
			Message: &telegram.Message{
				MessageID: 50,
				Date:      100,
				From:      &telegram.User{ID: m12BotID, IsBot: true},
				Chat:      telegram.Chat{ID: m12UserBUID, Type: "private"},
			},
		})
		if err != nil || !cbActor.Personal || cbActor.Identity.UserID != m12UserBUID {
			t.Fatalf("expected callback actor userB=%d, got %+v, err=%v", m12UserBUID, cbActor, err)
		}

		// Inline callback & inaccessible message (date == 0) rejected.
		if _, err := telegram.ExtractCallbackActor(m12BotID, &telegram.CallbackQuery{
			ID:              "cb_inline",
			From:            &telegram.User{ID: m12UserBUID},
			InlineMessageID: "inline_123",
		}); !errors.Is(err, telegram.ErrInaccessibleMessage) {
			t.Fatalf("expected ErrInaccessibleMessage for inline callback, got %v", err)
		}
		if _, err := telegram.ExtractCallbackActor(m12BotID, &telegram.CallbackQuery{
			ID:   "cb_inacc",
			From: &telegram.User{ID: m12UserBUID},
			Message: &telegram.Message{
				MessageID: 50,
				Date:      0, // InaccessibleMessage
				Chat:      telegram.Chat{ID: m12UserBUID, Type: "private"},
			},
		}); !errors.Is(err, telegram.ErrInaccessibleMessage) {
			t.Fatalf("expected ErrInaccessibleMessage for date==0 message, got %v", err)
		}
	})

	// 2. End-to-end loopback Bot API verification for all A16 commands & boundaries.
	h := newM12Harness(t, m12HarnessOptions{
		AllowedGroups: []int64{m12GroupID},
	})
	svc := h.newService(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		_ = svc.Shutdown(context.Background())
	}()

	var nextUID int64 = 100
	var nextMID int64 = 1000
	sendAndWaitOne := func(desc string, upd telegram.Update) fakeapi.RecordedSendMessage {
		t.Helper()
		before := h.fakeSrv.Audit().SendMessageCalls
		h.fakeSrv.EnqueueUpdates(upd)
		snap := waitAudit(t, h.fakeSrv, desc, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls >= before+1
		})
		return snap.SentMessages[len(snap.SentMessages)-1]
	}

	// (a) /id in private DM for two >2^53 synthetic UIDs (lossless 64-bit, separate lines, protect_content=true).
	nextUID++
	nextMID++
	idAdmin := sendAndWaitOne("/id admin DM", dmMessageUpdate(nextUID, nextMID, m12AdminUID, "/id"))
	if idAdmin.Params.ChatID != m12AdminUID || !idAdmin.Params.ProtectContent {
		t.Fatalf("expected private DM reply to admin with protect_content=true, got %+v", idAdmin.Params)
	}
	wantAdminID := fmt.Sprintf("用户 ID：%d\n会话 ID：%d", m12AdminUID, m12AdminUID)
	if idAdmin.Params.Text != wantAdminID {
		t.Fatalf("/id admin DM mismatch:\ngot:  %q\nwant: %q", idAdmin.Params.Text, wantAdminID)
	}

	nextUID++
	nextMID++
	idUserB := sendAndWaitOne("/id userB DM", dmMessageUpdate(nextUID, nextMID, m12UserBUID, "/id"))
	wantUserBID := fmt.Sprintf("用户 ID：%d\n会话 ID：%d", m12UserBUID, m12UserBUID)
	if idUserB.Params.Text != wantUserBID {
		t.Fatalf("/id userB DM mismatch:\ngot:  %q\nwant: %q", idUserB.Params.Text, wantUserBID)
	}

	// (b) /id in supergroup topic: shows negative group ID & topic ID, NEVER prints clicker's UID!
	nextUID++
	nextMID++
	idGrp := sendAndWaitOne("/id group topic", groupMessageUpdate(nextUID, nextMID, m12GroupID, m12TopicID, m12UserBUID, "/id"))
	if idGrp.Params.ChatID != m12GroupID || idGrp.Params.MessageThreadID != m12TopicID {
		t.Fatalf("group /id must stay bound to chat=%d thread=%d; got chat=%d thread=%d",
			m12GroupID, m12TopicID, idGrp.Params.ChatID, idGrp.Params.MessageThreadID)
	}
	if !strings.Contains(idGrp.Params.Text, strconv.FormatInt(m12GroupID, 10)) ||
		!strings.Contains(idGrp.Params.Text, strconv.FormatInt(m12TopicID, 10)) {
		t.Fatalf("group /id missing group/topic IDs: %q", idGrp.Params.Text)
	}
	if strings.Contains(idGrp.Params.Text, strconv.FormatInt(m12UserBUID, 10)) {
		t.Fatalf("SECURITY VIOLATION: group /id leaked user UID: %q", idGrp.Params.Text)
	}

	// (c) Anonymous admin (sender_chat AND 1087968824): safe refusal, NEVER synthesizes UID!
	nextUID++
	nextMID++
	anonSenderChat := telegram.Update{
		UpdateID: nextUID,
		Message: &telegram.Message{
			MessageID:       nextMID,
			MessageThreadID: m12TopicID,
			IsTopicMessage:  true,
			Date:            1734000100,
			From:            &telegram.User{ID: m12AdminUID},
			SenderChat:      &telegram.Chat{ID: m12GroupID, Type: "supergroup"},
			Chat:            telegram.Chat{ID: m12GroupID, Type: "supergroup", IsForum: true},
			Text:            "/id",
			Entities:        []telegram.MessageEntity{{Type: "bot_command", Offset: 0, Length: 3}},
		},
	}
	anonResp1 := sendAndWaitOne("anonymous sender_chat /id", anonSenderChat)
	if strings.Contains(anonResp1.Params.Text, strconv.FormatInt(m12AdminUID, 10)) || !strings.Contains(anonResp1.Params.Text, "匿名") {
		t.Fatalf("anonymous sender_chat refusal unexpected: %q", anonResp1.Params.Text)
	}

	nextUID++
	nextMID++
	anonBot108 := telegram.Update{
		UpdateID: nextUID,
		Message: &telegram.Message{
			MessageID: nextMID,
			Date:      1734000101,
			From:      &telegram.User{ID: telegram.GroupAnonymousBotID, IsBot: true},
			Chat:      telegram.Chat{ID: m12GroupID, Type: "supergroup"},
			Text:      "/speed",
			Entities:  []telegram.MessageEntity{{Type: "bot_command", Offset: 0, Length: 6}},
		},
	}
	anonResp2 := sendAndWaitOne("GroupAnonymousBot 1087968824 /speed", anonBot108)
	if !strings.Contains(anonResp2.Params.Text, "匿名") {
		t.Fatalf("expected anonymous refusal for 1087968824, got %q", anonResp2.Params.Text)
	}

	// (d) Channel post, other bot, other-bot @mention, mid-sentence /speed, emoji-prefixed /ping -> ZERO replies!
	beforeSilent := h.fakeSrv.Audit().SendMessageCalls
	nextUID++
	nextMID++
	chanPost := telegram.Update{
		UpdateID: nextUID,
		ChannelPost: &telegram.Message{
			MessageID: nextMID, Date: 1734000102,
			Chat: telegram.Chat{ID: -1009999999999, Type: "channel"},
			Text: "/id",
		},
	}
	nextUID++
	nextMID++
	otherBotMsg := telegram.Update{
		UpdateID: nextUID,
		Message: &telegram.Message{
			MessageID: nextMID, Date: 1734000103,
			From:     &telegram.User{ID: 888888888, IsBot: true},
			Chat:     telegram.Chat{ID: m12GroupID, Type: "supergroup"},
			Text:     "/help",
			Entities: []telegram.MessageEntity{{Type: "bot_command", Offset: 0, Length: 5}},
		},
	}
	nextUID++
	nextMID++
	otherBotMention := groupMessageUpdate(nextUID, nextMID, m12GroupID, 0, m12UserBUID, "/speed@some_other_bot")
	nextUID++
	nextMID++
	midSentence := telegram.Update{
		UpdateID: nextUID,
		Message: &telegram.Message{
			MessageID: nextMID, Date: 1734000105,
			From:     &telegram.User{ID: m12UserBUID},
			Chat:     telegram.Chat{ID: m12UserBUID, Type: "private"},
			Text:     "请帮我看下 /speed 怎么用",
			Entities: []telegram.MessageEntity{{Type: "bot_command", Offset: 6, Length: 6}},
		},
	}
	nextUID++
	nextMID++
	emojiPrefix := telegram.Update{
		UpdateID: nextUID,
		Message: &telegram.Message{
			MessageID: nextMID, Date: 1734000106,
			From:     &telegram.User{ID: m12UserBUID},
			Chat:     telegram.Chat{ID: m12UserBUID, Type: "private"},
			Text:     "🎉 /ping",
			Entities: []telegram.MessageEntity{{Type: "bot_command", Offset: 3, Length: 5}},
		},
	}
	// Sentinel follow-up command to synchronize drain of the 5 silent updates above.
	nextUID++
	nextMID++
	sentinelVer := dmMessageUpdate(nextUID, nextMID, m12GuestUID, "/version")
	h.fakeSrv.EnqueueUpdates(chanPost, otherBotMsg, otherBotMention, midSentence, emojiPrefix, sentinelVer)
	snap := waitAudit(t, h.fakeSrv, "sentinel /version after silent updates", func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls >= beforeSilent+1
	})
	if snap.SendMessageCalls != beforeSilent+1 {
		t.Fatalf("expected strictly 1 reply (only /version) across silent updates, got %d", snap.SendMessageCalls-beforeSilent)
	}
	verText := snap.SentMessages[len(snap.SentMessages)-1].Params.Text
	if !strings.Contains(verText, telegram.KoiGoBotAppVersion) || strings.Contains(strings.ToLower(verText), "windows") || strings.Contains(verText, h.tmpDir) {
		t.Fatalf("/version output invalid or leaked host/path info: %q", verText)
	}

	// (e) /about safe license summary without host OS / paths / config.
	nextUID++
	nextMID++
	aboutMsg := sendAndWaitOne("/about", dmMessageUpdate(nextUID, nextMID, m12GuestUID, "/about"))
	if !strings.Contains(aboutMsg.Params.Text, "BSD-3-Clause") || strings.Contains(aboutMsg.Params.Text, h.tmpDir) {
		t.Fatalf("/about output invalid: %q", aboutMsg.Params.Text)
	}

	// (f) /start bare -> enters /help; /start with args -> clear boundary without echoing arg!
	nextUID++
	nextMID++
	startBareGuest := sendAndWaitOne("/start bare guest", dmMessageUpdate(nextUID, nextMID, m12GuestUID, "/start"))
	for _, forbidden := range []string{m12MarkPrivateRule, m12MarkPrivateURL, m12MarkHiddenBE, m12MarkNoticeBody, "/ping", "management"} {
		if strings.Contains(startBareGuest.Params.Text, forbidden) {
			t.Fatalf("SECURITY VIOLATION: guest /help leaked %q in:\n%s", forbidden, startBareGuest.Params.Text)
		}
	}
	if !strings.Contains(startBareGuest.Params.Text, "未授权访客") || !strings.Contains(startBareGuest.Params.Text, "/id") {
		t.Fatalf("guest /start->/help missing expected guidance:\n%s", startBareGuest.Params.Text)
	}

	nextUID++
	nextMID++
	startArgMsg := sendAndWaitOne("/start with arg", dmMessageUpdate(nextUID, nextMID, m12UserBUID, "/start "+m12MarkStartArg))
	if strings.Contains(startArgMsg.Params.Text, m12MarkStartArg) {
		t.Fatalf("SECURITY VIOLATION: /start echoed raw deep-link argument: %q", startArgMsg.Params.Text)
	}

	// (g) /help for authorized user & admin: dynamic enabled /ping & /notice listed, zero leaks!
	nextUID++
	nextMID++
	helpUserB := sendAndWaitOne("/help userB", dmMessageUpdate(nextUID, nextMID, m12UserBUID, "/help@"+strings.ToUpper(m12BotUsername)))
	if !strings.Contains(helpUserB.Params.Text, "已授权用户") ||
		!strings.Contains(helpUserB.Params.Text, "/ping") ||
		!strings.Contains(helpUserB.Params.Text, "/notice") ||
		!strings.Contains(helpUserB.Params.Text, "可运行语法示例") {
		t.Fatalf("authorized user /help missing dynamic capabilities:\n%s", helpUserB.Params.Text)
	}
	for _, forbidden := range []string{m12MarkPrivateRule, m12MarkPrivateURL, m12MarkHiddenBE, m12MarkNoticeBody, "disabled_probe"} {
		if strings.Contains(helpUserB.Params.Text, forbidden) {
			t.Fatalf("SECURITY VIOLATION: user /help leaked %q:\n%s", forbidden, helpUserB.Params.Text)
		}
	}

	nextUID++
	nextMID++
	helpAdmin := sendAndWaitOne("/help admin", dmMessageUpdate(nextUID, nextMID, m12AdminUID, "/help"))
	if !strings.Contains(helpAdmin.Params.Text, "已授权管理员") {
		t.Fatalf("expected admin role in /help:\n%s", helpAdmin.Params.Text)
	}

	// (h) `@ownbot?d=8` rejected cleanly by M09 without mis-splitting!
	nextUID++
	nextMID++
	atWithQuery := sendAndWaitOne("/speed@ownbot?d=8", dmMessageUpdate(nextUID, nextMID, m12UserBUID, "/speed@"+m12BotUsername+"?d=8"))
	if !strings.Contains(atWithQuery.Params.Text, "@Bot") || atWithQuery.Params.ReplyMarkup != nil {
		t.Fatalf("expected explicit rejection of @ownbot?query without interactive panel, got: %q", atWithQuery.Params.Text)
	}

	// (i) Admin CANNOT read User B's private rule!
	nextUID++
	nextMID++
	adminCrossRule := sendAndWaitOne("admin cross-user private rule", dmMessageUpdate(nextUID, nextMID, m12AdminUID, "/speed "+m12MarkPrivateRule))
	if !strings.Contains(adminCrossRule.Params.Text, "未找到当前本人名下") ||
		strings.Contains(adminCrossRule.Params.Text, m12MarkPrivateRule) ||
		strings.Contains(adminCrossRule.Params.Text, m12MarkPrivateURL) ||
		adminCrossRule.Params.ReplyMarkup != nil {
		t.Fatalf("admin cross-user private rule must be blocked without leaking rule/URL: %q", adminCrossRule.Params.Text)
	}

	// (j) Configured /ping vs disabled /disabled_probe vs absent /full (zero hardcoded logic!) + UTF-16 CJK+emoji args!
	nextUID++
	nextMID++
	utf16Ping := telegram.Update{
		UpdateID: nextUID,
		Message: &telegram.Message{
			MessageID: nextMID, Date: 1734000200,
			From:     &telegram.User{ID: m12AdminUID},
			Chat:     telegram.Chat{ID: m12AdminUID, Type: "private"},
			Text:     "/ping admin_rule 🎉香港节点",
			Entities: []telegram.MessageEntity{{Type: "bot_command", Offset: 0, Length: utf16Len("/ping")}},
		},
	}
	pingPreview := sendAndWaitOne("UTF-16 CJK+emoji /ping preview", utf16Ping)
	if !strings.Contains(pingPreview.Params.Text, "暂未提交") || pingPreview.Params.ReplyMarkup == nil {
		t.Fatalf("expected M09 candidate preview with '暂未提交' and panel for configured /ping, got: %q", pingPreview.Params.Text)
	}
	if strings.Contains(pingPreview.Params.Text, "admin_rule") || strings.Contains(pingPreview.Params.Text, "SYNTH_ADMIN_TOK") {
		t.Fatalf("preview leaked private rule name or URL: %q", pingPreview.Params.Text)
	}

	nextUID++
	nextMID++
	disabledResp := sendAndWaitOne("/disabled_probe", dmMessageUpdate(nextUID, nextMID, m12AdminUID, "/disabled_probe"))
	if !strings.Contains(disabledResp.Params.Text, "禁用") || disabledResp.Params.ReplyMarkup != nil {
		t.Fatalf("expected blocked disabled command, got: %q", disabledResp.Params.Text)
	}

	nextUID++
	nextMID++
	absentFullResp := sendAndWaitOne("/full absent", dmMessageUpdate(nextUID, nextMID, m12AdminUID, "/full"))
	if !strings.Contains(absentFullResp.Params.Text, "未注册") || absentFullResp.Params.ReplyMarkup != nil {
		t.Fatalf("expected /full to be rejected as unregistered (never hardcoded!), got: %q", absentFullResp.Params.Text)
	}

	// (k) Unbound text_only `/notice` delivers TextReplyContent() verbatim in plain text.
	nextUID++
	nextMID++
	noticeResp := sendAndWaitOne("/notice text_only", dmMessageUpdate(nextUID, nextMID, m12GuestUID, "/notice"))
	if noticeResp.Params.Text != m12MarkNoticeBody || noticeResp.Params.ParseMode != "" {
		t.Fatalf("expected plain text_only body %q, got text=%q parse_mode=%q", m12MarkNoticeBody, noticeResp.Params.Text, noticeResp.Params.ParseMode)
	}

	// (l) Group privacy boundary:
	//   1. Non-allowlisted group -> guided to DM (zero auto-DM).
	nextUID++
	nextMID++
	unallowedGrpResp := sendAndWaitOne("non-allowlisted group /test", groupMessageUpdate(nextUID, nextMID, m12OtherGrp, 0, m12UserBUID, "/test"))
	if unallowedGrpResp.Params.ChatID != m12OtherGrp || !strings.Contains(unallowedGrpResp.Params.Text, "群聊测试默认关闭") {
		t.Fatalf("expected group-off guidance in original group, got chat=%d text=%q", unallowedGrpResp.Params.ChatID, unallowedGrpResp.Params.Text)
	}

	//   2. Allowlisted group + unauthorized guest (even though group has inviteGroup grant!) -> rejected.
	nextUID++
	nextMID++
	grpGuestResp := sendAndWaitOne("allowlisted group guest /ping", groupMessageUpdate(nextUID, nextMID, m12GroupID, m12TopicID, m12GuestUID, "/ping"))
	if grpGuestResp.Params.ChatID != m12GroupID || grpGuestResp.Params.MessageThreadID != m12TopicID || !strings.Contains(grpGuestResp.Params.Text, "未获得一般使用授权") {
		t.Fatalf("guest in allowlisted/invite group must be denied personal use: %+v", grpGuestResp.Params)
	}

	//   3. Allowlisted group + authorized user with private rule OR reply document -> guided to DM, no leak, no auto-DM!
	nextUID++
	nextMID++
	grpPrivRule := sendAndWaitOne("allowlisted group private rule", groupMessageUpdate(nextUID, nextMID, m12GroupID, m12TopicID, m12UserBUID, "/speed "+m12MarkPrivateRule))
	if grpPrivRule.Params.ChatID != m12GroupID || !strings.Contains(grpPrivRule.Params.Text, "群聊中不接收私人规则") ||
		strings.Contains(grpPrivRule.Params.Text, m12MarkPrivateRule) {
		t.Fatalf("group private rule must guide to DM without leaking rule name: %+v", grpPrivRule.Params)
	}

	nextUID++
	nextMID++
	grpReplyDoc := groupMessageUpdate(nextUID, nextMID, m12GroupID, m12TopicID, m12UserBUID, "/test")
	grpReplyDoc.Message.ReplyToMessage = &telegram.Message{
		MessageID: 55, Date: 1734000050,
		Chat: telegram.Chat{ID: m12GroupID, Type: "supergroup"},
		Document: &telegram.Document{
			FileID:       "fid_synth_doc",
			FileUniqueID: "fuid_synth_doc",
			FileName:     m12MarkReplyFile,
			FileSize:     256,
		},
	}
	grpReplyDocResp := sendAndWaitOne("allowlisted group reply document", grpReplyDoc)
	if grpReplyDocResp.Params.ChatID != m12GroupID || !strings.Contains(grpReplyDocResp.Params.Text, "群聊中不接收私人规则、回复文档") ||
		strings.Contains(grpReplyDocResp.Params.Text, m12MarkReplyFile) {
		t.Fatalf("group reply document must guide to DM without leaking filename: %+v", grpReplyDocResp.Params)
	}

	//   4. Allowlisted group + authorized user bare /ping -> sanitized public preview bound to original topic!
	nextUID++
	nextMID++
	grpAllowedPreview := sendAndWaitOne("allowlisted group bare /ping", groupMessageUpdate(nextUID, nextMID, m12GroupID, m12TopicID, m12UserBUID, "/ping"))
	if grpAllowedPreview.Params.ChatID != m12GroupID || grpAllowedPreview.Params.MessageThreadID != m12TopicID ||
		!strings.Contains(grpAllowedPreview.Params.Text, "暂未提交") || grpAllowedPreview.Params.ReplyMarkup == nil {
		t.Fatalf("expected sanitized group topic preview, got: %+v", grpAllowedPreview.Params)
	}

	// Verify 0 forbidden methods (0 getFile, 0 sendPhoto, 0 sendDocument, 0 deleteWebhook, 0 setMyCommands),
	// 0 tasks created in SQLite, and 0 quota reserved/used for both admin and userB!
	assertZeroForbiddenAndNegativeOffsets(t, h.fakeSrv.Audit())
	today := time.Now().UTC().Format("2006-01-02")
	for _, uid := range []int64{m12AdminUID, m12UserBUID} {
		subj, err := h.authorizer.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind:     access.TelegramActorPersonal,
			UserID:   uid,
			ChatID:   uid,
			ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !subj.Exists {
			t.Fatalf("ResolveSubject(%d): %v", uid, err)
		}
		tasks, _, _, _, err := h.st.ListTasks(ctx, subj.OwnerID, 10, false, 0, "")
		if err != nil {
			t.Fatalf("ListTasks: %v", err)
		}
		if len(tasks) != 0 {
			t.Fatalf("M12 must create 0 scheduler tasks for %d, found %d", uid, len(tasks))
		}
		q, err := h.st.GetQuotaDaily(ctx, subj.OwnerID, today)
		if err != nil {
			t.Fatalf("GetQuotaDaily: %v", err)
		}
		if q.NodesReserved != 0 || q.NodesUsed != 0 || q.WorkReserved != 0 || q.WorkUsed != 0 {
			t.Fatalf("M12 must consume 0 quota for %d, got %+v", uid, q)
		}
	}
}

// ---------------------------------------------------------------------------
// A17: Safe Poller, Offset/Reset/429/Disconnect, Strict Multi-Page Session,
//      Wrong-User/Stale/Cross-Scope/Expired/Forged/DoubleClick/Parallel/Restart & Zero-Leak Audit
// ---------------------------------------------------------------------------

func TestM12_A17_PollerCursorAndSessionLifecycle(t *testing.T) {
	t.Run("Poller_SkippedIDs_Empty_Duplicate_TransientFaults_429_And_PostIdleReset", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		svc := h.newService(nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() {
			_ = svc.Shutdown(context.Background())
		}()

		// 1. Skipped update IDs [100, 105, 110] + unsupported edited_message 107.
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(100, 2001, m12GuestUID, "/version"),
			dmMessageUpdate(105, 2002, m12GuestUID, "/about"),
			telegram.Update{
				UpdateID: 107,
				EditedMessage: &telegram.Message{
					MessageID: 2002, Date: 1734000010, EditDate: 1734000020,
					From: &telegram.User{ID: m12GuestUID},
					Chat: telegram.Chat{ID: m12GuestUID, Type: "private"},
					Text: "/id",
				},
			},
			dmMessageUpdate(110, 2003, m12GuestUID, "/id"),
		)
		snap := waitAudit(t, h.fakeSrv, "skipped IDs batch", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 111
		})
		if snap.GetUpdatesPayloads[0].Offset != 0 {
			t.Fatalf("initial startup offset must be 0 (never negative/dropping backlog), got %d", snap.GetUpdatesPayloads[0].Offset)
		}

		// 2. Empty batch -> offset stays 111.
		h.fakeSrv.EnqueueGetUpdatesResponse(fakeapi.GetUpdatesResponse{Updates: []telegram.Update{}})
		// 3. Duplicate batch [100, 105, 110] -> ZERO new SendMessage calls, offset stays 111!
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(100, 2001, m12GuestUID, "/version"),
			dmMessageUpdate(105, 2002, m12GuestUID, "/about"),
			dmMessageUpdate(110, 2003, m12GuestUID, "/id"),
		)
		// 4. Transient TCP disconnect + 502 Bad Gateway + 429 Retry-After(1s) -> recover cleanly!
		h.fakeSrv.EnqueueGetUpdatesFault(fakeapi.FaultDropConnection())
		h.fakeSrv.EnqueueGetUpdatesFault(fakeapi.FaultBadGateway())
		h.fakeSrv.EnqueueGetUpdatesFault(fakeapi.FaultRateLimit(1))
		// 5. Post-idle re-randomized unseen update IDs [12, 13] (< 111!) -> processed & cursor resets to 14!
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(12, 2012, m12GuestUID, "/version"),
			dmMessageUpdate(13, 2013, m12GuestUID, "/about"),
		)

		snap = waitAudit(t, h.fakeSrv, "recovery + post-idle reset", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 5 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 14
		})
		if snap.SendMessageCalls != 5 {
			t.Fatalf("expected exactly 5 SendMessage calls (3 initial + 0 dup + 2 post-reset), got %d", snap.SendMessageCalls)
		}

		// Verify persisted cursor reflects reset to next_offset=14, last_update_id=13.
		cur, found, err := h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 14 || cur.LastUpdateID != 13 {
			t.Fatalf("expected persisted cursor next_offset=14 last_update_id=13, got found=%t %+v err=%v", found, cur, err)
		}
		stats := svc.Stats()
		if stats.UpdatesDeduped < 3 || stats.UpdatesIgnored < 1 {
			t.Fatalf("expected deduped>=3 and ignored>=1, got %+v", stats)
		}

		// 6. Same origin_message_id delivered under a DIFFERENT update_id -> strictly ONE session;
		//    NEW origin_message_id with identical text -> SECOND independent session!
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(14, 3001, m12UserBUID, "/test"),
			dmMessageUpdate(15, 3001, m12UserBUID, "/test"), // duplicate origin_message_id 3001!
			dmMessageUpdate(16, 3002, m12UserBUID, "/test"), // brand new origin_message_id 3002!
		)
		waitAudit(t, h.fakeSrv, "origin_message_id dedup + parallel new message", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 7 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 17
		})
		// Gracefully drain in-flight handlers before asserting final session stats (no race with HTTP response return).
		if err := svc.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if svc.Stats().SessionsCreated != 2 {
			t.Fatalf("expected strictly 2 sessions (1 deduped by origin_message_id + 1 new message), got %d", svc.Stats().SessionsCreated)
		}
		assertZeroForbiddenAndNegativeOffsets(t, h.fakeSrv.Audit())
	})

	t.Run("Interactive_3Pages_StrictRejections_DoubleClick_Expiry_Restart_And_ZeroLeakAudit", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{
			AllowedGroups: []int64{m12GroupID},
			ExtraBackends: 18, // 3 pages at page size 8 (8, 8, 2)
			SessionTTL:    10 * time.Minute,
			ConfirmTTL:    2 * time.Minute,
			DraftMaxTTL:   30 * time.Minute,
		})
		svc := h.newService(nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}

		var updID int64 = 500
		nextUpd := func() int64 {
			updID++
			return updID
		}

		// Create 2 parallel independent sessions for userB in DM + 1 topic session in allowlisted group.
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(nextUpd(), 4001, m12UserBUID, "/test"),
			dmMessageUpdate(nextUpd(), 4002, m12UserBUID, "/test"),
			groupMessageUpdate(nextUpd(), 4003, m12GroupID, m12TopicID, m12UserBUID, "/ping"),
		)
		snap := waitAudit(t, h.fakeSrv, "3 parallel sessions", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3
		})
		if svc.ActiveSessionCount() != 3 {
			t.Fatalf("expected 3 active sessions, got %d", svc.ActiveSessionCount())
		}

		var sess1Panel, sess2Panel, grpPanel fakeapi.RecordedSendMessage
		for _, m := range snap.SentMessages {
			switch {
			case m.Params.ChatID == m12GroupID:
				grpPanel = m
			case m.Params.ReplyParameters != nil && m.Params.ReplyParameters.MessageID == 4001:
				sess1Panel = m
			case m.Params.ReplyParameters != nil && m.Params.ReplyParameters.MessageID == 4002:
				sess2Panel = m
			}
		}
		if sess1Panel.MessageID == 0 || sess2Panel.MessageID == 0 || grpPanel.MessageID == 0 {
			t.Fatalf("failed to locate all 3 session panels: s1=%d s2=%d grp=%d", sess1Panel.MessageID, sess2Panel.MessageID, grpPanel.MessageID)
		}
		if strings.Contains(sess1Panel.Params.Text, m12MarkHiddenBE) {
			t.Fatalf("hidden backend %q must never appear in candidate list", m12MarkHiddenBE)
		}
		if !strings.Contains(sess1Panel.Params.Text, "第 1/3 页") {
			t.Fatalf("expected 3-page pagination header on page 1, got:\n%s", sess1Panel.Params.Text)
		}

		// §2.4 Unquoted text input guard with 2 active awaiting-input DM sessions: MUST NOT guess!
		beforeMsg := h.fakeSrv.Audit().SendMessageCalls
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(nextUpd(), 4010, m12UserBUID, m12MarkDMInput))
		snap = waitAudit(t, h.fakeSrv, "ambiguous unquoted DM text refusal", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeMsg+1
		})
		refuseText := snap.SentMessages[len(snap.SentMessages)-1].Params.Text
		if !strings.Contains(refuseText, "多个待补充输入") || strings.Contains(refuseText, m12MarkDMInput) {
			t.Fatalf("expected ambiguity refusal without echoing raw text, got: %q", refuseText)
		}

		// Quoted reply to sess1Panel MUST bind to Session 1 cleanly without echoing raw text!
		beforeMsg = h.fakeSrv.Audit().SendMessageCalls
		quotedInput := dmMessageUpdate(nextUpd(), 4011, m12UserBUID, m12MarkDMInput)
		quotedInput.Message.ReplyToMessage = &telegram.Message{
			MessageID: sess1Panel.MessageID,
			Date:      1734000001,
			Chat:      telegram.Chat{ID: m12UserBUID, Type: "private"},
		}
		h.fakeSrv.EnqueueUpdates(quotedInput)
		snap = waitAudit(t, h.fakeSrv, "quoted DM text bound to sess1", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeMsg+1
		})
		ackText := snap.SentMessages[len(snap.SentMessages)-1].Params.Text
		if !strings.Contains(ackText, "已收到补充输入") || strings.Contains(ackText, m12MarkDMInput) {
			t.Fatalf("quoted DM text acknowledgement unexpected or leaked raw text: %q", ackText)
		}

		// Helper to click a button and assert <1s callback answer latency + 1 edit.
		clickAndEdit := func(desc, cbID string, chatID int64, chatType string, threadID, panelMsgID int64, data string) fakeapi.RecordedEditMessage {
			t.Helper()
			beforeAns := h.fakeSrv.Audit().AnswerCallbackCalls
			beforeEdit := h.fakeSrv.Audit().EditMessageTextCalls
			start := time.Now()
			h.fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), cbID, m12UserBUID, chatID, chatType, threadID, panelMsgID, data))
			ansSnap := waitAudit(t, h.fakeSrv, desc+" answer", func(a fakeapi.AuditSnapshot) bool {
				return a.AnswerCallbackCalls >= beforeAns+1
			})
			latency := time.Since(start)
			if latency >= time.Second {
				t.Fatalf("%s: callback answer latency %s exceeded 1s limit", desc, latency)
			}
			lastAns := ansSnap.AnsweredCallbacks[len(ansSnap.AnsweredCallbacks)-1]
			if lastAns.Params.CacheTime != 0 {
				t.Fatalf("%s: expected answerCallbackQuery cache_time=0, got %d", desc, lastAns.Params.CacheTime)
			}
			editSnap := waitAudit(t, h.fakeSrv, desc+" edit", func(a fakeapi.AuditSnapshot) bool {
				return a.EditMessageTextCalls >= beforeEdit+1
			})
			return editSnap.EditedMessages[len(editSnap.EditedMessages)-1]
		}

		// 3-page pagination walkthrough on Session 1:
		// Page 1: toggle be01 -> Next (Page 2) -> toggle be10 -> Next (Page 3) -> toggle be18 -> Prev (Page 2) -> Clear -> toggle be09 -> Review -> Back -> Review
		staleRev1Btn := findButtonData(t, sess1Panel.Params.ReplyMarkup, "be01")
		ed := clickAndEdit("toggle be01 on p1", "cb_p1_be01", m12UserBUID, "private", 0, sess1Panel.MessageID, staleRev1Btn)
		if !strings.Contains(ed.Params.Text, "已选项目（1）：be01") {
			t.Fatalf("expected be01 selected, got:\n%s", ed.Params.Text)
		}

		ed = clickAndEdit("next to p2", "cb_next_p2", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "下一页"))
		if !strings.Contains(ed.Params.Text, "第 2/3 页") {
			t.Fatalf("expected page 2/3, got:\n%s", ed.Params.Text)
		}

		ed = clickAndEdit("toggle be10 on p2", "cb_p2_be10", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "be10"))
		ed = clickAndEdit("next to p3", "cb_next_p3", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "下一页"))
		if !strings.Contains(ed.Params.Text, "第 3/3 页") {
			t.Fatalf("expected page 3/3, got:\n%s", ed.Params.Text)
		}

		ed = clickAndEdit("toggle be18 on p3", "cb_p3_be18", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "be18"))
		ed = clickAndEdit("prev to p2", "cb_prev_p2", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "上一页"))
		if !strings.Contains(ed.Params.Text, "已选项目（3）：be01、be10、be18") {
			t.Fatalf("expected preserved cross-page order 'be01、be10、be18', got:\n%s", ed.Params.Text)
		}

		ed = clickAndEdit("clear selection", "cb_clear", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "清空"))
		if !strings.Contains(ed.Params.Text, "已选项目：0") {
			t.Fatalf("expected cleared selection, got:\n%s", ed.Params.Text)
		}

		ed = clickAndEdit("toggle be09", "cb_p2_be09", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "be09"))
		ed = clickAndEdit("review step", "cb_review_1", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "下一步"))
		if !strings.Contains(ed.Params.Text, "候选预览确认") {
			t.Fatalf("expected awaiting_confirm panel, got:\n%s", ed.Params.Text)
		}

		ed = clickAndEdit("back to selecting", "cb_back", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "返回上一步"))
		if !strings.Contains(ed.Params.Text, "第 2/3 页") {
			t.Fatalf("expected return to selecting page 2/3, got:\n%s", ed.Params.Text)
		}

		ed = clickAndEdit("review step 2", "cb_review_2", m12UserBUID, "private", 0, sess1Panel.MessageID, findButtonData(t, ed.Params.ReplyMarkup, "下一步"))
		confirmBtnData := findButtonData(t, ed.Params.ReplyMarkup, "确认预览")

		// Strict Rejection Paths (ALL MUST answer callback promptly AND leave panel untouched: 0 edits!).
		assertRejectedClick := func(desc string, upd telegram.Update, wantSubstr string) {
			t.Helper()
			beforeAns := h.fakeSrv.Audit().AnswerCallbackCalls
			beforeEdit := h.fakeSrv.Audit().EditMessageTextCalls
			start := time.Now()
			h.fakeSrv.EnqueueUpdates(upd)
			s := waitAudit(t, h.fakeSrv, desc, func(a fakeapi.AuditSnapshot) bool {
				return a.AnswerCallbackCalls >= beforeAns+1
			})
			if time.Since(start) >= time.Second {
				t.Fatalf("%s: rejection callback answer exceeded 1s", desc)
			}
			ans := s.AnsweredCallbacks[len(s.AnsweredCallbacks)-1].Params
			if ans.CacheTime != 0 {
				t.Fatalf("%s: expected cache_time=0, got %d", desc, ans.CacheTime)
			}
			if !strings.Contains(ans.Text, wantSubstr) {
				t.Fatalf("%s: expected answer containing %q, got %q", desc, wantSubstr, ans.Text)
			}
			if s.EditMessageTextCalls != beforeEdit {
				t.Fatalf("%s: rejected click mutated panel! edits %d -> %d", desc, beforeEdit, s.EditMessageTextCalls)
			}
		}

		// (1) Wrong user in group (Admin clicking User B's group panel button) -> private answer only, panel untouched!
		grpBtnData := findButtonData(t, grpPanel.Params.ReplyMarkup, "be01")
		assertRejectedClick("wrong user in group",
			callbackUpdate(nextUpd(), "cb_wrong_user_group", m12AdminUID, m12GroupID, "supergroup", m12TopicID, grpPanel.MessageID, grpBtnData),
			"仅发起人")

		// (1b) Forged private DM cross-user (chat.id != from.id) -> rejected by trusted identity adapter, panel untouched!
		assertRejectedClick("forged private dm cross-user",
			callbackUpdate(nextUpd(), "cb_wrong_user_dm", m12AdminUID, m12UserBUID, "private", 0, sess1Panel.MessageID, confirmBtnData),
			"不可核验")

		// (2) Stale revision button (from rev 1) -> rejected, panel untouched!
		assertRejectedClick("stale revision",
			callbackUpdate(nextUpd(), "cb_stale_rev", m12UserBUID, m12UserBUID, "private", 0, sess1Panel.MessageID, staleRev1Btn),
			"按钮已过期")

		// (3) Cross-chat click (same owner, wrong chat ID) -> rejected, panel untouched!
		assertRejectedClick("cross-chat",
			callbackUpdate(nextUpd(), "cb_cross_chat", m12UserBUID, m12GroupID, "supergroup", 0, sess1Panel.MessageID, confirmBtnData),
			"跨聊天")

		// (4) Cross-topic click on group topic session (same owner, same group, different message_thread_id)!
		assertRejectedClick("cross-topic",
			callbackUpdate(nextUpd(), "cb_cross_topic", m12UserBUID, m12GroupID, "supergroup", m12OtherTop, grpPanel.MessageID, grpBtnData),
			"跨话题")

		// (5) Forged callback_data (tampered MAC) -> rejected, panel untouched!
		tampered := confirmBtnData[:len(confirmBtnData)-1] + "X"
		if tampered == confirmBtnData {
			tampered = confirmBtnData[:len(confirmBtnData)-1] + "Y"
		}
		assertRejectedClick("forged callback_data",
			callbackUpdate(nextUpd(), "cb_forged", m12UserBUID, m12UserBUID, "private", 0, sess1Panel.MessageID, tampered),
			"无效")

		// (6) Inaccessible message (Date == 0) and inline callback -> rejected & promptly answered!
		assertRejectedClick("inaccessible message",
			telegram.Update{
				UpdateID: nextUpd(),
				CallbackQuery: &telegram.CallbackQuery{
					ID:   "cb_inaccessible",
					From: &telegram.User{ID: m12UserBUID},
					Message: &telegram.Message{
						MessageID: sess1Panel.MessageID,
						Date:      0,
						Chat:      telegram.Chat{ID: m12UserBUID, Type: "private"},
					},
					Data: confirmBtnData,
				},
			},
			"不可核验")
		assertRejectedClick("inline callback",
			telegram.Update{
				UpdateID: nextUpd(),
				CallbackQuery: &telegram.CallbackQuery{
					ID:              "cb_inline_rej",
					From:            &telegram.User{ID: m12UserBUID},
					InlineMessageID: "inline_msg_99",
					Data:            confirmBtnData,
				},
			},
			"不可核验")

		// (7) Duplicate callback_query.id (`m12MarkCallbackID`) -> first rejected as wrong-user in group, second immediately deduped!
		assertRejectedClick("first callback id seed",
			callbackUpdate(nextUpd(), m12MarkCallbackID, m12AdminUID, m12GroupID, "supergroup", m12TopicID, grpPanel.MessageID, grpBtnData),
			"仅发起人")
		assertRejectedClick("duplicate callback_query.id",
			callbackUpdate(nextUpd(), m12MarkCallbackID, m12UserBUID, m12UserBUID, "private", 0, sess1Panel.MessageID, confirmBtnData),
			"重复回调")

		// (8) Concurrent double-click on Confirm (2 DIFFERENT callback_query.ids, SAME rev, SAME batch!):
		//     Strictly ONE wins awaiting_confirm -> confirming -> confirmed_preview!
		beforeAns := h.fakeSrv.Audit().AnswerCallbackCalls
		beforeEdit := h.fakeSrv.Audit().EditMessageTextCalls
		h.fakeSrv.EnqueueUpdates(
			callbackUpdate(nextUpd(), "cb_confirm_race_1", m12UserBUID, m12UserBUID, "private", 0, sess1Panel.MessageID, confirmBtnData),
			callbackUpdate(nextUpd(), "cb_confirm_race_2", m12UserBUID, m12UserBUID, "private", 0, sess1Panel.MessageID, confirmBtnData),
		)
		dblSnap := waitAudit(t, h.fakeSrv, "concurrent confirm double-click", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls >= beforeAns+2 && a.EditMessageTextCalls >= beforeEdit+1
		})
		// Give any stray goroutine a moment and verify strictly 1 confirmation edit happened.
		time.Sleep(50 * time.Millisecond)
		dblSnap = h.fakeSrv.Audit()
		if svc.Stats().SessionsConfirmed != 1 {
			t.Fatalf("expected strictly 1 confirmed preview transition on double-click, got %d", svc.Stats().SessionsConfirmed)
		}
		if dblSnap.EditMessageTextCalls != beforeEdit+1 {
			t.Fatalf("expected strictly 1 panel edit on double-click confirm, got %d", dblSnap.EditMessageTextCalls-beforeEdit)
		}
		confirmedEdit := dblSnap.EditedMessages[len(dblSnap.EditedMessages)-1]
		if !strings.Contains(confirmedEdit.Params.Text, "已确认候选预览 · 暂未提交") || confirmedEdit.Params.ReplyMarkup != nil {
			t.Fatalf("confirmed preview panel mismatch: text=%q markup=%+v", confirmedEdit.Params.Text, confirmedEdit.Params.ReplyMarkup)
		}

		// Verify Session 1 persisted receipt has confirmed_preview + LogicalKeyHash.
		tok1, ok := telegram.VerifyCallbackToken(config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback), m12BotID, confirmBtnData)
		if !ok {
			t.Fatal("failed to verify own confirm token")
		}
		rec1, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok1.SessionID)
		if err != nil || !found || rec1.State != store.TelegramSessionStateConfirmedPreview || rec1.LogicalKeyHash == "" {
			t.Fatalf("expected persisted confirmed_preview receipt with logical_key_hash, got found=%t %+v err=%v", found, rec1, err)
		}

		// (9) Real-clock TTL expiry on parallel Session 2 (advance test clock past SessionTTL!).
		sess2Btn := findButtonData(t, sess2Panel.Params.ReplyMarkup, "be01")
		h.clock.Advance(11 * time.Minute)
		assertRejectedClick("expired button via real-clock check",
			callbackUpdate(nextUpd(), "cb_sess2_expired", m12UserBUID, m12UserBUID, "private", 0, sess2Panel.MessageID, sess2Btn),
			"会话已过期")
		tok2, _ := telegram.VerifyCallbackToken(config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback), m12BotID, sess2Btn)
		rec2, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok2.SessionID)
		if err != nil || !found || rec2.State != store.TelegramSessionStateExpired {
			t.Fatalf("expected persisted expired state for sess2, got found=%t %+v err=%v", found, rec2, err)
		}

		// (10) Process restart invalidating uncommitted sessions (grpPanel is still uncommitted!).
		//      Reset clock for a fresh uncommitted session before shutdown so it is not expired, only uncommitted.
		h.clock.Advance(1 * time.Second)
		beforeRestartSend := h.fakeSrv.Audit().SendMessageCalls
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(nextUpd(), 4099, m12UserBUID, "/test"))
		rsSnap := waitAudit(t, h.fakeSrv, "pre-restart session 4", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeRestartSend+1
		})
		preRestartPanel := rsSnap.SentMessages[len(rsSnap.SentMessages)-1]
		preRestartBtn := findButtonData(t, preRestartPanel.Params.ReplyMarkup, "be01")
		tokPre, _ := telegram.VerifyCallbackToken(config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback), m12BotID, preRestartBtn)

		// Shut down Service 1 cleanly and start Service 2 on the SAME SQLite DB & HMACRoot!
		if err := svc.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after svc1 shutdown, got %d", svc.ActiveSessionCount())
		}

		svc2 := h.newService(nil)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2 after restart: %v", err)
		}
		defer func() {
			_ = svc2.Shutdown(context.Background())
		}()

		// Confirm startup preflight marked the uncommitted session as restart_invalidated!
		recPre, found, err := h.st.GetTelegramSessionReceipt(ctx, svc2.BotKeyHash(), tokPre.SessionID)
		if err != nil || !found || recPre.State != store.TelegramSessionStateRestartInvalidated {
			t.Fatalf("expected restart_invalidated after restart, got found=%t %+v err=%v", found, recPre, err)
		}

		// Owner clicks pre-restart button -> clear restart/expired reply, panel untouched!
		assertRejectedClick("post-restart owner click",
			callbackUpdate(nextUpd(), "cb_post_restart_owner", m12UserBUID, m12UserBUID, "private", 0, preRestartPanel.MessageID, preRestartBtn),
			"服务已重启")
		// Wrong user clicks pre-restart group button -> owner-only refusal, zero leak!
		assertRejectedClick("post-restart wrong user click",
			callbackUpdate(nextUpd(), "cb_post_restart_other", m12AdminUID, m12GroupID, "supergroup", m12TopicID, grpPanel.MessageID, grpBtnData),
			"仅发起人")

		// (10b) Live zero-time M07 revocation mid-session (never cached across clicks!):
		beforeRevokeSend := h.fakeSrv.Audit().SendMessageCalls
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(nextUpd(), 4120, m12UserBUID, "/test"))
		rvSnap := waitAudit(t, h.fakeSrv, "pre-revoke session", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeRevokeSend+1
		})
		rvPanel := rvSnap.SentMessages[len(rvSnap.SentMessages)-1]
		rvBtn := findButtonData(t, rvPanel.Params.ReplyMarkup, "be01")

		subjBefore, err := h.authorizer.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12UserBUID, ChatID: m12UserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !subjBefore.EffectiveUse {
			t.Fatalf("expected userB active before revoke: %+v err=%v", subjBefore, err)
		}
		if _, err := h.st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID:         "test-portal",
			IdempotencyKey:   "m12-revoke-userB-001",
			TelegramUID:      m12UserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subjBefore.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant revoke: %v", err)
		}
		assertRejectedClick("mid-session live M07 revoke",
			callbackUpdate(nextUpd(), "cb_after_revoke", m12UserBUID, m12UserBUID, "private", 0, rvPanel.MessageID, rvBtn),
			"当前权限已变更或失效")

		// Finalize Service 2 before raw DB + WAL + logs + callbacks secret-leak audit!
		if err := svc2.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc2: %v", err)
		}

		// (11) ZERO-SECRET-LEAK BYTE AUDIT across SQLite DB, WAL (before & after close), logs, and all callback_data!
		finalAudit := h.fakeSrv.Audit()
		assertZeroForbiddenAndNegativeOffsets(t, finalAudit)

		var allCallbackData strings.Builder
		for _, m := range finalAudit.SentMessages {
			if m.Params.ReplyMarkup != nil {
				for _, row := range m.Params.ReplyMarkup.InlineKeyboard {
					for _, btn := range row {
						if len(btn.CallbackData) < 1 || len(btn.CallbackData) > telegram.MaxCallbackDataBytes {
							t.Fatalf("sent callback_data out of bounds: %d bytes", len(btn.CallbackData))
						}
						allCallbackData.WriteString(btn.CallbackData)
						allCallbackData.WriteByte('\n')
					}
				}
			}
		}
		for _, m := range finalAudit.EditedMessages {
			if m.Params.ReplyMarkup != nil {
				for _, row := range m.Params.ReplyMarkup.InlineKeyboard {
					for _, btn := range row {
						if len(btn.CallbackData) < 1 || len(btn.CallbackData) > telegram.MaxCallbackDataBytes {
							t.Fatalf("edited callback_data out of bounds: %d bytes", len(btn.CallbackData))
						}
						allCallbackData.WriteString(btn.CallbackData)
						allCallbackData.WriteByte('\n')
					}
				}
			}
		}

		// Read DB and WAL while DB is still open (capturing WAL contents!) AND after closing.
		dbBytesOpen, err := os.ReadFile(h.dbPath)
		if err != nil {
			t.Fatalf("read db file: %v", err)
		}
		walBytesOpen, _ := os.ReadFile(h.dbPath + "-wal")
		if err := h.st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		dbBytesClosed, err := os.ReadFile(h.dbPath)
		if err != nil {
			t.Fatalf("read closed db file: %v", err)
		}
		logText := h.logBuf.String()
		cbDataText := allCallbackData.String()

		secretMarkers := []string{
			m12BotToken,
			m12MarkBotSecret,
			m12ProxyURL,
			m12MarkProxyPass,
			m12MarkPrivateURL,
			m12MarkPrivateRule,
			m12MarkHiddenBE,
			m12MarkReplyFile,
			m12MarkCallbackID,
			m12MarkDMInput,
			m12MarkStartArg,
			strconv.FormatInt(m12AdminUID, 10),
			strconv.FormatInt(m12UserBUID, 10),
			strconv.FormatInt(m12GuestUID, 10),
			strconv.FormatInt(m12GroupID, 10),
		}

		for _, marker := range secretMarkers {
			mb := []byte(marker)
			if bytes.Contains(dbBytesOpen, mb) || bytes.Contains(dbBytesClosed, mb) {
				t.Fatalf("SECRET/PII LEAK: marker %q found in raw SQLite DB file!", marker)
			}
			if len(walBytesOpen) > 0 && bytes.Contains(walBytesOpen, mb) {
				t.Fatalf("SECRET/PII LEAK: marker %q found in raw SQLite WAL file!", marker)
			}
			if strings.Contains(logText, marker) {
				t.Fatalf("SECRET/PII LEAK: marker %q found in service logs:\n%s", marker, logText)
			}
			if strings.Contains(cbDataText, marker) {
				t.Fatalf("SECRET/PII LEAK: marker %q found in callback_data!", marker)
			}
		}
	})
}

func TestM12_VerifierAuditRegressions(t *testing.T) {
	t.Run("CursorNeverRegresses_OutOfOrder_And_MixedBatches", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		svc := h.newService(nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() {
			_ = svc.Shutdown(context.Background())
		}()

		// Case A: Out-of-order batch [105, 102] must process both and keep persisted next_offset == 106 (never 103!).
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(105, 5105, m12GuestUID, "/version"),
			dmMessageUpdate(102, 5102, m12GuestUID, "/about"),
		)
		waitAudit(t, h.fakeSrv, "out-of-order [105, 102]", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 106
		})
		cur, found, err := h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 106 || cur.LastUpdateID != 105 {
			t.Fatalf("out-of-order [105,102] regressed cursor: found=%t %+v err=%v", found, cur, err)
		}

		// Case B: Mixed batch [101, 105] where 101 is unseen (<106) and 105 is already seen.
		// Must process 101, dedup 105, and keep persisted next_offset == 106 (never 102!).
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(101, 5101, m12GuestUID, "/version"),
			dmMessageUpdate(105, 5105, m12GuestUID, "/version"),
		)
		waitAudit(t, h.fakeSrv, "mixed [101, 105]", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 && len(a.GetUpdatesPayloads) >= 3 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 106
		})
		cur, found, err = h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 106 || cur.LastUpdateID != 105 {
			t.Fatalf("mixed [101,105] regressed cursor: found=%t %+v err=%v", found, cur, err)
		}

		// Case C: Genuine post-idle reset batch [12, 13] (ALL unseen and ALL < 106) resets cleanly to 14.
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(12, 5012, m12GuestUID, "/version"),
			dmMessageUpdate(13, 5013, m12GuestUID, "/about"),
		)
		waitAudit(t, h.fakeSrv, "genuine post-idle reset [12, 13]", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 5 && len(a.GetUpdatesPayloads) >= 4 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 14
		})
		cur, found, err = h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 14 || cur.LastUpdateID != 13 {
			t.Fatalf("post-idle reset cursor mismatch: found=%t %+v err=%v", found, cur, err)
		}
	})

	t.Run("PostRestartReceiptLookup_FailClosedOnAuthError", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		ctx := context.Background()

		// Create a second isolated store and close it so M07 Authorizer returns store.ErrStoreClosed,
		// while the Service's main store remains open and returns the persisted restart_invalidated receipt.
		closedDBPath := filepath.Join(h.tmpDir, "private", "closed-auth.db")
		closedSt, err := store.Open(ctx, closedDBPath)
		if err != nil {
			t.Fatalf("open closed store: %v", err)
		}
		if err := closedSt.Close(); err != nil {
			t.Fatalf("close auth store: %v", err)
		}
		brokenAuth, err := access.NewTelegramAuthorizer(closedSt, h.keys, h.cfg.Policy.Access)
		if err != nil {
			t.Fatalf("NewTelegramAuthorizer: %v", err)
		}

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		const sid = "FailClosedSess01"
		if err := h.st.UpsertTelegramSessionReceipt(ctx, store.TelegramSessionReceipt{
			BotKeyHash:     botKeyHash,
			SessionID:      sid,
			OwnerID:        "tg:id_some_owner",
			ScopeHash:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Revision:       2,
			State:          store.TelegramSessionStateRestartInvalidated,
			DeliveryStatus: store.TelegramDeliverySent,
			ExpiresAt:      time.Now().UTC().Add(10 * time.Minute),
		}); err != nil {
			t.Fatalf("seed receipt: %v", err)
		}

		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)
		signedTok, err := telegram.SignCallbackToken(cbSecret, m12BotID, telegram.CallbackToken{
			SessionID: sid,
			Revision:  1,
			Action:    "conf",
		})
		if err != nil {
			t.Fatalf("SignCallbackToken: %v", err)
		}

		svc, err := telegram.NewService(telegram.ServiceOptions{
			Config:     h.cfg,
			Store:      h.st,
			Authorizer: brokenAuth,
			Catalog:    h.catalog,
			Resolver:   h.resolver,
			Client:     h.client,
			Logger:     h.logBuf,
			Clock:      h.clock.Now,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() {
			_ = svc.Shutdown(context.Background())
		}()

		h.fakeSrv.EnqueueUpdates(callbackUpdate(1, "cb_auth_err", m12GuestUID, m12GuestUID, "private", 0, 999, signedTok))
		snap := waitAudit(t, h.fakeSrv, "fail-closed answer on auth error", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1
		})
		got := snap.AnsweredCallbacks[0].Params.Text
		if !strings.Contains(got, "权限校验暂不可用") || strings.Contains(got, "服务已重启") {
			t.Fatalf("expected fail-closed auth error without leaking restart state, got %q", got)
		}
		if snap.EditMessageTextCalls != 0 {
			t.Fatalf("expected 0 panel edits, got %d", snap.EditMessageTextCalls)
		}
	})

	t.Run("FailedPreflight_ZeroSQLiteWrites", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{
			WebhookURL: "https://existing.example.invalid/hook",
		})
		ctx := context.Background()
		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		const sid = "ActivePreFail001"
		if err := h.st.UpsertTelegramSessionReceipt(ctx, store.TelegramSessionReceipt{
			BotKeyHash:     botKeyHash,
			SessionID:      sid,
			OwnerID:        "tg:id_owner_prefail",
			ScopeHash:      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			Revision:       1,
			State:          store.TelegramSessionStateSelecting,
			DeliveryStatus: store.TelegramDeliverySent,
			ExpiresAt:      time.Now().UTC().Add(10 * time.Minute),
		}); err != nil {
			t.Fatalf("seed active receipt: %v", err)
		}

		svc := h.newService(nil)
		if err := svc.Start(ctx); !errors.Is(err, telegram.ErrWebhookActive) {
			t.Fatalf("expected ErrWebhookActive, got %v", err)
		}

		rec, found, err := h.st.GetTelegramSessionReceipt(ctx, botKeyHash, sid)
		if err != nil || !found {
			t.Fatalf("GetTelegramSessionReceipt: found=%t err=%v", found, err)
		}
		if rec.State != store.TelegramSessionStateSelecting || rec.Revision != 1 {
			t.Fatalf("failed preflight must perform ZERO SQLite writes; receipt mutated to state=%q rev=%d", rec.State, rec.Revision)
		}
	})

	t.Run("UncertainInitialSend_RecordsUnknown_And_BlocksBlindResend", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		svc := h.newService(nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}

		// Drop TCP connection on first SendMessage -> uncertain delivery (io.EOF / io.ErrUnexpectedEOF).
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultDropConnection())
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 7001, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "uncertain first SendMessage", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})

		// Wait until worker finishes recording unknown status, then deliver duplicate origin_message_id 7001
		// under a brand new update_id 2 + a sentinel /version update 3 to prove 7001 was NOT blind-resent!
		time.Sleep(50 * time.Millisecond)
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(2, 7001, m12UserBUID, "/test"),
			dmMessageUpdate(3, 7002, m12GuestUID, "/version"),
		)
		snap := waitAudit(t, h.fakeSrv, "sentinel after duplicate uncertain origin_message_id", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 4
		})
		if err := svc.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if snap.SendMessageCalls != 2 {
			t.Fatalf("expected strictly 2 SendMessage calls (1 dropped + 0 blind resend + 1 sentinel /version), got %d", snap.SendMessageCalls)
		}
		// Verify persisted session receipt carries delivery_status == "unknown".
		var deliveryStatus string
		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)
		firstMarkup := snap.SentMessages[0].Params.ReplyMarkup
		btnData := findButtonData(t, firstMarkup, "be01")
		tok, ok := telegram.VerifyCallbackToken(cbSecret, m12BotID, btnData)
		if !ok {
			t.Fatal("failed to verify token from first dropped SendMessage")
		}
		rec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok.SessionID)
		if err != nil || !found {
			t.Fatalf("expected persisted session receipt for uncertain send: found=%t err=%v", found, err)
		}
		deliveryStatus = rec.DeliveryStatus
		if deliveryStatus != store.TelegramDeliveryUnknown {
			t.Fatalf("expected delivery_status=%q on dropped TCP send, got %q", store.TelegramDeliveryUnknown, deliveryStatus)
		}
	})

	t.Run("TimedOutShutdown_NoWaitGroupRace", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		svc := h.newService(nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}

		// Queue rapid updates and immediately call Shutdown with an already-expired deadline.
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(1, 8001, m12GuestUID, "/version"),
			dmMessageUpdate(2, 8002, m12GuestUID, "/about"),
			dmMessageUpdate(3, 8003, m12UserBUID, "/test"),
		)
		expiredCtx, expiredCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer expiredCancel()
		_ = svc.Shutdown(expiredCtx)
		if svc.Ready() {
			t.Fatal("Ready() must be false after timed-out Shutdown")
		}
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("ActiveSessionCount must be 0 after Shutdown, got %d", svc.ActiveSessionCount())
		}
	})
}
