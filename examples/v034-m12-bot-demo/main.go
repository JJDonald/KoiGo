// Command v034-m12-bot-demo runs a self-contained, 100% local loopback demonstration of
// KoiGo v0.3.4 M12 (A15-A17):
//   - M06 isolated trial migration (Plan -> Apply) from examples/koipy-m12-bot.synthetic.yaml
//   - Strict serve config parsing from examples/serve-telegram-m12.synthetic.yaml (default-off
//     with zero Telegram keys AND enabled with M08 management disabled)
//   - A15 startup preflight over real 127.0.0.1 loopback HTTP (active-webhook refusal,
//     wrong-bot-id refusal with 0 forbidden calls, then clean getMe + getWebhookInfo + single
//     RecoverOnStartup)
//   - A16 trusted identity & basic/M09 commands (>2^53 synthetic UIDs, negative synthetic group
//     & forum topic, anonymous admin sender_chat, channel post, other bot, forward spoofing,
//     /start, /help guest vs authorized, /id DM vs group privacy, /version, /about, @ownbot vs
//     @otherbot vs @ownbot?d=8, configured /ping preview, text_only /notice, cross-user private
//     rule refusal, and group private-rule DM guidance)
//   - A17 safe polling & strict button sessions (skipped update IDs, duplicate update batch,
//     429 retry_after recovery, 3-page pagination with next/prev/toggle/clear/back, wrong-user &
//     stale/cross-topic rejections, duplicate callback_query.id dedup, concurrent double-confirm
//     CAS, two parallel independent sessions, and real restart on the same SQLite DB)
//   - Round-1..4 R01-R06 hardening & schema v8 (M12 v7+ tables) verification (private chat topic 77 routing and
//     topic 88 callback/text isolation, cross-restart persistent telegram_origin_receipts dedup
//     with CountTelegramSessionsByScope audit, honest <1s callback acks & 429 panel edit
//     recovery, isolated strict-offset 8-day long-idle offset=0 re-anchor, and
//     telegram_send_backoffs / pre-wait rate_limited support)
//   - Self-checks & zero-leak byte audit across stdout JSON, Bot logs, SQLite DB + WAL, and all
//     callback_data payloads, asserting 0 tasks and 0 quota rows.
//
// Run directly from repository root:
//
//	go run ./examples/v034-m12-bot-demo
//
// Zero pre-configured env vars, zero external network access, zero real tokens.
// Temporary 0700 directory and SQLite files are cleaned up automatically on exit.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	_ "modernc.org/sqlite"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

const (
	demoBotID       int64  = 900000001
	demoBotUsername string = "koigo_m12_synth_bot"
	demoBotToken    string = "900000001:SYNTH_M12_DEMO_BOT_SECRET_7421"

	// Lossless >2^53 synthetic personal UIDs and negative synthetic group / forum topic IDs.
	demoAdminUID     int64 = 9007199254740993
	demoUserUID      int64 = 9007199254740995
	demoGuestUID     int64 = 9007199254740999
	demoGroupID      int64 = -100900719925474
	demoTopicID      int64 = 77
	demoOtherTopicID int64 = 88

	demoDupCallbackID string = "SYNTH_M12_DEMO_DUP_CBQ_01"
	demoNoticeBody    string = "这是仅返回受控纯文本的合成自定义指令（不绑定测速模板、不读取来源、不创建任务）。"

	demoR01Topic88Text string = "SYNTH_M12_R01_TOPIC88_TEXT_UNBOUND"
	demoR01Topic77Text string = "SYNTH_M12_R01_TOPIC77_TEXT_BOUND"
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

type envGuard struct {
	restore []func()
}

func (g *envGuard) set(key, val string) error {
	orig, existed := os.LookupEnv(key)
	g.restore = append(g.restore, func() {
		if existed {
			_ = os.Setenv(key, orig)
		} else {
			_ = os.Unsetenv(key)
		}
	})
	return os.Setenv(key, val)
}

func (g *envGuard) unset(key string) error {
	orig, existed := os.LookupEnv(key)
	g.restore = append(g.restore, func() {
		if existed {
			_ = os.Setenv(key, orig)
		} else {
			_ = os.Unsetenv(key)
		}
	})
	return os.Unsetenv(key)
}

func (g *envGuard) cleanup() {
	for i := len(g.restore) - 1; i >= 0; i-- {
		g.restore[i]()
	}
}

type m12DemoReport struct {
	DemoVersion         string                  `json:"demo_version"`
	LoopbackOnly        bool                    `json:"loopback_only"`
	ExternalNetworkUsed bool                    `json:"external_network_used"`
	RealTokenUsed       bool                    `json:"real_token_used"`
	Migration           migrationReport         `json:"migration"`
	ConfigValidation    configValidationReport  `json:"config_validation"`
	A15Preflight        preflightReport         `json:"a15_preflight"`
	A16CommandMatrix    a16Report               `json:"a16_command_matrix"`
	A17SessionAndPoller a17Report               `json:"a17_session_and_poller"`
	R01R05Hardening     r01r05Report            `json:"r01_r05_hardening"`
	SQLiteAudit         sqliteAuditReport       `json:"sqlite_audit"`
	LeakAudit           leakAuditReport         `json:"leak_audit"`
	CapabilityBoundary  []capabilityBoundaryRow `json:"capability_boundary"`
}

type migrationReport struct {
	SourceConfig           string `json:"source_config"`
	PlanStatus             string `json:"plan_status"`
	ApplyStatus            string `json:"apply_status"`
	SchemaVersion          int    `json:"schema_version"`
	PrivateRulesActive     int    `json:"private_rules_active"`
	StaticNameReservations int    `json:"static_name_reservations"`
}

type configValidationReport struct {
	SourceConfig                   string `json:"source_config"`
	DefaultOffZeroTelegramKeysPass bool   `json:"default_off_zero_telegram_keys_pass"`
	EnabledWithManagementOffPass   bool   `json:"enabled_with_management_off_pass"`
	PrecheckInitializedDBPass      bool   `json:"precheck_initialized_db_pass"`
	ProtectContentDefaultTrue      bool   `json:"protect_content_default_true"`
	AllowlistedGroupBound          bool   `json:"allowlisted_group_bound"`
	PaginationCandidateCount       int    `json:"pagination_candidate_count"`
	HiddenBackendExcluded          bool   `json:"hidden_backend_excluded"`
}

type preflightReport struct {
	ActiveWebhookRefused       bool `json:"active_webhook_refused"`
	WrongBotIDRefused          bool `json:"wrong_bot_id_refused"`
	CleanStartupPassed         bool `json:"clean_startup_passed"`
	Boot1RecoverOnStartupCalls int  `json:"boot1_recover_on_startup_calls"`
	Boot1RecoveredTasks        int  `json:"boot1_recovered_tasks"`
	GetMeCalls                 int  `json:"get_me_calls"`
	GetWebhookInfoCalls        int  `json:"get_webhook_info_calls"`
	ForbiddenCalls             int  `json:"forbidden_calls"`
}

type a16Report struct {
	DMIDOwnUIDAndChatID          bool `json:"dm_id_own_uid_and_chat_id"`
	GroupTopicIDHidesPersonalUID bool `json:"group_topic_id_hides_personal_uid"`
	AnonymousAdminRefused        bool `json:"anonymous_admin_refused"`
	ChannelPostIgnored           bool `json:"channel_post_ignored"`
	OtherBotIgnored              bool `json:"other_bot_ignored"`
	OtherBotMentionIgnored       bool `json:"other_bot_mention_ignored"`
	ForwardSpoofingDefeated      bool `json:"forward_spoofing_defeated"`
	StartBareEntersGuestHelp     bool `json:"start_bare_enters_guest_help"`
	HelpGuestSanitized           bool `json:"help_guest_sanitized"`
	HelpAuthorizedOwnBotMention  bool `json:"help_authorized_own_bot_mention"`
	HelpAdminSanitized           bool `json:"help_admin_sanitized"`
	VersionSanitized             bool `json:"version_sanitized"`
	AboutSanitized               bool `json:"about_sanitized"`
	OwnBotWithQueryRejected      bool `json:"own_bot_with_query_rejected"`
	ConfiguredPingPreviewOnly    bool `json:"configured_ping_preview_only"`
	UnboundTextOnlyNotice        bool `json:"unbound_text_only_notice"`
	AdminOtherPrivateRuleDenied  bool `json:"admin_other_private_rule_denied"`
	GroupPrivateRuleGuidedToDM   bool `json:"group_private_rule_guided_to_dm"`
}

type a17Report struct {
	SkippedIDsOffsetAdvanced       int64   `json:"skipped_ids_offset_advanced"`
	DuplicateBatchDeduped          bool    `json:"duplicate_batch_deduped"`
	RateLimit429Recovered          bool    `json:"rate_limit_429_recovered"`
	PostRecoveryOffset             int64   `json:"post_recovery_offset"`
	ParallelSessionsSameUser       int     `json:"parallel_sessions_same_user"`
	MultiPageTotalPages            int     `json:"multi_page_total_pages"`
	PageSize                       int     `json:"page_size"`
	PaginationFlowPassed           bool    `json:"pagination_flow_passed"`
	WrongUserClickRejected         bool    `json:"wrong_user_click_rejected"`
	StaleRevisionClickRejected     bool    `json:"stale_revision_click_rejected"`
	CrossTopicClickRejected        bool    `json:"cross_topic_click_rejected"`
	DuplicateCallbackIDDeduped     bool    `json:"duplicate_callback_id_deduped"`
	ConcurrentDoubleConfirmSingle  bool    `json:"concurrent_double_confirm_single"`
	ConfirmedReceiptHasLogicalKey  bool    `json:"confirmed_receipt_has_logical_key"`
	ParallelSecondSessionLive      bool    `json:"parallel_second_session_live"`
	RestartInvalidatedPriorSession bool    `json:"restart_invalidated_prior_session"`
	PostRestartOwnerAnswerAccurate bool    `json:"post_restart_owner_answer_accurate"`
	PostRestartWrongUserDenied     bool    `json:"post_restart_wrong_user_denied"`
	Boot2RecoverOnStartupCalls     int     `json:"boot2_recover_on_startup_calls"`
	TotalGetUpdatesCalls           int     `json:"total_get_updates_calls"`
	TotalSendMessageCalls          int     `json:"total_send_message_calls"`
	TotalEditMessageTextCalls      int     `json:"total_edit_message_text_calls"`
	TotalAnswerCallbackCalls       int     `json:"total_answer_callback_calls"`
	ForbiddenCalls                 int     `json:"forbidden_calls"`
	NegativeOffsetCalls            int     `json:"negative_offset_calls"`
	MaxCallbackDataBytes           int     `json:"max_callback_data_bytes"`
	MaxCallbackAnswerLatencyMs     float64 `json:"max_callback_answer_latency_ms"`
	AllCallbackAnswersUnder1s      bool    `json:"all_callback_answers_under_1s"`
	UpdatesDedupedTotal            int64   `json:"updates_deduped_total"`
	UpdatesIgnoredTotal            int64   `json:"updates_ignored_total"`
	CallbacksDedupedTotal          int64   `json:"callbacks_deduped_total"`
	SessionsConfirmedTotal         int64   `json:"sessions_confirmed_total"`
}

type r01r05Report struct {
	SchemaVersion                int   `json:"schema_version"`
	SchemaVersionCurrentVerified bool  `json:"schema_version_current_verified"`
	R01PrivateTopic77Routed      bool  `json:"r01_private_topic_77_routed"`
	R01Topic88CallbackRejected   bool  `json:"r01_topic_88_callback_rejected"`
	R01Topic88CallbackZeroEdits  bool  `json:"r01_topic_88_callback_zero_edits"`
	R01Topic88TextInputNotBound  bool  `json:"r01_topic_88_text_input_not_bound"`
	R01Topic77TextInputBound     bool  `json:"r01_topic_77_text_input_bound"`
	R03CrossRestartZeroNewPanels bool  `json:"r03_cross_restart_zero_new_panels"`
	R03ScopeTotalSessions        int   `json:"r03_scope_total_sessions"`
	R03ScopeConfirmedSessions    int   `json:"r03_scope_confirmed_sessions"`
	R03ScopeDistinctLogicalKeys  int   `json:"r03_scope_distinct_logical_keys"`
	R04HonestCallbackAcks        bool  `json:"r04_honest_callback_acks"`
	R04Edit429Recovered          bool  `json:"r04_edit_429_recovered"`
	R05StrictOffsetMode          bool  `json:"r05_strict_offset_mode"`
	R05FirstPollOffset           int64 `json:"r05_first_poll_offset"`
	R05DroppedBeforeDelivery     int   `json:"r05_dropped_before_delivery"`
	R05Update12Processed         bool  `json:"r05_update_12_processed"`
	R05ReanchoredCursorLastID    int64 `json:"r05_reanchored_cursor_last_id"`
	R05ReanchoredCursorNextOff   int64 `json:"r05_reanchored_cursor_next_offset"`
	R05ForbiddenCalls            int   `json:"r05_forbidden_calls"`
	R05NegativeOffsetCalls       int   `json:"r05_negative_offset_calls"`
}

type sqliteAuditReport struct {
	TasksCount            int   `json:"tasks_count"`
	QuotaDailyRows        int   `json:"quota_daily_rows"`
	UpdateReceiptsCount   int   `json:"update_receipts_count"`
	CallbackReceiptsCount int   `json:"callback_receipts_count"`
	SessionReceiptsCount  int   `json:"session_receipts_count"`
	OriginReceiptsCount   int   `json:"origin_receipts_count"`
	SendBackoffsCount     int   `json:"send_backoffs_count"`
	CursorNextOffset      int64 `json:"cursor_next_offset"`
	CursorLastUpdateID    int64 `json:"cursor_last_update_id"`
}

type leakAuditReport struct {
	Passed             bool     `json:"passed"`
	SurfacesScanned    []string `json:"surfaces_scanned"`
	MarkersChecked     int      `json:"markers_checked"`
	CallbackTokensSeen int      `json:"callback_tokens_seen"`
}

type capabilityBoundaryRow struct {
	Area   string `json:"area"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "v034-m12-bot-demo failed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()

	// Locate repo synthetic configs from repository root.
	koipyPath := filepath.Join("examples", "koipy-m12-bot.synthetic.yaml")
	servePath := filepath.Join("examples", "serve-telegram-m12.synthetic.yaml")
	if _, err := os.Stat(koipyPath); err != nil {
		return fmt.Errorf("run from repository root (missing %s): %w", koipyPath, err)
	}
	if _, err := os.Stat(servePath); err != nil {
		return fmt.Errorf("run from repository root (missing %s): %w", servePath, err)
	}
	absKoipyPath, err := filepath.Abs(koipyPath)
	if err != nil {
		return err
	}

	// Create clean 0700 isolated temp directory (auto-removed on exit).
	tmpDir, err := os.MkdirTemp("", "koigo-v034-m12-demo-*")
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
	dbPath := filepath.Join(privDir, "m12-demo.db")

	// Generate ephemeral random 32-byte keys & distinct synthetic env secrets.
	dataKeyB64, err := randomBase64Key32()
	if err != nil {
		return err
	}
	indexKeyB64, err := randomBase64Key32()
	if err != nil {
		return err
	}
	hmacSecretBytes := make([]byte, 32)
	if _, err := rand.Read(hmacSecretBytes); err != nil {
		return err
	}
	hmacSecret := hex.EncodeToString(hmacSecretBytes)

	const (
		apiDemoTok    = "SYNTH_M12_DEMO_API_TOKEN_7422"
		beATok        = "SYNTH_M12_DEMO_BEA_TOKEN_7423"
		beBTok        = "SYNTH_M12_DEMO_BEB_TOKEN_7424"
		beHiddenTok   = "SYNTH_M12_DEMO_BEH_TOKEN_7425"
		beCTok        = "SYNTH_M12_DEMO_BEC_TOKEN_7426"
		beDTok        = "SYNTH_M12_DEMO_BED_TOKEN_7427"
		beETok        = "SYNTH_M12_DEMO_BEE_TOKEN_7428"
		beFTok        = "SYNTH_M12_DEMO_BEF_TOKEN_7429"
		legacyKoipyTk = "SYNTHETIC_LEGACY_KOIPY_PLACEHOLDER_NEVER_REUSE"
	)

	env := &envGuard{}
	defer env.cleanup()

	// =========================================================================
	// (a) Real M06 Trial Migration (Plan -> Apply) from examples/koipy-m12-bot.synthetic.yaml
	// =========================================================================
	if err := env.set("KOIGO_TEST_DATA_KEY", dataKeyB64); err != nil {
		return err
	}
	if err := env.set("KOIGO_TEST_INDEX_KEY", indexKeyB64); err != nil {
		return err
	}

	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  absKoipyPath,
		TargetPath:  dbPath,
		KeyEnv:      "KOIGO_TEST_DATA_KEY",
		IndexKeyEnv: "KOIGO_TEST_INDEX_KEY",
	})
	if planCode != migrate.ExitOK || planRep.Status != migrate.StatusOK || planRep.PlanID == "" {
		return fmt.Errorf("M06 migrate.Plan failed: code=%d status=%s", planCode, planRep.Status)
	}
	applyRep, applyCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   absKoipyPath,
		TargetPath:   dbPath,
		KeyEnv:       "KOIGO_TEST_DATA_KEY",
		IndexKeyEnv:  "KOIGO_TEST_INDEX_KEY",
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != migrate.ExitOK || applyRep.Status != migrate.ApplyStatusApplied || applyRep.Receipt == nil {
		return fmt.Errorf("M06 migrate.Apply failed: code=%d status=%s", applyCode, applyRep.Status)
	}
	if applyRep.Receipt.PrivateRulesActive != 2 || applyRep.Receipt.StaticNameReservations != 2 {
		return fmt.Errorf("unexpected M06 receipt counts: %+v", applyRep.Receipt)
	}

	// =========================================================================
	// (b) Strict Serve Config Validation from examples/serve-telegram-m12.synthetic.yaml
	// =========================================================================
	serveRaw, err := os.ReadFile(servePath)
	if err != nil {
		return err
	}
	if err := env.set("KOIGO_SERVE_HMAC_SECRET", hmacSecret); err != nil {
		return err
	}
	if err := env.set("KOIGO_API_DEMO_TOKEN", apiDemoTok); err != nil {
		return err
	}
	if err := env.set("KOIGO_BACKEND_BEA_TOKEN", beATok); err != nil {
		return err
	}
	if err := env.set("KOIGO_BACKEND_BEB_TOKEN", beBTok); err != nil {
		return err
	}
	if err := env.set("KOIGO_BACKEND_BEHIDDEN_TOKEN", beHiddenTok); err != nil {
		return err
	}

	// Unset all Telegram secret env vars to prove default-off requires ZERO Telegram keys!
	if err := env.unset("KOIGO_TEST_BOT_TOKEN"); err != nil {
		return err
	}
	if err := env.unset("KOIGO_TEST_DATA_KEY"); err != nil {
		return err
	}
	if err := env.unset("KOIGO_TEST_INDEX_KEY"); err != nil {
		return err
	}

	serveDerivedOff, err := rewriteServePaths(serveRaw, dbPath, absKoipyPath, false)
	if err != nil {
		return err
	}
	cfgOff, err := config.ParseServeConfig(serveDerivedOff, tmpDir)
	if err != nil {
		return fmt.Errorf("default-off ParseServeConfig failed: %w", err)
	}
	if cfgOff.Telegram.Enabled || cfgOff.Management.Enabled || cfgOff.Telegram.Token != "" || cfgOff.Telegram.Keys != nil {
		return fmt.Errorf("default-off serve config unexpectedly enabled telegram or management")
	}

	// Now enable Telegram (management remains OFF!) with ephemeral synthetic Telegram env vars.
	if err := env.set("KOIGO_TEST_BOT_TOKEN", demoBotToken); err != nil {
		return err
	}
	if err := env.set("KOIGO_TEST_DATA_KEY", dataKeyB64); err != nil {
		return err
	}
	if err := env.set("KOIGO_TEST_INDEX_KEY", indexKeyB64); err != nil {
		return err
	}

	serveDerivedOn, err := rewriteServePaths(serveRaw, dbPath, absKoipyPath, true)
	if err != nil {
		return err
	}
	cfgOn, err := config.ParseServeConfig(serveDerivedOn, tmpDir)
	if err != nil {
		return fmt.Errorf("enabled ParseServeConfig failed: %w", err)
	}
	if !cfgOn.Telegram.Enabled || cfgOn.Management.Enabled {
		return fmt.Errorf("expected telegram.enabled=true and management.enabled=false")
	}
	if cfgOn.Telegram.ExpectedBotID != demoBotID || !cfgOn.Telegram.ProtectContent || !cfgOn.Telegram.IsGroupAllowed(demoGroupID) {
		return fmt.Errorf("unexpected resolved telegram config bounds")
	}
	if err := store.PrecheckInitializedTelegramDB(ctx, cfgOn.DBPath, cfgOn.Telegram.Keys); err != nil {
		return fmt.Errorf("PrecheckInitializedTelegramDB failed: %w", err)
	}

	// Build a 6-candidate pagination catalog + strict serve config derived directly from the
	// M12 synthetic samples (adding beC..beF while keeping beHidden hidden and unauthorized)
	// so PageSize: 2 renders 3 real pages (6 sanitized candidate aliases) via M09 + Telegram Service.
	if err := env.set("KOIGO_BACKEND_BEC_TOKEN", beCTok); err != nil {
		return err
	}
	if err := env.set("KOIGO_BACKEND_BED_TOKEN", beDTok); err != nil {
		return err
	}
	if err := env.set("KOIGO_BACKEND_BEE_TOKEN", beETok); err != nil {
		return err
	}
	if err := env.set("KOIGO_BACKEND_BEF_TOKEN", beFTok); err != nil {
		return err
	}

	koipyRaw, err := os.ReadFile(absKoipyPath)
	if err != nil {
		return err
	}
	extCatalogPath := filepath.Join(tmpDir, "koipy-m12-pagination.synthetic.yaml")
	if err := os.WriteFile(extCatalogPath, appendExtraCatalogBackends(koipyRaw), 0o600); err != nil {
		return err
	}
	servePaginationBytes, err := buildSixBackendServeYAML(serveRaw, dbPath, extCatalogPath)
	if err != nil {
		return err
	}
	cfgRun, err := config.ParseServeConfig(servePaginationBytes, tmpDir)
	if err != nil {
		return fmt.Errorf("6-backend ParseServeConfig failed: %w", err)
	}
	if len(cfgRun.Telegram.Policy.Access.AllowedBackends) != 6 {
		return fmt.Errorf("expected 6 allowed backends for 3-page pagination, got %d", len(cfgRun.Telegram.Policy.Access.AllowedBackends))
	}
	for _, b := range cfgRun.Telegram.Policy.Access.AllowedBackends {
		if b == "beHidden" {
			return errors.New("beHidden must never be included in allowed_backends")
		}
	}

	catalog, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: cfgRun.Telegram.CatalogPath})
	if err != nil {
		return fmt.Errorf("LoadStaticCatalog failed: %w", err)
	}

	// Open SQLite store (exclusive lock + additive schema v8 + key check + single RecoverOnStartup).
	st1, err := store.Open(ctx, cfgRun.DBPath)
	if err != nil {
		return fmt.Errorf("store.Open failed: %w", err)
	}
	st1Open := true
	defer func() {
		if st1Open {
			_ = st1.Close()
		}
	}()
	if err := st1.VerifyCryptoKeyRing(ctx, cfgRun.Telegram.Keys); err != nil {
		return fmt.Errorf("VerifyCryptoKeyRing failed: %w", err)
	}
	schemaVer, err := st1.SchemaVersion(ctx)
	if err != nil || schemaVer != store.CurrentSchemaVersion || store.CurrentSchemaVersion < 7 {
		return fmt.Errorf("unexpected schema version %d (want %d, err=%v)", schemaVer, store.CurrentSchemaVersion, err)
	}
	rec1, err := st1.RecoverOnStartup(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("RecoverOnStartup (boot 1) failed: %w", err)
	}
	if rec1.RecoveredTasks != 0 {
		return fmt.Errorf("expected 0 recovered tasks on clean M12 DB, got %d", rec1.RecoveredTasks)
	}

	tgAuth1, err := access.NewTelegramAuthorizer(st1, cfgRun.Telegram.Keys, cfgRun.Telegram.Policy.Access)
	if err != nil {
		return err
	}
	resolver1, err := command.NewResolver(catalog, tgAuth1)
	if err != nil {
		return err
	}

	// =========================================================================
	// (c) A15 Preflight Checks over Real Loopback HTTP (fakeapi.Server + telegram.HTTPClient)
	// =========================================================================
	validMe := telegram.User{
		ID:        demoBotID,
		IsBot:     true,
		FirstName: "KoiGo Synth Bot",
		Username:  demoBotUsername,
	}
	fakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken:         demoBotToken,
		Me:                    validMe,
		BlockWhenEmpty:        true,
		AutoDetectNotModified: true,
	})
	if err != nil {
		return fmt.Errorf("start fakeapi loopback server: %w", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	client, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:   cfgRun.Telegram.Token,
		BaseURL: fakeSrv.URL(),
	})
	if err != nil {
		return fmt.Errorf("telegram.NewHTTPClient: %w", err)
	}

	logBuf := &syncBuffer{}
	makeService := func(st *store.Store, auth *access.TelegramAuthorizer, res *command.Resolver) (*telegram.Service, error) {
		return telegram.NewService(telegram.ServiceOptions{
			Config:         cfgRun.Telegram,
			Store:          st,
			Authorizer:     auth,
			Catalog:        catalog,
			Resolver:       res,
			Client:         client,
			Logger:         logBuf,
			PageSize:       2,
			RetryBaseDelay: 20 * time.Millisecond,
			RetryMaxDelay:  200 * time.Millisecond,
		})
	}

	// Preflight 1: Active webhook MUST refuse polling without calling deleteWebhook/setMyCommands/getFile.
	fakeSrv.SetWebhook(telegram.WebhookInfo{URL: "https://existing-hook.example.invalid/webhook"})
	svcBadWH, err := makeService(st1, tgAuth1, resolver1)
	if err != nil {
		return err
	}
	if err := svcBadWH.Start(ctx); !errors.Is(err, telegram.ErrWebhookActive) {
		return fmt.Errorf("expected ErrWebhookActive during preflight, got %v", err)
	}
	if svcBadWH.Ready() {
		return errors.New("service with active webhook must not be Ready")
	}

	// Preflight 2: Wrong bot ID MUST refuse polling without calling forbidden methods.
	fakeSrv.SetWebhook(telegram.WebhookInfo{})
	fakeSrv.SetMe(telegram.User{ID: 900000999, IsBot: true, FirstName: "Wrong Bot", Username: "wrong_synth_bot"})
	svcBadID, err := makeService(st1, tgAuth1, resolver1)
	if err != nil {
		return err
	}
	if err := svcBadID.Start(ctx); !errors.Is(err, telegram.ErrBotIDMismatch) {
		return fmt.Errorf("expected ErrBotIDMismatch during preflight, got %v", err)
	}
	if svcBadID.Ready() {
		return errors.New("service with mismatched bot ID must not be Ready")
	}
	preFailAudit := fakeSrv.Audit()
	if preFailAudit.ForbiddenCalls != 0 || preFailAudit.GetUpdatesCalls != 0 {
		return fmt.Errorf("failed preflight made forbidden=%d or getUpdates=%d calls", preFailAudit.ForbiddenCalls, preFailAudit.GetUpdatesCalls)
	}

	// Preflight 3: Clean startup with valid getMe + empty getWebhookInfo.
	fakeSrv.SetMe(validMe)
	svc1, err := makeService(st1, tgAuth1, resolver1)
	if err != nil {
		return err
	}
	if err := svc1.Start(ctx); err != nil {
		return fmt.Errorf("clean svc1.Start failed: %w", err)
	}
	svc1Active := true
	defer func() {
		if svc1Active {
			shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = svc1.Shutdown(shCtx)
		}
	}()
	if !svc1.Ready() || svc1.BotUser().ID != demoBotID || svc1.BotUser().Username != demoBotUsername {
		return errors.New("clean startup failed readiness or verified bot identity check")
	}
	preflightSnap := fakeSrv.Audit()
	if preflightSnap.ForbiddenCalls != 0 || preflightSnap.GetMeCalls < 3 || preflightSnap.GetWebhookInfoCalls < 2 {
		return fmt.Errorf("unexpected preflight audit counts: %+v", preflightSnap)
	}

	// =========================================================================
	// (d) A16 Identity, Commands & Chat Scope over Real Loopback HTTP
	// =========================================================================
	var updID int64 = 10
	var msgID int64 = 2000
	nextUpd := func() int64 { updID++; return updID }
	nextMsg := func() int64 { msgID++; return msgID }

	sendAndWaitOne := func(desc string, u telegram.Update) (fakeapi.RecordedSendMessage, error) {
		before := fakeSrv.Audit().SendMessageCalls
		fakeSrv.EnqueueUpdates(u)
		snap, wErr := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls >= before+1
		})
		if wErr != nil {
			return fakeapi.RecordedSendMessage{}, fmt.Errorf("%s: %w", desc, wErr)
		}
		if snap.SendMessageCalls != before+1 {
			return fakeapi.RecordedSendMessage{}, fmt.Errorf("%s: expected 1 sendMessage, got %d", desc, snap.SendMessageCalls-before)
		}
		return snap.SentMessages[len(snap.SentMessages)-1], nil
	}

	// 1. DM /id for admin (>2^53) and regular user (>2^53).
	adminIDMsg, err := sendAndWaitOne("admin DM /id", dmUpdate(nextUpd(), nextMsg(), demoAdminUID, "/id"))
	if err != nil {
		return err
	}
	userIDMsg, err := sendAndWaitOne("user DM /id", dmUpdate(nextUpd(), nextMsg(), demoUserUID, "/id"))
	if err != nil {
		return err
	}
	if !strings.Contains(adminIDMsg.Params.Text, strconv.FormatInt(demoAdminUID, 10)) ||
		!strings.Contains(userIDMsg.Params.Text, strconv.FormatInt(demoUserUID, 10)) ||
		!strings.Contains(userIDMsg.Params.Text, "会话 ID") {
		return errors.New("DM /id did not return lossless 64-bit UID and ChatID")
	}

	// 2. Group + Forum Topic /id hides personal UID and shows group ID + topic ID + DM guidance.
	grpIDMsg, err := sendAndWaitOne("group topic /id", groupUpdate(nextUpd(), nextMsg(), demoGroupID, demoTopicID, demoUserUID, "/id"))
	if err != nil {
		return err
	}
	if grpIDMsg.Params.ChatID != demoGroupID || grpIDMsg.Params.MessageThreadID != demoTopicID ||
		!strings.Contains(grpIDMsg.Params.Text, strconv.FormatInt(demoGroupID, 10)) ||
		!strings.Contains(grpIDMsg.Params.Text, strconv.FormatInt(demoTopicID, 10)) ||
		!strings.Contains(grpIDMsg.Params.Text, "私聊") ||
		strings.Contains(grpIDMsg.Params.Text, strconv.FormatInt(demoUserUID, 10)) {
		return errors.New("group topic /id violated privacy or routing boundary")
	}

	// 3. Anonymous admin (sender_chat + GroupAnonymousBotID) refused without synthesizing UID.
	anonUpd := telegram.Update{
		UpdateID: nextUpd(),
		Message: &telegram.Message{
			MessageID:       nextMsg(),
			MessageThreadID: demoTopicID,
			IsTopicMessage:  true,
			Date:            1734000100,
			From:            &telegram.User{ID: telegram.GroupAnonymousBotID, IsBot: true, FirstName: "Group"},
			SenderChat:      &telegram.Chat{ID: demoGroupID, Type: "supergroup"},
			Chat:            telegram.Chat{ID: demoGroupID, Type: "supergroup", IsForum: true},
			Text:            "/id",
			Entities:        []telegram.MessageEntity{{Type: "bot_command", Offset: 0, Length: 3}},
		},
	}
	anonMsg, err := sendAndWaitOne("anonymous admin /id", anonUpd)
	if err != nil {
		return err
	}
	if anonMsg.Params.ChatID != demoGroupID || anonMsg.Params.MessageThreadID != demoTopicID ||
		!strings.Contains(anonMsg.Params.Text, "匿名管理员") {
		return errors.New("anonymous admin refusal mismatch")
	}

	// 4. Silent ignores (channel post + other bot + @otherbot mention) + sentinel /version + /about.
	beforeSilent := fakeSrv.Audit().SendMessageCalls
	chanPostUpd := telegram.Update{
		UpdateID: nextUpd(),
		ChannelPost: &telegram.Message{
			MessageID: nextMsg(),
			Date:      1734000101,
			Chat:      telegram.Chat{ID: -1009999999999, Type: "channel"},
			Text:      "/id",
		},
	}
	otherBotUpd := telegram.Update{
		UpdateID: nextUpd(),
		Message: &telegram.Message{
			MessageID: nextMsg(),
			Date:      1734000102,
			From:      &telegram.User{ID: 888888888, IsBot: true, FirstName: "OtherBot"},
			Chat:      telegram.Chat{ID: demoGroupID, Type: "supergroup"},
			Text:      "/help",
			Entities:  []telegram.MessageEntity{{Type: "bot_command", Offset: 0, Length: 5}},
		},
	}
	otherMentionUpd := groupUpdate(nextUpd(), nextMsg(), demoGroupID, demoTopicID, demoUserUID, "/speed@other_synth_bot")
	verSentinelUpd := dmUpdate(nextUpd(), nextMsg(), demoGuestUID, "/version")
	fakeSrv.EnqueueUpdates(chanPostUpd, otherBotUpd, otherMentionUpd, verSentinelUpd)
	silentSnap, err := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls >= beforeSilent+1
	})
	if err != nil {
		return fmt.Errorf("silent updates + /version sentinel: %w", err)
	}
	if silentSnap.SendMessageCalls != beforeSilent+1 {
		return fmt.Errorf("expected strictly 1 reply across channel/bot/@otherbot + /version, got %d", silentSnap.SendMessageCalls-beforeSilent)
	}
	verMsg := silentSnap.SentMessages[len(silentSnap.SentMessages)-1]
	if !strings.Contains(verMsg.Params.Text, telegram.KoiGoBotAppVersion) || strings.Contains(verMsg.Params.Text, tmpDir) {
		return errors.New("/version output invalid or leaked host path")
	}
	aboutMsg, err := sendAndWaitOne("guest /about", dmUpdate(nextUpd(), nextMsg(), demoGuestUID, "/about"))
	if err != nil {
		return err
	}
	if !strings.Contains(aboutMsg.Params.Text, "BSD-3-Clause") || strings.Contains(aboutMsg.Params.Text, tmpDir) {
		return errors.New("/about output invalid or leaked host path")
	}

	// 5. Forward spoofing (guest forwarding with ForwardFrom=adminUID) MUST use msg.From (guest)!
	fwdIDUpd := dmUpdate(nextUpd(), nextMsg(), demoGuestUID, "/id")
	fwdIDUpd.Message.ForwardFrom = &telegram.User{ID: demoAdminUID, FirstName: "SpoofedAdmin"}
	fwdIDUpd.Message.ForwardOrigin = json.RawMessage(`{"type":"user","date":1734000000}`)
	fwdIDMsg, err := sendAndWaitOne("forward spoof /id", fwdIDUpd)
	if err != nil {
		return err
	}
	if !strings.Contains(fwdIDMsg.Params.Text, strconv.FormatInt(demoGuestUID, 10)) ||
		strings.Contains(fwdIDMsg.Params.Text, strconv.FormatInt(demoAdminUID, 10)) {
		return errors.New("forward spoofing /id did not resolve strictly to msg.From")
	}
	fwdPingUpd := dmUpdate(nextUpd(), nextMsg(), demoGuestUID, "/ping")
	fwdPingUpd.Message.ForwardFrom = &telegram.User{ID: demoAdminUID, FirstName: "SpoofedAdmin"}
	fwdPingMsg, err := sendAndWaitOne("forward spoof /ping", fwdPingUpd)
	if err != nil {
		return err
	}
	if fwdPingMsg.Params.ReplyMarkup != nil || !strings.Contains(fwdPingMsg.Params.Text, "指令已阻断") {
		return errors.New("forward spoofing /ping was not blocked for ungranted guest")
	}

	// 6. /start (bare -> guest /help), /help guest vs authorized (@ownbot) vs admin.
	startGuestMsg, err := sendAndWaitOne("guest /start", dmUpdate(nextUpd(), nextMsg(), demoGuestUID, "/start"))
	if err != nil {
		return err
	}
	if !strings.Contains(startGuestMsg.Params.Text, "未授权访客") || !strings.Contains(startGuestMsg.Params.Text, "/id") {
		return errors.New("guest /start did not render guest help")
	}
	for _, forbidden := range []string{"probe", "probe_user", "SYNTHETIC_M12_PRIV", "beHidden", "/ping", "/speed_ab", demoNoticeBody, "management"} {
		if strings.Contains(startGuestMsg.Params.Text, forbidden) {
			return fmt.Errorf("guest /help leaked forbidden marker")
		}
	}

	helpUserMsg, err := sendAndWaitOne("user /help@ownbot", dmUpdate(nextUpd(), nextMsg(), demoUserUID, "/help@"+strings.ToUpper(demoBotUsername)))
	if err != nil {
		return err
	}
	if !strings.Contains(helpUserMsg.Params.Text, "已授权用户") ||
		!strings.Contains(helpUserMsg.Params.Text, "/ping") ||
		!strings.Contains(helpUserMsg.Params.Text, "/notice") ||
		!strings.Contains(helpUserMsg.Params.Text, "可运行语法示例") {
		return errors.New("authorized user /help@ownbot missing expected dynamic commands")
	}
	for _, forbidden := range []string{"probe", "probe_user", "SYNTHETIC_M12_PRIV", "beHidden", "disabled_probe", demoNoticeBody} {
		if strings.Contains(helpUserMsg.Params.Text, forbidden) {
			return fmt.Errorf("authorized user /help leaked forbidden marker")
		}
	}

	helpAdminMsg, err := sendAndWaitOne("admin /help", dmUpdate(nextUpd(), nextMsg(), demoAdminUID, "/help"))
	if err != nil {
		return err
	}
	if !strings.Contains(helpAdminMsg.Params.Text, "已授权管理员") {
		return errors.New("admin /help missing admin role label")
	}

	// 7. `@ownbot?d=8` rejected cleanly by M09 without mis-splitting.
	atQueryMsg, err := sendAndWaitOne("@ownbot?d=8", dmUpdate(nextUpd(), nextMsg(), demoUserUID, "/speed@"+demoBotUsername+"?d=8"))
	if err != nil {
		return err
	}
	if atQueryMsg.Params.ReplyMarkup != nil || !strings.Contains(atQueryMsg.Params.Text, "@Bot") {
		return errors.New("@ownbot?d=8 was not rejected cleanly")
	}

	// 8. Configured `/ping probe` (admin's own private rule) -> M09 candidate preview ("暂未提交").
	pingPreviewMsg, err := sendAndWaitOne("admin /ping own private rule", dmUpdate(nextUpd(), nextMsg(), demoAdminUID, "/ping probe"))
	if err != nil {
		return err
	}
	if !strings.Contains(pingPreviewMsg.Params.Text, "暂未提交") || pingPreviewMsg.Params.ReplyMarkup == nil {
		return errors.New("configured /ping did not produce M09 preview panel with 暂未提交")
	}
	if strings.Contains(pingPreviewMsg.Params.Text, "probe") || strings.Contains(pingPreviewMsg.Params.Text, "SYNTHETIC_M12_PRIV") {
		return errors.New("/ping preview leaked private rule name or URL")
	}

	// 9. Unbound `text_only` `/notice` -> plain text body verbatim.
	noticeMsg, err := sendAndWaitOne("/notice text_only", dmUpdate(nextUpd(), nextMsg(), demoGuestUID, "/notice"))
	if err != nil {
		return err
	}
	if noticeMsg.Params.Text != demoNoticeBody || noticeMsg.Params.ParseMode != "" || noticeMsg.Params.ReplyMarkup != nil {
		return errors.New("unbound text_only /notice response mismatch")
	}

	// 10. Admin attempting other user's private rule `probe_user` -> DENIED without leaking name/URL.
	crossRuleMsg, err := sendAndWaitOne("admin cross-user private rule", dmUpdate(nextUpd(), nextMsg(), demoAdminUID, "/speed probe_user"))
	if err != nil {
		return err
	}
	if crossRuleMsg.Params.ReplyMarkup != nil || !strings.Contains(crossRuleMsg.Params.Text, "未找到当前本人名下") ||
		strings.Contains(crossRuleMsg.Params.Text, "probe_user") || strings.Contains(crossRuleMsg.Params.Text, "SYNTHETIC_M12_PRIV") {
		return errors.New("admin cross-user private rule refusal mismatch or leaked")
	}

	// 11. Group private-rule attempt -> guided to DM in-place (zero auto-DM, zero leak).
	grpPrivMsg, err := sendAndWaitOne("group private rule attempt", groupUpdate(nextUpd(), nextMsg(), demoGroupID, demoTopicID, demoUserUID, "/speed probe_user"))
	if err != nil {
		return err
	}
	if grpPrivMsg.Params.ChatID != demoGroupID || grpPrivMsg.Params.MessageThreadID != demoTopicID ||
		!strings.Contains(grpPrivMsg.Params.Text, "群聊中不接收私人规则") ||
		strings.Contains(grpPrivMsg.Params.Text, "probe_user") {
		return errors.New("group private rule attempt did not guide cleanly to DM")
	}

	// =========================================================================
	// (e) A17 Poller Resilience, 3-Page Pagination, Strict Callbacks, Parallel Sessions & Restart
	// =========================================================================

	// 1. Skipped update IDs [100, 105, 107(edited_message), 110].
	beforeSkip := fakeSrv.Audit().SendMessageCalls
	fakeSrv.EnqueueUpdates(
		dmUpdate(100, nextMsg(), demoGuestUID, "/version"),
		dmUpdate(105, nextMsg(), demoGuestUID, "/about"),
		telegram.Update{
			UpdateID: 107,
			EditedMessage: &telegram.Message{
				MessageID: nextMsg(), Date: 1734000150, EditDate: 1734000160,
				From: &telegram.User{ID: demoGuestUID},
				Chat: telegram.Chat{ID: demoGuestUID, Type: "private"},
				Text: "/id",
			},
		},
		dmUpdate(110, nextMsg(), demoGuestUID, "/version"),
	)
	skipSnap, err := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls == beforeSkip+3 &&
			len(a.GetUpdatesPayloads) > 0 &&
			a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 111
	})
	if err != nil {
		return fmt.Errorf("skipped IDs batch: %w", err)
	}
	skippedOffset := skipSnap.GetUpdatesPayloads[len(skipSnap.GetUpdatesPayloads)-1].Offset

	// 2. Duplicate update batch [100, 105, 110] + 429 retry_after(1s) recovery + update 115.
	beforeDup429 := fakeSrv.Audit().SendMessageCalls
	fakeSrv.EnqueueUpdates(
		dmUpdate(100, 2901, demoGuestUID, "/version"),
		dmUpdate(105, 2902, demoGuestUID, "/about"),
		dmUpdate(110, 2903, demoGuestUID, "/version"),
	)
	fakeSrv.EnqueueGetUpdatesFault(fakeapi.FaultRateLimit(1))
	fakeSrv.EnqueueUpdates(dmUpdate(115, nextMsg(), demoGuestUID, "/version"))
	recovSnap, err := waitAudit(fakeSrv, 8*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls == beforeDup429+1 &&
			len(a.GetUpdatesPayloads) > 0 &&
			a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 116
	})
	if err != nil {
		return fmt.Errorf("duplicate batch + 429 recovery: %w", err)
	}
	postRecoveryOffset := recovSnap.GetUpdatesPayloads[len(recovSnap.GetUpdatesPayloads)-1].Offset
	if svc1.Stats().UpdatesDeduped < 3 {
		return fmt.Errorf("expected >=3 deduped updates from duplicate batch, got %d", svc1.Stats().UpdatesDeduped)
	}
	updID = 119

	// 3. Two parallel independent DM sessions for userUID + 1 allowlisted group topic session.
	beforeSess := fakeSrv.Audit().SendMessageCalls
	sess1Origin := nextMsg()
	sess2Origin := nextMsg()
	grpOrigin := nextMsg()
	fakeSrv.EnqueueUpdates(
		dmUpdate(nextUpd(), sess1Origin, demoUserUID, "/test"),
		dmUpdate(nextUpd(), sess2Origin, demoUserUID, "/test"),
		groupUpdate(nextUpd(), grpOrigin, demoGroupID, demoTopicID, demoUserUID, "/ping"),
	)
	sessSnap, err := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls >= beforeSess+3
	})
	if err != nil {
		return fmt.Errorf("create parallel sessions: %w", err)
	}

	var sess1Panel, sess2Panel, grpPanel fakeapi.RecordedSendMessage
	for _, m := range sessSnap.SentMessages[beforeSess:] {
		if m.Params.ReplyParameters == nil {
			continue
		}
		switch m.Params.ReplyParameters.MessageID {
		case sess1Origin:
			sess1Panel = m
		case sess2Origin:
			sess2Panel = m
		case grpOrigin:
			grpPanel = m
		}
	}
	if sess1Panel.MessageID == 0 || sess2Panel.MessageID == 0 || grpPanel.MessageID == 0 {
		return errors.New("failed to capture all 3 parallel session panels")
	}
	if !strings.Contains(sess1Panel.Params.Text, "第 1/3 页（共 6 项）") {
		return fmt.Errorf("expected 3-page pagination header on Session 1, got: %s", sess1Panel.Params.Text)
	}
	if strings.Contains(sess1Panel.Params.Text, "beHidden") {
		return errors.New("hidden backend leaked into candidate panel")
	}

	var maxCallbackLatency time.Duration
	recordLatency := func(d time.Duration) error {
		if d > maxCallbackLatency {
			maxCallbackLatency = d
		}
		if d >= time.Second {
			return fmt.Errorf("callback answer latency %s exceeded 1s limit", d)
		}
		return nil
	}

	clickAndEdit := func(desc, cbID string, uid, chatID int64, chatType string, threadID, panelMsgID int64, data string) (fakeapi.RecordedEditMessage, error) {
		beforeAns := fakeSrv.Audit().AnswerCallbackCalls
		beforeEdit := fakeSrv.Audit().EditMessageTextCalls
		start := time.Now()
		fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), cbID, uid, chatID, chatType, threadID, panelMsgID, data))
		ansSnap, wErr := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls >= beforeAns+1
		})
		if wErr != nil {
			return fakeapi.RecordedEditMessage{}, fmt.Errorf("%s answer: %w", desc, wErr)
		}
		if err := recordLatency(time.Since(start)); err != nil {
			return fakeapi.RecordedEditMessage{}, fmt.Errorf("%s: %w", desc, err)
		}
		lastAns := ansSnap.AnsweredCallbacks[len(ansSnap.AnsweredCallbacks)-1].Params
		if lastAns.CacheTime != 0 {
			return fakeapi.RecordedEditMessage{}, fmt.Errorf("%s: expected cache_time=0", desc)
		}
		if lastAns.Text != "正在更新面板…" {
			return fakeapi.RecordedEditMessage{}, fmt.Errorf("%s: expected honest callback ack %q, got %q", desc, "正在更新面板…", lastAns.Text)
		}
		editSnap, wErr := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls >= beforeEdit+1
		})
		if wErr != nil {
			return fakeapi.RecordedEditMessage{}, fmt.Errorf("%s edit: %w", desc, wErr)
		}
		return editSnap.EditedMessages[len(editSnap.EditedMessages)-1], nil
	}

	clickAndExpectReject := func(desc, cbID string, uid, chatID int64, chatType string, threadID, panelMsgID int64, data, wantSubstr string) error {
		beforeAns := fakeSrv.Audit().AnswerCallbackCalls
		beforeEdit := fakeSrv.Audit().EditMessageTextCalls
		start := time.Now()
		fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), cbID, uid, chatID, chatType, threadID, panelMsgID, data))
		ansSnap, wErr := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls >= beforeAns+1
		})
		if wErr != nil {
			return fmt.Errorf("%s answer: %w", desc, wErr)
		}
		if err := recordLatency(time.Since(start)); err != nil {
			return fmt.Errorf("%s: %w", desc, err)
		}
		lastAns := ansSnap.AnsweredCallbacks[len(ansSnap.AnsweredCallbacks)-1].Params
		if lastAns.CacheTime != 0 {
			return fmt.Errorf("%s: expected cache_time=0, got %d", desc, lastAns.CacheTime)
		}
		if !strings.Contains(lastAns.Text, wantSubstr) {
			return fmt.Errorf("%s: expected answer containing %q, got %q", desc, wantSubstr, lastAns.Text)
		}
		if ansSnap.EditMessageTextCalls != beforeEdit {
			return fmt.Errorf("%s: rejected click mutated panel", desc)
		}
		return nil
	}

	// 4. Multi-page pagination on Session 1 (PageSize: 2 over 6 candidates: beA..beF):
	//    toggle beA (p1) -> next (p2) -> toggle beC -> next (p3) -> toggle beF -> prev (p2) -> clear -> toggle beD -> review -> back -> review.
	staleRev1Btn, err := findButtonData(sess1Panel.Params.ReplyMarkup, "beA")
	if err != nil {
		return err
	}
	ed, err := clickAndEdit("toggle beA", "cb_p1_beA", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, staleRev1Btn)
	if err != nil || !strings.Contains(ed.Params.Text, "已选项目（1）：beA") {
		return fmt.Errorf("toggle beA failed: %v", err)
	}
	nextBtn, err := findButtonData(ed.Params.ReplyMarkup, "下一页")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("next to p2", "cb_next_p2", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, nextBtn)
	if err != nil || !strings.Contains(ed.Params.Text, "第 2/3 页") {
		return fmt.Errorf("next to p2 failed: %v", err)
	}
	beCBtn, err := findButtonData(ed.Params.ReplyMarkup, "beC")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("toggle beC", "cb_p2_beC", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, beCBtn)
	if err != nil || !strings.Contains(ed.Params.Text, "已选项目（2）：beA、beC") {
		return fmt.Errorf("toggle beC failed: %v", err)
	}
	nextBtn2, err := findButtonData(ed.Params.ReplyMarkup, "下一页")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("next to p3", "cb_next_p3", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, nextBtn2)
	if err != nil || !strings.Contains(ed.Params.Text, "第 3/3 页") {
		return fmt.Errorf("next to p3 failed: %v", err)
	}
	beFBtn, err := findButtonData(ed.Params.ReplyMarkup, "beF")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("toggle beF", "cb_p3_beF", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, beFBtn)
	if err != nil || !strings.Contains(ed.Params.Text, "已选项目（3）：beA、beC、beF") {
		return fmt.Errorf("toggle beF failed: %v", err)
	}
	prevBtn, err := findButtonData(ed.Params.ReplyMarkup, "上一页")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("prev to p2", "cb_prev_p2", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, prevBtn)
	if err != nil || !strings.Contains(ed.Params.Text, "第 2/3 页") || !strings.Contains(ed.Params.Text, "beA、beC、beF") {
		return fmt.Errorf("prev to p2 failed: %v", err)
	}
	clrBtn, err := findButtonData(ed.Params.ReplyMarkup, "清空")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("clear", "cb_clear", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, clrBtn)
	if err != nil || !strings.Contains(ed.Params.Text, "已选项目：0") {
		return fmt.Errorf("clear failed: %v", err)
	}
	beDBtn, err := findButtonData(ed.Params.ReplyMarkup, "beD")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("toggle beD", "cb_p2_beD", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, beDBtn)
	if err != nil || !strings.Contains(ed.Params.Text, "已选项目（1）：beD") {
		return fmt.Errorf("toggle beD failed: %v", err)
	}
	revwBtn, err := findButtonData(ed.Params.ReplyMarkup, "下一步")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("review 1", "cb_review_1", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, revwBtn)
	if err != nil || !strings.Contains(ed.Params.Text, "候选预览确认") {
		return fmt.Errorf("review 1 failed: %v", err)
	}
	backBtn, err := findButtonData(ed.Params.ReplyMarkup, "返回上一步")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("back to selecting", "cb_back", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, backBtn)
	if err != nil || !strings.Contains(ed.Params.Text, "第 2/3 页") {
		return fmt.Errorf("back to selecting failed: %v", err)
	}
	revwBtn2, err := findButtonData(ed.Params.ReplyMarkup, "下一步")
	if err != nil {
		return err
	}
	ed, err = clickAndEdit("review 2", "cb_review_2", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, revwBtn2)
	if err != nil || !strings.Contains(ed.Params.Text, "候选预览确认") {
		return fmt.Errorf("review 2 failed: %v", err)
	}
	confirmBtnData, err := findButtonData(ed.Params.ReplyMarkup, "确认预览")
	if err != nil {
		return err
	}

	// 5. Strict rejection clicks: wrong user, stale revision, cross-topic, duplicate callback_query.id.
	grpBtnData, err := findButtonData(grpPanel.Params.ReplyMarkup, "beA")
	if err != nil {
		return err
	}
	if err := clickAndExpectReject("wrong user in group", "cb_wrong_user", demoAdminUID, demoGroupID, "supergroup", demoTopicID, grpPanel.MessageID, grpBtnData, "仅发起人"); err != nil {
		return err
	}
	if err := clickAndExpectReject("stale rev button", "cb_stale_rev", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, staleRev1Btn, "按钮已过期"); err != nil {
		return err
	}
	if err := clickAndExpectReject("cross-topic click", "cb_cross_topic", demoUserUID, demoGroupID, "supergroup", demoOtherTopicID, grpPanel.MessageID, grpBtnData, "跨话题"); err != nil {
		return err
	}
	// Duplicate callback_query.id: seed once, then replay exact same callback_query.id even on valid confirm button!
	if err := clickAndExpectReject("seed dup cbq id", demoDupCallbackID, demoAdminUID, demoGroupID, "supergroup", demoTopicID, grpPanel.MessageID, grpBtnData, "仅发起人"); err != nil {
		return err
	}
	if err := clickAndExpectReject("replay dup cbq id", demoDupCallbackID, demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, confirmBtnData, "重复回调"); err != nil {
		return err
	}

	// 6. Concurrent double-confirm (2 distinct callback_query.ids, SAME batch, SAME revision):
	//    Strictly ONE wins awaiting_confirm -> confirming -> confirmed_preview!
	beforeDblAns := fakeSrv.Audit().AnswerCallbackCalls
	beforeDblEdit := fakeSrv.Audit().EditMessageTextCalls
	dblStart := time.Now()
	fakeSrv.EnqueueUpdates(
		callbackUpdate(nextUpd(), "cb_confirm_race_1", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, confirmBtnData),
		callbackUpdate(nextUpd(), "cb_confirm_race_2", demoUserUID, demoUserUID, "private", 0, sess1Panel.MessageID, confirmBtnData),
	)
	_, err = waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls >= beforeDblAns+2 && a.EditMessageTextCalls >= beforeDblEdit+1
	})
	if err != nil {
		return fmt.Errorf("concurrent double-confirm: %w", err)
	}
	if err := recordLatency(time.Since(dblStart)); err != nil {
		return fmt.Errorf("concurrent double-confirm latency: %w", err)
	}
	time.Sleep(50 * time.Millisecond)
	dblSnap := fakeSrv.Audit()
	if svc1.Stats().SessionsConfirmed != 1 || dblSnap.EditMessageTextCalls != beforeDblEdit+1 {
		return fmt.Errorf("double-confirm violated single-winner CAS: confirmed=%d edits=%d", svc1.Stats().SessionsConfirmed, dblSnap.EditMessageTextCalls-beforeDblEdit)
	}
	honestConfirmAckCount := 0
	for _, ans := range dblSnap.AnsweredCallbacks[beforeDblAns:] {
		if ans.Params.Text == "正在确认预览（暂未提交）…" {
			honestConfirmAckCount++
		}
	}
	if honestConfirmAckCount != 1 {
		return fmt.Errorf("expected strictly 1 honest confirm ack %q across double-confirm race, got %d", "正在确认预览（暂未提交）…", honestConfirmAckCount)
	}
	confirmedEdit := dblSnap.EditedMessages[len(dblSnap.EditedMessages)-1]
	if !strings.Contains(confirmedEdit.Params.Text, "已确认候选预览 · 暂未提交") || confirmedEdit.Params.ReplyMarkup != nil {
		return errors.New("confirmed preview panel mismatch")
	}

	cbSecret := cfgRun.Telegram.DeriveDomainSecret(config.TelegramHMACDomainCallback)
	tokSess1, ok := telegram.VerifyCallbackToken(cbSecret, demoBotID, confirmBtnData)
	if !ok {
		return errors.New("failed to verify confirm callback token")
	}
	rec1Persisted, found, err := st1.GetTelegramSessionReceipt(ctx, svc1.BotKeyHash(), tokSess1.SessionID)
	if err != nil || !found || rec1Persisted.State != store.TelegramSessionStateConfirmedPreview || rec1Persisted.LogicalKeyHash == "" {
		return fmt.Errorf("confirmed_preview receipt missing or incomplete: found=%t state=%s err=%v", found, rec1Persisted.State, err)
	}

	// 7. Interact with parallel Session 2 to prove full independence from Session 1.
	sess2ToggleBtn, err := findButtonData(sess2Panel.Params.ReplyMarkup, "beB")
	if err != nil {
		return err
	}
	sess2Ed, err := clickAndEdit("parallel session 2 toggle beB", "cb_s2_beB", demoUserUID, demoUserUID, "private", 0, sess2Panel.MessageID, sess2ToggleBtn)
	if err != nil || !strings.Contains(sess2Ed.Params.Text, "已选项目（1）：beB") {
		return fmt.Errorf("parallel session 2 toggle failed: %v", err)
	}
	preRestartBtn, err := findButtonData(sess2Ed.Params.ReplyMarkup, "下一步")
	if err != nil {
		return err
	}
	tokSess2, ok := telegram.VerifyCallbackToken(cbSecret, demoBotID, preRestartBtn)
	if !ok {
		return errors.New("failed to verify session 2 callback token")
	}

	// 8. R01 + R04 check: private chat topic 77 /test routing, honest <1s callback ack + 429 panel
	//    edit recovery, topic 88 cross-topic callback rejection (0 edits), topic 88 text input
	//    isolation (0 replies), and topic 77 text input binding + honest cancel ack.
	privTopic77Panel, err := sendAndWaitOne("R01 private topic 77 /test", privateTopicUpdate(nextUpd(), nextMsg(), demoUserUID, demoTopicID, "/test"))
	if err != nil {
		return err
	}
	if privTopic77Panel.Params.ChatID != demoUserUID || privTopic77Panel.Params.MessageThreadID != demoTopicID || privTopic77Panel.Params.ReplyMarkup == nil {
		return fmt.Errorf("R01 private topic 77 /test lost topic routing: chat=%d thread=%d", privTopic77Panel.Params.ChatID, privTopic77Panel.Params.MessageThreadID)
	}
	privTopicBeABtn, err := findButtonData(privTopic77Panel.Params.ReplyMarkup, "beA")
	if err != nil {
		return err
	}
	// Inject 429 retry_after=1 on editMessageText -> immediate <1s honest ack ("正在更新面板…"),
	// followed by automatic background coalesced retry delivering the rev-2 edit.
	beforeR04Ans := fakeSrv.Audit().AnswerCallbackCalls
	beforeR04Edit := fakeSrv.Audit().EditMessageTextCalls
	fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultRateLimit(1))
	r04Start := time.Now()
	fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), "cb_r04_topic77_429", demoUserUID, demoUserUID, "private", demoTopicID, privTopic77Panel.MessageID, privTopicBeABtn))
	r04AnsSnap, err := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls >= beforeR04Ans+1
	})
	if err != nil {
		return fmt.Errorf("R04 429 panel edit immediate ack: %w", err)
	}
	if err := recordLatency(time.Since(r04Start)); err != nil {
		return fmt.Errorf("R04 429 panel edit immediate ack latency: %w", err)
	}
	r04AnsParams := r04AnsSnap.AnsweredCallbacks[len(r04AnsSnap.AnsweredCallbacks)-1].Params
	if r04AnsParams.CacheTime != 0 || r04AnsParams.Text != "正在更新面板…" {
		return fmt.Errorf("R04 expected honest immediate ack %q (cache_time=0), got %q (cache_time=%d)", "正在更新面板…", r04AnsParams.Text, r04AnsParams.CacheTime)
	}
	r04EditSnap, err := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.EditMessageTextCalls >= beforeR04Edit+2
	})
	if err != nil {
		return fmt.Errorf("R04 429 panel edit retry recovery: %w", err)
	}
	privTopic77Rev2Edit := r04EditSnap.EditedMessages[len(r04EditSnap.EditedMessages)-1]
	if !strings.Contains(privTopic77Rev2Edit.Params.Text, "已选项目（1）：beA") {
		return fmt.Errorf("R04 retried edit did not reflect toggled beA: %s", privTopic77Rev2Edit.Params.Text)
	}
	privTopicBeBBtn, err := findButtonData(privTopic77Rev2Edit.Params.ReplyMarkup, "beB")
	if err != nil {
		return err
	}
	privTopicCancelBtn, err := findButtonData(privTopic77Rev2Edit.Params.ReplyMarkup, "取消")
	if err != nil {
		return err
	}
	// Topic 88 callback against topic 77 panel MUST be rejected with 0 edits.
	editsBeforeTopic88 := fakeSrv.Audit().EditMessageTextCalls
	if err := clickAndExpectReject("R01 private topic 88 cross-topic callback", "cb_r01_priv_topic88_rej", demoUserUID, demoUserUID, "private", demoOtherTopicID, privTopic77Panel.MessageID, privTopicBeBBtn, "跨话题"); err != nil {
		return err
	}
	if fakeSrv.Audit().EditMessageTextCalls != editsBeforeTopic88 {
		return errors.New("R01 private topic 88 callback unexpectedly mutated topic 77 panel")
	}
	// Topic 88 unquoted text + replied text pointing to topic 77 panel MUST NOT bind (0 replies before sentinel).
	beforeR01Text := fakeSrv.Audit().SendMessageCalls
	topic88Unquoted := privateTopicUpdate(nextUpd(), nextMsg(), demoUserUID, demoOtherTopicID, demoR01Topic88Text)
	topic88Replied := privateTopicUpdate(nextUpd(), nextMsg(), demoUserUID, demoOtherTopicID, demoR01Topic88Text)
	topic88Replied.Message.ReplyToMessage = &telegram.Message{
		MessageID:       privTopic77Panel.MessageID,
		MessageThreadID: demoTopicID,
		IsTopicMessage:  true,
		Date:            1734000001,
		Chat:            telegram.Chat{ID: demoUserUID, Type: "private"},
	}
	r01SentinelUpd := nextUpd()
	r01Sentinel := dmUpdate(r01SentinelUpd, nextMsg(), demoGuestUID, "/version")
	fakeSrv.EnqueueUpdates(topic88Unquoted, topic88Replied, r01Sentinel)
	r01TextSnap, err := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls >= beforeR01Text+1 &&
			len(a.GetUpdatesPayloads) > 0 &&
			a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == r01SentinelUpd+1
	})
	if err != nil {
		return fmt.Errorf("R01 topic 88 text isolation sentinel: %w", err)
	}
	if r01TextSnap.SendMessageCalls != beforeR01Text+1 {
		return fmt.Errorf("R01 topic 88 text input bound unexpectedly: replies=%d want 1 sentinel", r01TextSnap.SendMessageCalls-beforeR01Text)
	}
	r01SentinelResp := r01TextSnap.SentMessages[len(r01TextSnap.SentMessages)-1]
	if r01SentinelResp.Params.MessageThreadID != 0 || !strings.Contains(r01SentinelResp.Params.Text, telegram.KoiGoBotAppVersion) {
		return fmt.Errorf("R01 expected only /version sentinel reply, got thread=%d text=%q", r01SentinelResp.Params.MessageThreadID, r01SentinelResp.Params.Text)
	}
	// Topic 77 unquoted text input binds cleanly to topic 77 (isolated from plain DM Session 2) and replies in topic 77.
	topic77BindMsg, err := sendAndWaitOne("R01 topic 77 text bind", privateTopicUpdate(nextUpd(), nextMsg(), demoUserUID, demoTopicID, demoR01Topic77Text))
	if err != nil {
		return err
	}
	if topic77BindMsg.Params.ChatID != demoUserUID || topic77BindMsg.Params.MessageThreadID != demoTopicID ||
		!strings.Contains(topic77BindMsg.Params.Text, "已收到补充输入") || strings.Contains(topic77BindMsg.Params.Text, demoR01Topic77Text) {
		return fmt.Errorf("R01 topic 77 text bind mismatch: thread=%d", topic77BindMsg.Params.MessageThreadID)
	}
	// Cancel topic 77 panel cleanly and verify honest cancel ack ("正在取消会话…").
	beforeR01CancAns := fakeSrv.Audit().AnswerCallbackCalls
	beforeR01CancEdit := fakeSrv.Audit().EditMessageTextCalls
	cancStart := time.Now()
	fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), "cb_r01_topic77_cancel", demoUserUID, demoUserUID, "private", demoTopicID, privTopic77Panel.MessageID, privTopicCancelBtn))
	cancSnap, err := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.AnswerCallbackCalls >= beforeR01CancAns+1 && a.EditMessageTextCalls >= beforeR01CancEdit+1
	})
	if err != nil {
		return fmt.Errorf("R01 topic 77 cancel: %w", err)
	}
	if err := recordLatency(time.Since(cancStart)); err != nil {
		return fmt.Errorf("R01 topic 77 cancel latency: %w", err)
	}
	if cancAns := cancSnap.AnsweredCallbacks[len(cancSnap.AnsweredCallbacks)-1].Params; cancAns.CacheTime != 0 || cancAns.Text != "正在取消会话…" {
		return fmt.Errorf("R04 expected honest cancel ack %q, got %q", "正在取消会话…", cancAns.Text)
	}
	if !strings.Contains(cancSnap.EditedMessages[len(cancSnap.EditedMessages)-1].Params.Text, "会话已取消") {
		return errors.New("R01 topic 77 cancel edit mismatch")
	}

	// Capture boot 1 stats before graceful shutdown & real restart on the SAME SQLite DB!
	stats1 := svc1.Stats()
	shCtx1, shCancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	err = svc1.Shutdown(shCtx1)
	shCancel1()
	svc1Active = false
	if err != nil {
		return fmt.Errorf("svc1.Shutdown failed: %w", err)
	}
	if svc1.Ready() || svc1.ActiveSessionCount() != 0 {
		return errors.New("svc1 did not clear readiness or active sessions on shutdown")
	}

	// Close & reopen the exact same SQLite DB to simulate a true full process restart.
	if err := st1.Close(); err != nil {
		return fmt.Errorf("st1.Close before restart failed: %w", err)
	}
	st1Open = false

	st2, err := store.Open(ctx, cfgRun.DBPath)
	if err != nil {
		return fmt.Errorf("store.Open (boot 2) failed: %w", err)
	}
	st2Open := true
	defer func() {
		if st2Open {
			_ = st2.Close()
		}
	}()
	if err := st2.VerifyCryptoKeyRing(ctx, cfgRun.Telegram.Keys); err != nil {
		return fmt.Errorf("VerifyCryptoKeyRing (boot 2) failed: %w", err)
	}
	rec2, err := st2.RecoverOnStartup(ctx, time.Now().UTC())
	if err != nil || rec2.RecoveredTasks != 0 {
		return fmt.Errorf("RecoverOnStartup (boot 2) failed: tasks=%d err=%v", rec2.RecoveredTasks, err)
	}
	tgAuth2, err := access.NewTelegramAuthorizer(st2, cfgRun.Telegram.Keys, cfgRun.Telegram.Policy.Access)
	if err != nil {
		return err
	}
	resolver2, err := command.NewResolver(catalog, tgAuth2)
	if err != nil {
		return err
	}
	svc2, err := makeService(st2, tgAuth2, resolver2)
	if err != nil {
		return err
	}
	if err := svc2.Start(ctx); err != nil {
		return fmt.Errorf("svc2.Start (post-restart) failed: %w", err)
	}
	svc2Active := true
	defer func() {
		if svc2Active {
			shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = svc2.Shutdown(shCtx)
		}
	}()

	// Verify startup preflight invalidated uncommitted Session 2 in SQLite.
	recSess2After, found, err := st2.GetTelegramSessionReceipt(ctx, svc2.BotKeyHash(), tokSess2.SessionID)
	if err != nil || !found || recSess2After.State != store.TelegramSessionStateRestartInvalidated {
		return fmt.Errorf("expected restart_invalidated for session 2 after restart, got found=%t state=%s err=%v", found, recSess2After.State, err)
	}

	// Owner clicks pre-restart Session 2 button -> accurate restart/expired answer, panel untouched!
	if err := clickAndExpectReject("post-restart owner click", "cb_post_restart_owner", demoUserUID, demoUserUID, "private", 0, sess2Panel.MessageID, preRestartBtn, "服务已重启"); err != nil {
		return err
	}
	// Wrong user clicks pre-restart group button -> owner-only refusal, zero leak!
	if err := clickAndExpectReject("post-restart wrong user click", "cb_post_restart_wrong", demoAdminUID, demoGroupID, "supergroup", demoTopicID, grpPanel.MessageID, grpBtnData, "仅发起人"); err != nil {
		return err
	}

	// R03 check: after DB close/reopen restart, re-delivering the previously confirmed origin_message_id
	// (sess1Origin) under a brand-new update_id MUST produce 0 new panels, and CountTelegramSessionsByScope
	// MUST report total=1, confirmed=1, distinct_logical_keys=1!
	beforeR03 := fakeSrv.Audit().SendMessageCalls
	r03RedelivUpd := nextUpd()
	r03SentinelUpd := nextUpd()
	fakeSrv.EnqueueUpdates(
		dmUpdate(r03RedelivUpd, sess1Origin, demoUserUID, "/test"),
		dmUpdate(r03SentinelUpd, nextMsg(), demoGuestUID, "/version"),
	)
	r03Snap, err := waitAudit(fakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls >= beforeR03+1 &&
			len(a.GetUpdatesPayloads) > 0 &&
			a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == r03SentinelUpd+1
	})
	if err != nil {
		return fmt.Errorf("R03 cross-restart origin redelivery check: %w", err)
	}
	if r03Snap.SendMessageCalls != beforeR03+1 {
		return fmt.Errorf("R03 cross-restart origin dedup failed: expected 0 new panels (1 sentinel reply), got %d sends", r03Snap.SendMessageCalls-beforeR03)
	}
	r03LastSent := r03Snap.SentMessages[len(r03Snap.SentMessages)-1]
	if r03LastSent.Params.ReplyMarkup != nil || !strings.Contains(r03LastSent.Params.Text, telegram.KoiGoBotAppVersion) {
		return errors.New("R03 cross-restart redelivery created an unexpected panel instead of only sentinel /version")
	}
	sessionSecret := cfgRun.Telegram.DeriveDomainSecret(config.TelegramHMACDomainSession)
	sess1ScopeHash := telegram.ComputeScopeHash(sessionSecret, demoBotID, demoUserUID, demoUserUID, 0, sess1Origin)
	r03ScopeTotal, r03ScopeConfirmed, r03ScopeDistinctLogical, err := st2.CountTelegramSessionsByScope(ctx, svc2.BotKeyHash(), sess1ScopeHash)
	if err != nil {
		return fmt.Errorf("R03 CountTelegramSessionsByScope failed: %w", err)
	}
	if r03ScopeTotal != 1 || r03ScopeConfirmed != 1 || r03ScopeDistinctLogical != 1 {
		return fmt.Errorf("R03 scope audit mismatch: total=%d confirmed=%d distinct_logical_keys=%d (want 1, 1, 1)", r03ScopeTotal, r03ScopeConfirmed, r03ScopeDistinctLogical)
	}
	if svc2.Stats().UpdatesDeduped < 1 {
		return fmt.Errorf("R03 expected >=1 post-restart deduped update, got %d", svc2.Stats().UpdatesDeduped)
	}

	stats2 := svc2.Stats()
	shCtx2, shCancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	err = svc2.Shutdown(shCtx2)
	shCancel2()
	svc2Active = false
	if err != nil {
		return fmt.Errorf("svc2.Shutdown failed: %w", err)
	}

	// =========================================================================
	// (e2) R05 Isolated Strict-Offset Long-Idle Re-Anchor Check (8-day-old cursor)
	// =========================================================================
	r05DBPath := filepath.Join(privDir, "m12-demo-r05.db")
	r05PlanRep, r05PlanCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  absKoipyPath,
		TargetPath:  r05DBPath,
		KeyEnv:      "KOIGO_TEST_DATA_KEY",
		IndexKeyEnv: "KOIGO_TEST_INDEX_KEY",
	})
	if r05PlanCode != migrate.ExitOK || r05PlanRep.Status != migrate.StatusOK || r05PlanRep.PlanID == "" {
		return fmt.Errorf("R05 migrate.Plan failed: code=%d status=%s", r05PlanCode, r05PlanRep.Status)
	}
	r05ApplyRep, r05ApplyCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   absKoipyPath,
		TargetPath:   r05DBPath,
		KeyEnv:       "KOIGO_TEST_DATA_KEY",
		IndexKeyEnv:  "KOIGO_TEST_INDEX_KEY",
		ExpectPlanID: r05PlanRep.PlanID,
	})
	if r05ApplyCode != migrate.ExitOK || r05ApplyRep.Status != migrate.ApplyStatusApplied {
		return fmt.Errorf("R05 migrate.Apply failed: code=%d status=%s", r05ApplyCode, r05ApplyRep.Status)
	}
	r05Store, err := store.Open(ctx, r05DBPath)
	if err != nil {
		return fmt.Errorf("R05 store.Open failed: %w", err)
	}
	r05StoreOpen := true
	defer func() {
		if r05StoreOpen {
			_ = r05Store.Close()
		}
	}()
	if err := r05Store.VerifyCryptoKeyRing(ctx, cfgRun.Telegram.Keys); err != nil {
		return fmt.Errorf("R05 VerifyCryptoKeyRing failed: %w", err)
	}
	r05Now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	r05BotKeyHash := telegram.ComputeBotKeyHash(cfgRun.Telegram.HMACRoot, demoBotID)
	if err := r05Store.SaveTelegramBotCursor(ctx, store.TelegramBotCursor{
		BotKeyHash:   r05BotKeyHash,
		LastUpdateID: 900,
		NextOffset:   901,
		UpdatedAt:    r05Now.Add(-8 * 24 * time.Hour),
	}); err != nil {
		return fmt.Errorf("R05 SaveTelegramBotCursor failed: %w", err)
	}
	r05FakeSrv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken:         demoBotToken,
		Me:                    validMe,
		BlockWhenEmpty:        true,
		AutoDetectNotModified: true,
		StrictOffsetMode:      true,
	})
	if err != nil {
		return fmt.Errorf("R05 start fakeapi server: %w", err)
	}
	defer func() { _ = r05FakeSrv.Close() }()
	r05FakeSrv.PushUpdates(dmUpdate(12, 9012, demoGuestUID, "/version"))

	r05Client, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:   cfgRun.Telegram.Token,
		BaseURL: r05FakeSrv.URL(),
	})
	if err != nil {
		return fmt.Errorf("R05 telegram.NewHTTPClient: %w", err)
	}
	r05Auth, err := access.NewTelegramAuthorizer(r05Store, cfgRun.Telegram.Keys, cfgRun.Telegram.Policy.Access)
	if err != nil {
		return err
	}
	r05Resolver, err := command.NewResolver(catalog, r05Auth)
	if err != nil {
		return err
	}
	r05Svc, err := telegram.NewService(telegram.ServiceOptions{
		Config:            cfgRun.Telegram,
		Store:             r05Store,
		Authorizer:        r05Auth,
		Catalog:           catalog,
		Resolver:          r05Resolver,
		Client:            r05Client,
		Logger:            logBuf,
		Clock:             func() time.Time { return r05Now },
		PageSize:          2,
		RetryBaseDelay:    20 * time.Millisecond,
		RetryMaxDelay:     200 * time.Millisecond,
		LongIdleThreshold: telegram.DefaultLongIdleResetThreshold,
	})
	if err != nil {
		return fmt.Errorf("R05 NewService: %w", err)
	}
	if err := r05Svc.Start(ctx); err != nil {
		return fmt.Errorf("R05 svc.Start: %w", err)
	}
	r05Active := true
	defer func() {
		if r05Active {
			shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = r05Svc.Shutdown(shCtx)
		}
	}()
	r05Snap, err := waitAudit(r05FakeSrv, 5*time.Second, func(a fakeapi.AuditSnapshot) bool {
		return a.SendMessageCalls == 1 &&
			len(a.GetUpdatesPayloads) >= 2 &&
			a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 13 &&
			containsInt64(a.ConfirmedUpdateIDs, 12)
	})
	if err != nil {
		return fmt.Errorf("R05 long-idle re-anchor wait failed: %w", err)
	}
	if r05Snap.GetUpdatesPayloads[0].Offset != 0 {
		return fmt.Errorf("R05 first getUpdates must send offset=0 after 8-day idle, got %d", r05Snap.GetUpdatesPayloads[0].Offset)
	}
	if len(r05Snap.DroppedBeforeDeliveryIDs) != 0 {
		return fmt.Errorf("R05 low update_id=12 was dropped before delivery: %v", r05Snap.DroppedBeforeDeliveryIDs)
	}
	if !containsInt64(r05Snap.ConfirmedUpdateIDs, 12) {
		return fmt.Errorf("R05 expected update_id=12 confirmed by offset=13 poll, confirmed=%v", r05Snap.ConfirmedUpdateIDs)
	}
	if len(r05Snap.SentMessages) != 1 || !strings.Contains(r05Snap.SentMessages[0].Params.Text, telegram.KoiGoBotAppVersion) {
		return errors.New("R05 update_id=12 /version was not processed cleanly")
	}
	if r05Snap.ForbiddenCalls != 0 || r05Snap.NegativeOffsetCalls != 0 {
		return fmt.Errorf("R05 audit violation: forbidden=%d negative_offset=%d", r05Snap.ForbiddenCalls, r05Snap.NegativeOffsetCalls)
	}
	r05Cur, r05Found, err := r05Store.GetTelegramBotCursor(ctx, r05BotKeyHash)
	if err != nil || !r05Found || r05Cur.LastUpdateID != 12 || r05Cur.NextOffset != 13 {
		return fmt.Errorf("R05 persisted cursor not re-anchored to (12, 13): found=%t cur=%+v err=%v", r05Found, r05Cur, err)
	}
	shCtxR05, shCancelR05 := context.WithTimeout(context.Background(), 5*time.Second)
	err = r05Svc.Shutdown(shCtxR05)
	shCancelR05()
	r05Active = false
	if err != nil {
		return fmt.Errorf("R05 svc.Shutdown failed: %w", err)
	}
	r05DBOpenBytes, err := os.ReadFile(r05DBPath)
	if err != nil {
		return fmt.Errorf("read open R05 sqlite db: %w", err)
	}
	r05WALOpenBytes, _ := os.ReadFile(r05DBPath + "-wal")
	if err := r05Store.Close(); err != nil {
		return fmt.Errorf("R05 store.Close failed: %w", err)
	}
	r05StoreOpen = false
	r05DBClosedBytes, err := os.ReadFile(r05DBPath)
	if err != nil {
		return fmt.Errorf("read closed R05 sqlite db: %w", err)
	}
	r05SQLAudit, err := auditSQLiteTables(ctx, r05DBPath, r05BotKeyHash)
	if err != nil {
		return fmt.Errorf("R05 sqlite audit failed: %w", err)
	}
	if r05SQLAudit.TasksCount != 0 || r05SQLAudit.QuotaDailyRows != 0 {
		return fmt.Errorf("R05 M12 violation: tasks=%d quota_daily=%d", r05SQLAudit.TasksCount, r05SQLAudit.QuotaDailyRows)
	}

	// =========================================================================
	// (f) Built-in Self-Checks, SQLite Zero-Task/Zero-Quota & Zero-Leak Audit
	// =========================================================================
	finalAudit := fakeSrv.Audit()
	if finalAudit.ForbiddenCalls != 0 {
		return fmt.Errorf("audit failed: ForbiddenCalls=%d (%v)", finalAudit.ForbiddenCalls, finalAudit.ForbiddenMethods)
	}
	if finalAudit.NegativeOffsetCalls != 0 {
		return fmt.Errorf("audit failed: NegativeOffsetCalls=%d", finalAudit.NegativeOffsetCalls)
	}
	if finalAudit.MaxCallbackDataBytes <= 0 || finalAudit.MaxCallbackDataBytes > telegram.MaxCallbackDataBytes {
		return fmt.Errorf("audit failed: MaxCallbackDataBytes=%d (want 1..%d)", finalAudit.MaxCallbackDataBytes, telegram.MaxCallbackDataBytes)
	}

	// Collect all recorded callback_data payloads and verify message-level privacy boundaries.
	var (
		allCallbackData  strings.Builder
		allOutboundTexts strings.Builder
	)
	cbTokenCount := 0
	for _, m := range finalAudit.SentMessages {
		allOutboundTexts.WriteString(m.Params.Text)
		allOutboundTexts.WriteByte('\n')
		if m.Params.ChatID == demoGroupID {
			for _, uidStr := range []string{
				strconv.FormatInt(demoAdminUID, 10),
				strconv.FormatInt(demoUserUID, 10),
				strconv.FormatInt(demoGuestUID, 10),
			} {
				if strings.Contains(m.Params.Text, uidStr) {
					return errors.New("group message leaked a personal UID")
				}
			}
		}
		if m.Params.ReplyMarkup != nil {
			for _, row := range m.Params.ReplyMarkup.InlineKeyboard {
				for _, btn := range row {
					if len(btn.CallbackData) < 1 || len(btn.CallbackData) > telegram.MaxCallbackDataBytes {
						return fmt.Errorf("sent callback_data out of 1..64B bounds: %d", len(btn.CallbackData))
					}
					allCallbackData.WriteString(btn.CallbackData)
					allCallbackData.WriteByte('\n')
					cbTokenCount++
				}
			}
		}
	}
	for _, m := range finalAudit.EditedMessages {
		allOutboundTexts.WriteString(m.Params.Text)
		allOutboundTexts.WriteByte('\n')
		if m.Params.ReplyMarkup != nil {
			for _, row := range m.Params.ReplyMarkup.InlineKeyboard {
				for _, btn := range row {
					if len(btn.CallbackData) < 1 || len(btn.CallbackData) > telegram.MaxCallbackDataBytes {
						return fmt.Errorf("edited callback_data out of 1..64B bounds: %d", len(btn.CallbackData))
					}
					allCallbackData.WriteString(btn.CallbackData)
					allCallbackData.WriteByte('\n')
					cbTokenCount++
				}
			}
		}
	}
	for _, m := range r05Snap.SentMessages {
		allOutboundTexts.WriteString(m.Params.Text)
		allOutboundTexts.WriteByte('\n')
	}

	// Read raw DB + WAL bytes BEFORE closing st2 (captures active WAL frames) and after closing.
	dbBytesOpen, err := os.ReadFile(dbPath)
	if err != nil {
		return fmt.Errorf("read open sqlite db: %w", err)
	}
	walBytesOpen, _ := os.ReadFile(dbPath + "-wal")

	if err := st2.Close(); err != nil {
		return fmt.Errorf("st2.Close failed: %w", err)
	}
	st2Open = false

	dbBytesClosed, err := os.ReadFile(dbPath)
	if err != nil {
		return fmt.Errorf("read closed sqlite db: %w", err)
	}

	// Query SQLite tables directly in read-only mode to verify 0 tasks and 0 quota_daily rows.
	sqlAudit, err := auditSQLiteTables(ctx, dbPath, svc2.BotKeyHash())
	if err != nil {
		return fmt.Errorf("sqlite audit query failed: %w", err)
	}
	if sqlAudit.TasksCount != 0 {
		return fmt.Errorf("M12 violation: tasks count=%d, want 0", sqlAudit.TasksCount)
	}
	if sqlAudit.QuotaDailyRows != 0 {
		return fmt.Errorf("M12 violation: quota_daily rows=%d, want 0", sqlAudit.QuotaDailyRows)
	}
	if sqlAudit.OriginReceiptsCount == 0 {
		return errors.New("M12 schema v8 violation: telegram_origin_receipts count is 0")
	}
	if sqlAudit.SendBackoffsCount != 0 {
		return fmt.Errorf("M12 schema v8 violation: unexpected leftover telegram_send_backoffs rows=%d", sqlAudit.SendBackoffsCount)
	}

	secretMarkers := []string{
		demoBotToken,
		"SYNTH_M12_DEMO_BOT_SECRET_7421",
		legacyKoipyTk,
		dataKeyB64,
		indexKeyB64,
		hmacSecret,
		hex.EncodeToString(cfgRun.Telegram.HMACRoot),
		apiDemoTok,
		beATok,
		beBTok,
		beHiddenTok,
		beCTok,
		beDTok,
		beETok,
		beFTok,
		"SYNTHETIC_M12_PRIV_SECRET_A",
		"SYNTHETIC_M12_PRIV_SECRET_B",
		"sub-a.example.invalid",
		"sub-b.example.invalid",
		"probe_user",
		"probe",
		"beHidden",
		demoDupCallbackID,
		demoR01Topic88Text,
		demoR01Topic77Text,
		strconv.FormatInt(demoAdminUID, 10),
		strconv.FormatInt(demoUserUID, 10),
		strconv.FormatInt(demoGuestUID, 10),
		strconv.FormatInt(demoGroupID, 10),
	}

	logText := logBuf.String()
	cbDataText := allCallbackData.String()

	if err := scanZeroLeak("sqlite_db_open", string(dbBytesOpen), secretMarkers); err != nil {
		return err
	}
	if err := scanZeroLeak("sqlite_db_open", string(r05DBOpenBytes), secretMarkers); err != nil {
		return err
	}
	if len(walBytesOpen) > 0 {
		if err := scanZeroLeak("sqlite_wal_open", string(walBytesOpen), secretMarkers); err != nil {
			return err
		}
	}
	if len(r05WALOpenBytes) > 0 {
		if err := scanZeroLeak("sqlite_wal_open", string(r05WALOpenBytes), secretMarkers); err != nil {
			return err
		}
	}
	if err := scanZeroLeak("sqlite_db_closed", string(dbBytesClosed), secretMarkers); err != nil {
		return err
	}
	if err := scanZeroLeak("sqlite_db_closed", string(r05DBClosedBytes), secretMarkers); err != nil {
		return err
	}
	if err := scanZeroLeak("bot_logger", logText, secretMarkers); err != nil {
		return err
	}
	if err := scanZeroLeak("callback_data", cbDataText, secretMarkers); err != nil {
		return err
	}
	// Outbound Bot messages must never leak tokens, keys, private rule names/URLs, hidden backends,
	// or raw callback IDs (note: personal DM /id intentionally displays the caller's own UID, while
	// group messages are already asserted above to never contain any personal UID).
	outboundSecretMarkers := []string{
		demoBotToken,
		"SYNTH_M12_DEMO_BOT_SECRET_7421",
		legacyKoipyTk,
		dataKeyB64,
		indexKeyB64,
		hmacSecret,
		hex.EncodeToString(cfgRun.Telegram.HMACRoot),
		apiDemoTok,
		beATok,
		beBTok,
		beHiddenTok,
		beCTok,
		beDTok,
		beETok,
		beFTok,
		"SYNTHETIC_M12_PRIV_SECRET_A",
		"SYNTHETIC_M12_PRIV_SECRET_B",
		"sub-a.example.invalid",
		"sub-b.example.invalid",
		"probe_user",
		"probe",
		"beHidden",
		demoDupCallbackID,
		demoR01Topic88Text,
		demoR01Topic77Text,
	}
	if err := scanZeroLeak("outbound_messages", allOutboundTexts.String(), outboundSecretMarkers); err != nil {
		return err
	}

	// Build final strictly sanitized JSON report and scan it BEFORE printing to stdout!
	report := m12DemoReport{
		DemoVersion:         "v0.3.4-m12-bot-demo",
		LoopbackOnly:        true,
		ExternalNetworkUsed: false,
		RealTokenUsed:       false,
		Migration: migrationReport{
			SourceConfig:           "examples/koipy-m12-bot.synthetic.yaml",
			PlanStatus:             string(planRep.Status),
			ApplyStatus:            string(applyRep.Status),
			SchemaVersion:          schemaVer,
			PrivateRulesActive:     applyRep.Receipt.PrivateRulesActive,
			StaticNameReservations: applyRep.Receipt.StaticNameReservations,
		},
		ConfigValidation: configValidationReport{
			SourceConfig:                   "examples/serve-telegram-m12.synthetic.yaml",
			DefaultOffZeroTelegramKeysPass: true,
			EnabledWithManagementOffPass:   true,
			PrecheckInitializedDBPass:      true,
			ProtectContentDefaultTrue:      cfgOn.Telegram.ProtectContent,
			AllowlistedGroupBound:          cfgOn.Telegram.IsGroupAllowed(demoGroupID),
			PaginationCandidateCount:       len(cfgRun.Telegram.Policy.Access.AllowedBackends),
			HiddenBackendExcluded:          true,
		},
		A15Preflight: preflightReport{
			ActiveWebhookRefused:       true,
			WrongBotIDRefused:          true,
			CleanStartupPassed:         true,
			Boot1RecoverOnStartupCalls: 1,
			Boot1RecoveredTasks:        rec1.RecoveredTasks,
			GetMeCalls:                 preflightSnap.GetMeCalls,
			GetWebhookInfoCalls:        preflightSnap.GetWebhookInfoCalls,
			ForbiddenCalls:             preflightSnap.ForbiddenCalls,
		},
		A16CommandMatrix: a16Report{
			DMIDOwnUIDAndChatID:          true,
			GroupTopicIDHidesPersonalUID: true,
			AnonymousAdminRefused:        true,
			ChannelPostIgnored:           true,
			OtherBotIgnored:              true,
			OtherBotMentionIgnored:       true,
			ForwardSpoofingDefeated:      true,
			StartBareEntersGuestHelp:     true,
			HelpGuestSanitized:           true,
			HelpAuthorizedOwnBotMention:  true,
			HelpAdminSanitized:           true,
			VersionSanitized:             true,
			AboutSanitized:               true,
			OwnBotWithQueryRejected:      true,
			ConfiguredPingPreviewOnly:    true,
			UnboundTextOnlyNotice:        true,
			AdminOtherPrivateRuleDenied:  true,
			GroupPrivateRuleGuidedToDM:   true,
		},
		A17SessionAndPoller: a17Report{
			SkippedIDsOffsetAdvanced:       skippedOffset,
			DuplicateBatchDeduped:          true,
			RateLimit429Recovered:          true,
			PostRecoveryOffset:             postRecoveryOffset,
			ParallelSessionsSameUser:       2,
			MultiPageTotalPages:            3,
			PageSize:                       2,
			PaginationFlowPassed:           true,
			WrongUserClickRejected:         true,
			StaleRevisionClickRejected:     true,
			CrossTopicClickRejected:        true,
			DuplicateCallbackIDDeduped:     true,
			ConcurrentDoubleConfirmSingle:  true,
			ConfirmedReceiptHasLogicalKey:  true,
			ParallelSecondSessionLive:      true,
			RestartInvalidatedPriorSession: true,
			PostRestartOwnerAnswerAccurate: true,
			PostRestartWrongUserDenied:     true,
			Boot2RecoverOnStartupCalls:     1,
			TotalGetUpdatesCalls:           finalAudit.GetUpdatesCalls,
			TotalSendMessageCalls:          finalAudit.SendMessageCalls,
			TotalEditMessageTextCalls:      finalAudit.EditMessageTextCalls,
			TotalAnswerCallbackCalls:       finalAudit.AnswerCallbackCalls,
			ForbiddenCalls:                 finalAudit.ForbiddenCalls,
			NegativeOffsetCalls:            finalAudit.NegativeOffsetCalls,
			MaxCallbackDataBytes:           finalAudit.MaxCallbackDataBytes,
			MaxCallbackAnswerLatencyMs:     float64(maxCallbackLatency.Microseconds()) / 1000.0,
			AllCallbackAnswersUnder1s:      maxCallbackLatency < time.Second,
			UpdatesDedupedTotal:            stats1.UpdatesDeduped + stats2.UpdatesDeduped,
			UpdatesIgnoredTotal:            stats1.UpdatesIgnored + stats2.UpdatesIgnored,
			CallbacksDedupedTotal:          stats1.CallbacksDeduped + stats2.CallbacksDeduped,
			SessionsConfirmedTotal:         stats1.SessionsConfirmed + stats2.SessionsConfirmed,
		},
		R01R05Hardening: r01r05Report{
			SchemaVersion:                schemaVer,
			SchemaVersionCurrentVerified: schemaVer == store.CurrentSchemaVersion,
			R01PrivateTopic77Routed:      true,
			R01Topic88CallbackRejected:   true,
			R01Topic88CallbackZeroEdits:  true,
			R01Topic88TextInputNotBound:  true,
			R01Topic77TextInputBound:     true,
			R03CrossRestartZeroNewPanels: true,
			R03ScopeTotalSessions:        r03ScopeTotal,
			R03ScopeConfirmedSessions:    r03ScopeConfirmed,
			R03ScopeDistinctLogicalKeys:  r03ScopeDistinctLogical,
			R04HonestCallbackAcks:        true,
			R04Edit429Recovered:          true,
			R05StrictOffsetMode:          true,
			R05FirstPollOffset:           r05Snap.GetUpdatesPayloads[0].Offset,
			R05DroppedBeforeDelivery:     len(r05Snap.DroppedBeforeDeliveryIDs),
			R05Update12Processed:         true,
			R05ReanchoredCursorLastID:    r05Cur.LastUpdateID,
			R05ReanchoredCursorNextOff:   r05Cur.NextOffset,
			R05ForbiddenCalls:            r05Snap.ForbiddenCalls,
			R05NegativeOffsetCalls:       r05Snap.NegativeOffsetCalls,
		},
		SQLiteAudit: sqlAudit,
		LeakAudit: leakAuditReport{
			Passed:             true,
			SurfacesScanned:    []string{"stdout_json", "bot_logger", "sqlite_db_open", "sqlite_wal_open", "sqlite_db_closed", "callback_data", "outbound_messages"},
			MarkersChecked:     len(secretMarkers),
			CallbackTokensSeen: cbTokenCount,
		},
		CapabilityBoundary: []capabilityBoundaryRow{
			{Area: "A15 Startup & Isolation", Status: "verified_loopback", Detail: fmt.Sprintf("Default-off Bot, strict serve config, M08-off independent DB check, additive schema v%d (M12 v7+ tables compatible), getMe/getWebhookInfo preflight, 0 forbidden API methods", schemaVer)},
			{Area: "A16 Trusted Identity & Commands", Status: "verified_loopback", Detail: "Lossless 64-bit UIDs, group/private topic isolation, anonymous/channel/bot/forward-spoof defenses, /start /help /id /version /about, M09 preview-only commands & text_only"},
			{Area: "A17 Safe Poller & Strict Sessions (R01-R06)", Status: "verified_loopback", Detail: "Single-poller ordered sliding window & deferred contiguous-prefix ack, proactive long-idle offset=0 re-anchor, 3-layer + cross-restart & v4-upgrade origin dedup, strict 3-way delivery & message-identity verification, pre-wait rate_limited + plain-reply telegram_send_backoffs cross-restart/abrupt-exit 429 recovery, fail-closed delivery_unknown on mid-HTTP pending crash, honest <1s acks, <=64B HMAC tokens, 3-page pagination, CAS guards, restart invalidation"},
			{Area: "M13 Controlled Fetch, Admit, Queue & Cancel", Status: "not_in_m12", Detail: "Stops at M09 preview & confirmed_preview; 0 getFile, 0 subscription fetch, 0 tasks, 0 quota"},
			{Area: "M14 Result PNG Rendering & Media Delivery", Status: "not_in_m12", Detail: "0 sendPhoto/sendDocument; deferred to M14 after M12 & M13 acceptance"},
			{Area: "Live Telegram Network / Production Cutover", Status: "unverified_requires_authorization", Detail: "Not verified against api.telegram.org; no real tokens, webhooks, menus, or production DB touched"},
		},
	}

	var outBuf bytes.Buffer
	enc := json.NewEncoder(&outBuf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	outText := strings.TrimRight(outBuf.String(), "\n")
	if err := scanZeroLeak("stdout_json", outText, secretMarkers); err != nil {
		return err
	}

	fmt.Println(outText)
	return nil
}

func randomBase64Key32() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

func rewriteServePaths(raw []byte, dbPath, catalogPath string, enableTelegram bool) ([]byte, error) {
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	slashDB := filepath.ToSlash(dbPath)
	slashCat := filepath.ToSlash(catalogPath)

	if strings.Count(norm, `db_path: "./private/m12-trial.db"`) != 2 {
		return nil, errors.New("unexpected db_path layout in examples/serve-telegram-m12.synthetic.yaml")
	}
	norm = strings.ReplaceAll(norm, `db_path: "./private/m12-trial.db"`, fmt.Sprintf(`db_path: %q`, slashDB))
	if strings.Count(norm, `catalog_path: "./koipy-m12-bot.synthetic.yaml"`) != 1 {
		return nil, errors.New("unexpected catalog_path layout in examples/serve-telegram-m12.synthetic.yaml")
	}
	norm = strings.Replace(norm, `catalog_path: "./koipy-m12-bot.synthetic.yaml"`, fmt.Sprintf(`catalog_path: %q`, slashCat), 1)
	if enableTelegram {
		target := "telegram:\n  enabled: false\n"
		if strings.Count(norm, target) != 1 {
			return nil, errors.New("unexpected telegram.enabled block in examples/serve-telegram-m12.synthetic.yaml")
		}
		norm = strings.Replace(norm, target, "telegram:\n  enabled: true\n", 1)
	}
	return []byte(norm), nil
}

func appendExtraCatalogBackends(raw []byte) []byte {
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	var extra strings.Builder
	for _, id := range []string{"beC", "beD", "beE", "beF"} {
		lower := strings.ToLower(id)
		fmt.Fprintf(&extra, `    - id: %s
      type: miaospeed
      address: "%s.example.invalid:443"
      path: "/ws"
      tls: true
      skipCertVerify: false
      mtls: false
      reverse: false
      invoker: "100001"
      token: "synthetic-only-%s-token"
      option:
        apiVersion: 2
        downloadDuration: 5
        downloadThreading: 1
        pingAddress: "https://ping.example.invalid/generate_204"
        pingAverageOver: 3
        taskRetry: 1
        taskTimeout: 8000
`, id, lower, lower)
	}
	return []byte(norm + extra.String())
}

func buildSixBackendServeYAML(serveRaw []byte, dbPath, extCatalogPath string) ([]byte, error) {
	base, err := rewriteServePaths(serveRaw, dbPath, extCatalogPath, true)
	if err != nil {
		return nil, err
	}
	norm := string(base)

	var extraBackends strings.Builder
	for _, spec := range []struct {
		id     string
		envKey string
	}{
		{"beC", "KOIGO_BACKEND_BEC_TOKEN"},
		{"beD", "KOIGO_BACKEND_BED_TOKEN"},
		{"beE", "KOIGO_BACKEND_BEE_TOKEN"},
		{"beF", "KOIGO_BACKEND_BEF_TOKEN"},
	} {
		lower := strings.ToLower(spec.id)
		fmt.Fprintf(&extraBackends, `  - id: %q
    name: "Synthetic Backend %s (API v2)"
    enabled: true
    allowed_modes: ["ping", "speed"]
    api_version: 2
    invoker: "100001"
    address: "wss://%s.example.invalid:443"
    path: "/ws"
    tls: true
    token_env: %q
    max_concurrency: 1
    ping_address: "https://ping.example.invalid/generate_204"
    ping_average_over: 3
    fixed_download_url: false
    supports_udp: true
    dns_servers: []
    hidden: false
    task_retry: 1
    task_timeout_ms: 8000

`, spec.id, spec.id, lower, spec.envKey)
	}

	const mgmtMarker = "# M08 独立回环管理监听器保持默认关闭"
	if !strings.Contains(norm, mgmtMarker) {
		return nil, errors.New("unexpected management section marker in serve-telegram-m12.synthetic.yaml")
	}
	norm = strings.Replace(norm, mgmtMarker, extraBackends.String()+mgmtMarker, 1)

	const allowedTarget = "    allowed_backends:\n      - \"beA\"\n      - \"beB\"\n"
	const allowedRepl = "    allowed_backends:\n      - \"beA\"\n      - \"beB\"\n      - \"beC\"\n      - \"beD\"\n      - \"beE\"\n      - \"beF\"\n"
	if strings.Count(norm, allowedTarget) != 1 {
		return nil, errors.New("unexpected allowed_backends block in serve-telegram-m12.synthetic.yaml")
	}
	norm = strings.Replace(norm, allowedTarget, allowedRepl, 1)
	return []byte(norm), nil
}

func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func commandEntity(text string) []telegram.MessageEntity {
	if !strings.HasPrefix(text, "/") {
		return nil
	}
	end := len(text)
	for i, r := range text {
		if r == ' ' || r == '\t' || r == '\n' || r == '?' {
			end = i
			break
		}
	}
	if end <= 1 {
		return nil
	}
	return []telegram.MessageEntity{{
		Type:   "bot_command",
		Offset: 0,
		Length: utf16Len(text[:end]),
	}}
}

func dmUpdate(updateID, messageID, userID int64, text string) telegram.Update {
	return telegram.Update{
		UpdateID: updateID,
		Message: &telegram.Message{
			MessageID: messageID,
			Date:      1734000000 + updateID,
			From:      &telegram.User{ID: userID, FirstName: "SynthUser"},
			Chat:      telegram.Chat{ID: userID, Type: "private"},
			Text:      text,
			Entities:  commandEntity(text),
		},
	}
}

func privateTopicUpdate(updateID, messageID, userID, threadID int64, text string) telegram.Update {
	return telegram.Update{
		UpdateID: updateID,
		Message: &telegram.Message{
			MessageID:       messageID,
			MessageThreadID: threadID,
			IsTopicMessage:  threadID > 0,
			Date:            1734000000 + updateID,
			From:            &telegram.User{ID: userID, FirstName: "SynthUser"},
			Chat:            telegram.Chat{ID: userID, Type: "private"},
			Text:            text,
			Entities:        commandEntity(text),
		},
	}
}

func groupUpdate(updateID, messageID, groupID, threadID, userID int64, text string) telegram.Update {
	return telegram.Update{
		UpdateID: updateID,
		Message: &telegram.Message{
			MessageID:       messageID,
			MessageThreadID: threadID,
			IsTopicMessage:  threadID > 0,
			Date:            1734000000 + updateID,
			From:            &telegram.User{ID: userID, FirstName: "SynthMember"},
			Chat:            telegram.Chat{ID: groupID, Type: "supergroup", IsForum: threadID > 0},
			Text:            text,
			Entities:        commandEntity(text),
		},
	}
}

func callbackUpdate(updateID int64, cbID string, userID, chatID int64, chatType string, threadID, panelMsgID int64, data string) telegram.Update {
	return telegram.Update{
		UpdateID: updateID,
		CallbackQuery: &telegram.CallbackQuery{
			ID:   cbID,
			From: &telegram.User{ID: userID, FirstName: "SynthClicker"},
			Message: &telegram.Message{
				MessageID:       panelMsgID,
				MessageThreadID: threadID,
				IsTopicMessage:  threadID > 0,
				Date:            1734000001,
				From:            &telegram.User{ID: demoBotID, IsBot: true, Username: demoBotUsername},
				Chat:            telegram.Chat{ID: chatID, Type: chatType, IsForum: threadID > 0},
			},
			Data: data,
		},
	}
}

func waitAudit(srv *fakeapi.Server, timeout time.Duration, pred func(fakeapi.AuditSnapshot) bool) (fakeapi.AuditSnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return srv.WaitForAudit(ctx, pred)
}

func findButtonData(markup *telegram.InlineKeyboardMarkup, labelSubstr string) (string, error) {
	if markup == nil {
		return "", fmt.Errorf("panel has nil reply_markup while searching for button %q", labelSubstr)
	}
	for _, row := range markup.InlineKeyboard {
		for _, btn := range row {
			if strings.Contains(btn.Text, labelSubstr) {
				return btn.CallbackData, nil
			}
		}
	}
	return "", fmt.Errorf("button matching %q not found in panel", labelSubstr)
}

func auditSQLiteTables(ctx context.Context, dbPath, botKeyHash string) (sqliteAuditReport, error) {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return sqliteAuditReport{}, err
	}
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)", filepath.ToSlash(absPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return sqliteAuditReport{}, err
	}
	defer db.Close()

	var out sqliteAuditReport
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks`).Scan(&out.TasksCount); err != nil {
		return sqliteAuditReport{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM quota_daily`).Scan(&out.QuotaDailyRows); err != nil {
		return sqliteAuditReport{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_update_receipts WHERE bot_key_hash = ?`, botKeyHash).Scan(&out.UpdateReceiptsCount); err != nil {
		return sqliteAuditReport{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_callback_receipts WHERE bot_key_hash = ?`, botKeyHash).Scan(&out.CallbackReceiptsCount); err != nil {
		return sqliteAuditReport{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_session_receipts WHERE bot_key_hash = ?`, botKeyHash).Scan(&out.SessionReceiptsCount); err != nil {
		return sqliteAuditReport{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_origin_receipts WHERE bot_key_hash = ?`, botKeyHash).Scan(&out.OriginReceiptsCount); err != nil {
		return sqliteAuditReport{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_send_backoffs WHERE bot_key_hash = ?`, botKeyHash).Scan(&out.SendBackoffsCount); err != nil {
		return sqliteAuditReport{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT next_offset, last_update_id FROM telegram_bot_cursors WHERE bot_key_hash = ?`, botKeyHash).Scan(&out.CursorNextOffset, &out.CursorLastUpdateID); err != nil {
		return sqliteAuditReport{}, err
	}
	return out, nil
}

func containsInt64(vals []int64, target int64) bool {
	for _, v := range vals {
		if v == target {
			return true
		}
	}
	return false
}

func scanZeroLeak(surface, content string, markers []string) error {
	lower := strings.ToLower(content)
	for _, m := range markers {
		if m == "" {
			continue
		}
		if strings.Contains(lower, strings.ToLower(m)) {
			return fmt.Errorf("zero-leak audit failed on %s: matched forbidden synthetic marker (len=%d)", surface, len(m))
		}
	}
	return nil
}
