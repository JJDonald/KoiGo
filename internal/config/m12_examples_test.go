package config

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	m12AdminUserUID = int64(9007199254740993)
	m12RegularUID   = int64(9007199254740995)
	m12GroupChatID  = int64(-100900719925474)
	m12BotID        = int64(900000001)
)

func TestM12SyntheticKoipyExampleCheckPlanApplyAndCatalog(t *testing.T) {
	koipyPath := filepath.Join("..", "..", "examples", "koipy-m12-bot.synthetic.yaml")

	rawBytes, err := os.ReadFile(koipyPath)
	if err != nil {
		t.Fatalf("read %s: %v", koipyPath, err)
	}
	assertSyntheticSafety(t, koipyPath, string(rawBytes))

	// 1. Offline migrate.Check: status=ok, 0 blockers, 0 unknown fields, zero secret leakage.
	rep, exitCode := migrate.Check(migrate.Options{ConfigPath: koipyPath})
	if exitCode != migrate.ExitOK || rep.Status != migrate.StatusOK {
		t.Fatalf("migrate.Check(%s) failed: exit=%d status=%s findings=%+v", koipyPath, exitCode, rep.Status, rep.Findings)
	}
	if rep.Counts.UnknownFields != 0 || rep.Counts.UnknownSecurityFields != 0 {
		t.Fatalf("expected 0 unknown fields, got unknown=%d security=%d findings=%+v",
			rep.Counts.UnknownFields, rep.Counts.UnknownSecurityFields, rep.Findings)
	}
	for _, f := range rep.Findings {
		if f.Severity == migrate.SeverityBlocker || f.Severity == migrate.SeverityError {
			t.Fatalf("unexpected blocker/error finding in M12 synthetic Koipy config: %+v", f)
		}
	}
	if rep.Counts.Admins != 1 || rep.Counts.Users != 2 || rep.Counts.InviteGroups != 1 {
		t.Fatalf("unexpected identity counts: admins=%d users=%d inviteGroups=%d",
			rep.Counts.Admins, rep.Counts.Users, rep.Counts.InviteGroups)
	}
	if rep.Counts.RulesTemplate != 2 || rep.Counts.RulesPrivateURL != 2 {
		t.Fatalf("unexpected rule counts: templates=%d privateURL=%d",
			rep.Counts.RulesTemplate, rep.Counts.RulesPrivateURL)
	}
	if rep.Counts.Backends != 3 || rep.Counts.BackendsHidden != 1 || rep.Counts.BackendsBlocked != 0 {
		t.Fatalf("unexpected backend counts: total=%d hidden=%d blocked=%d",
			rep.Counts.Backends, rep.Counts.BackendsHidden, rep.Counts.BackendsBlocked)
	}

	// Sanitized Check outputs must never leak private URLs, tokens, or raw synthetic UIDs.
	checkJSON, err := migrate.FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	checkText := migrate.FormatText(rep)
	for _, secret := range []string{
		"SYNTHETIC_LEGACY_KOIPY_PLACEHOLDER_NEVER_REUSE",
		"SYNTHETIC_M12_PRIV_SECRET_A",
		"SYNTHETIC_M12_PRIV_SECRET_B",
		"sub-a.example.invalid",
		"sub-b.example.invalid",
		"synthetic-only-bea-token",
		"synthetic-only-beb-token",
		"synthetic-only-behidden-token",
		"9007199254740993",
		"9007199254740995",
	} {
		if strings.Contains(string(checkJSON), secret) || strings.Contains(checkText, secret) {
			t.Fatalf("migrate.Check output leaked sensitive marker %q", secret)
		}
	}

	// 1b. Verify explicit bot posture flags (strictMode=true, autoResetCommands=false, cacheTime=0, echoLimit=0)
	//     are preserved as present/explicit rather than omitted (§2.3).
	docCol := migrate.NewCollector()
	rootNode, ok := migrate.LoadYAMLRoot(koipyPath, docCol)
	if !ok {
		t.Fatalf("LoadYAMLRoot(%s) failed: %+v", koipyPath, docCol.Findings())
	}
	doc := migrate.ParseKoipyDoc(rootNode, docCol)
	if !doc.Bot.StrictMode.Present || !doc.Bot.StrictMode.Valid || !doc.Bot.StrictMode.Value {
		t.Fatalf("expected explicit bot.strictMode=true, got %+v", doc.Bot.StrictMode)
	}
	if !doc.Bot.AutoResetCommands.Present || !doc.Bot.AutoResetCommands.Valid || doc.Bot.AutoResetCommands.Value {
		t.Fatalf("expected explicit bot.autoResetCommands=false, got %+v", doc.Bot.AutoResetCommands)
	}
	if !doc.Bot.CacheTime.Present || doc.Bot.CacheTime.Null || !doc.Bot.CacheTime.Valid || doc.Bot.CacheTime.Value != 0 {
		t.Fatalf("expected explicit bot.cacheTime=0, got %+v", doc.Bot.CacheTime)
	}
	if !doc.Bot.EchoLimit.Present || doc.Bot.EchoLimit.Null || !doc.Bot.EchoLimit.Valid || doc.Bot.EchoLimit.Value != 0 {
		t.Fatalf("expected explicit bot.echoLimit=0, got %+v", doc.Bot.EchoLimit)
	}

	// 2. Static catalog verification: ping -> LatencyProbe, speed_ab -> SpeedDual, notice text-only,
	//    disabled_probe disabled, zero leaked private URLs, exact backend static metadata.
	cat, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: koipyPath})
	if err != nil {
		t.Fatalf("LoadStaticCatalog(%s): %v", koipyPath, err)
	}
	if cat.DispatchScheduling != "pipeline" {
		t.Fatalf("DispatchScheduling = %q, want pipeline", cat.DispatchScheduling)
	}
	if len(cat.Templates) != 2 {
		t.Fatalf("expected exactly 2 static non-URL templates, got %d", len(cat.Templates))
	}
	if !cat.URLRuleExactNames["probe"] || !cat.URLRuleExactNames["probe_user"] {
		t.Fatalf("expected private URL rule names recorded as boolean markers only: %+v", cat.URLRuleExactNames)
	}
	for _, tpl := range cat.Templates {
		if tpl.Name == "probe" || tpl.Name == "probe_user" {
			t.Fatalf("private URL rule %q must never appear in StaticCatalog.Templates", tpl.Name)
		}
	}
	catDump := fmt.Sprintf("%+v", cat)
	for _, secret := range []string{
		"SYNTHETIC_M12_PRIV_SECRET_A",
		"SYNTHETIC_M12_PRIV_SECRET_B",
		"sub-a.example.invalid",
		"sub-b.example.invalid",
		"SYNTHETIC_LEGACY_KOIPY_PLACEHOLDER_NEVER_REUSE",
		"synthetic-only-bea-token",
	} {
		if strings.Contains(catDump, secret) {
			t.Fatalf("StaticCatalog leaked private URL or token %q", secret)
		}
	}

	// Verify commands & template bindings.
	getCmd := func(name string) migrate.StaticCommand {
		t.Helper()
		idxs := cat.CommandNameIndex[name]
		if len(idxs) != 1 {
			t.Fatalf("command %q expected 1 entry, got %v", name, idxs)
		}
		return cat.Commands[idxs[0]]
	}

	pingCmd := getCmd("ping")
	if !pingCmd.Enabled || !pingCmd.HasRuleDecl || pingCmd.RuleName != "LatencyProbe" ||
		pingCmd.BoundTemplateIdx < 0 || pingCmd.BoundRuleIsURL || pingCmd.Blocked {
		t.Fatalf("unexpected ping command binding: %+v", pingCmd)
	}
	latencyTpl := cat.Templates[pingCmd.BoundTemplateIdx]
	if latencyTpl.Name != "LatencyProbe" {
		t.Fatalf("ping bound template = %q, want LatencyProbe", latencyTpl.Name)
	}
	latChecks, latUnknown, latBlocked, latUnsup := cat.ResolveChecks(latencyTpl.Scripts)
	if len(latUnknown) != 0 || latBlocked || latUnsup || len(latChecks) != 2 {
		t.Fatalf("LatencyProbe checks must resolve cleanly to 2 pure-latency checks: items=%+v unknown=%v blocked=%t unsup=%t",
			latChecks, latUnknown, latBlocked, latUnsup)
	}
	if latChecks[0].CanonicalName != "TEST_PING_RTT" || latChecks[1].CanonicalName != "TEST_PING_CONN" {
		t.Fatalf("unexpected LatencyProbe resolved checks: %+v", latChecks)
	}

	speedCmd := getCmd("speed_ab")
	if !speedCmd.Enabled || !speedCmd.HasRuleDecl || speedCmd.RuleName != "SpeedDual" ||
		speedCmd.BoundTemplateIdx < 0 || speedCmd.BoundRuleIsURL || speedCmd.Blocked {
		t.Fatalf("unexpected speed_ab command binding: %+v", speedCmd)
	}
	speedTpl := cat.Templates[speedCmd.BoundTemplateIdx]
	if speedTpl.Name != "SpeedDual" {
		t.Fatalf("speed_ab bound template = %q, want SpeedDual", speedTpl.Name)
	}
	spChecks, spUnknown, spBlocked, spUnsup := cat.ResolveChecks(speedTpl.Scripts)
	if len(spUnknown) != 0 || spBlocked || spUnsup || len(spChecks) != 6 {
		t.Fatalf("SpeedDual checks must resolve cleanly to 6 supported checks incl. UDP_TYPE: items=%+v unknown=%v blocked=%t unsup=%t",
			spChecks, spUnknown, spBlocked, spUnsup)
	}
	hasUDP := false
	for _, it := range spChecks {
		if it.CanonicalName == "UDP_TYPE" {
			hasUDP = true
			break
		}
	}
	if !hasUDP {
		t.Fatalf("SpeedDual must include UDP_TYPE: %+v", spChecks)
	}

	noticeCmd := getCmd("notice")
	if !noticeCmd.Enabled || noticeCmd.HasRuleDecl || noticeCmd.BoundTemplateIdx != -1 ||
		!noticeCmd.HasText || strings.TrimSpace(noticeCmd.Text) == "" || noticeCmd.Blocked {
		t.Fatalf("notice must be an enabled unbound text_only command: %+v", noticeCmd)
	}

	disabledCmd := getCmd("disabled_probe")
	if disabledCmd.Enabled {
		t.Fatalf("disabled_probe must be disabled: %+v", disabledCmd)
	}

	// Verify static backends in catalog.
	getStaticBackend := func(id string) migrate.StaticBackend {
		t.Helper()
		idxs := cat.ExactBackendIndex[id]
		if len(idxs) != 1 {
			t.Fatalf("backend %q expected 1 entry, got %v", id, idxs)
		}
		return cat.Backends[idxs[0]]
	}
	sbA := getStaticBackend("beA")
	if sbA.APIVersion != 1 || !sbA.HasFixedDownloadURL || sbA.DNSCount != 2 || sbA.Hidden || sbA.Disabled || sbA.Blocked {
		t.Fatalf("unexpected static backend beA: %+v", sbA)
	}
	sbB := getStaticBackend("beB")
	if sbB.APIVersion != 2 || sbB.HasFixedDownloadURL || sbB.UsesDynamicAll || sbB.DNSCount != 3 || sbB.Hidden || sbB.Disabled || sbB.Blocked {
		t.Fatalf("unexpected static backend beB: %+v", sbB)
	}
	sbHidden := getStaticBackend("beHidden")
	if sbHidden.APIVersion != 2 || !sbHidden.Hidden || sbHidden.Disabled || sbHidden.Blocked {
		t.Fatalf("unexpected static backend beHidden: %+v", sbHidden)
	}

	// 3. M06 trial migration (Plan -> Apply) and owner-isolated live readback verification.
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "private", "m12-trial.db")
	dataKeyEnv := "TEST_M12_EX_DATA_KEY"
	indexKeyEnv := "TEST_M12_EX_INDEX_KEY"
	t.Setenv(dataKeyEnv, testBase64Key32(t))
	t.Setenv(indexKeyEnv, testBase64Key32(t))

	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  koipyPath,
		TargetPath:  dbPath,
		KeyEnv:      dataKeyEnv,
		IndexKeyEnv: indexKeyEnv,
	})
	if planCode != migrate.ExitOK || planRep.Status != migrate.StatusOK || planRep.PlanID == "" {
		t.Fatalf("migrate.Plan failed: code=%d status=%s findings=%+v", planCode, planRep.Status, planRep.Findings)
	}
	if planRep.SourceSummary.DynamicBlockers != 0 ||
		planRep.SourceSummary.PlannedActiveRules != 2 ||
		planRep.SourceSummary.PlannedStaticTemplates != 2 ||
		planRep.SourceSummary.PlannedAdminGrants != 1 ||
		planRep.SourceSummary.PlannedUseGrants != 2 ||
		planRep.SourceSummary.PlannedInviteGrants != 1 {
		t.Fatalf("unexpected M06 plan summary: %+v", planRep.SourceSummary)
	}

	ctx := context.Background()
	applyRep, applyCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   koipyPath,
		TargetPath:   dbPath,
		KeyEnv:       dataKeyEnv,
		IndexKeyEnv:  indexKeyEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != migrate.ExitOK || applyRep.Status != migrate.ApplyStatusApplied || applyRep.Receipt == nil {
		t.Fatalf("migrate.Apply failed: code=%d status=%s findings=%+v", applyCode, applyRep.Status, applyRep.Findings)
	}
	if applyRep.Receipt.PrivateRulesActive != 2 || applyRep.Receipt.StaticNameReservations != 2 {
		t.Fatalf("unexpected M06 apply receipt: %+v", applyRep.Receipt)
	}
	replayRep, replayCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   koipyPath,
		TargetPath:   dbPath,
		KeyEnv:       dataKeyEnv,
		IndexKeyEnv:  indexKeyEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if replayCode != migrate.ExitOK || replayRep.Status != migrate.ApplyStatusReplayed || !replayRep.Replayed {
		t.Fatalf("migrate.Apply idempotent replay failed: code=%d status=%s replayed=%t", replayCode, replayRep.Status, replayRep.Replayed)
	}

	keys, err := store.LoadCryptoKeyRingFromEnv(dataKeyEnv, indexKeyEnv)
	if err != nil {
		t.Fatalf("LoadCryptoKeyRingFromEnv: %v", err)
	}
	if err := store.PrecheckInitializedTelegramDB(ctx, dbPath, keys); err != nil {
		t.Fatalf("PrecheckInitializedTelegramDB failed on M12 migrated DB: %v", err)
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	auth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
		AllowedBackends:      []string{"beA", "beB"},
		AllowedModes:         []string{"ping", "speed"},
		MaxConcurrency:       2,
		MaxQueueDepth:        6,
		MaxNodesPerTask:      50,
		DailyNodeUnitLimit:   200,
		DailyWorkLimit:       2000,
		MaxDownloadDurationS: 15,
		MaxDownloadThreads:   4,
	})
	if err != nil {
		t.Fatalf("NewTelegramAuthorizer: %v", err)
	}

	actorAdmin := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   m12AdminUserUID,
		ChatID:   m12AdminUserUID,
		ChatType: access.ChatPrivate,
	}
	actorUser := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   m12RegularUID,
		ChatID:   m12RegularUID,
		ChatType: access.ChatPrivate,
	}

	subAdmin, err := auth.ResolveSubject(ctx, actorAdmin, time.Time{})
	if err != nil || !subAdmin.IsAdmin || !subAdmin.EffectiveUse || !subAdmin.ExecutionPolicyReady {
		t.Fatalf("unexpected admin subject resolution: sub=%+v err=%v", subAdmin, err)
	}
	subUser, err := auth.ResolveSubject(ctx, actorUser, time.Time{})
	if err != nil || subUser.IsAdmin || !subUser.EffectiveUse || !subUser.ExecutionPolicyReady {
		t.Fatalf("unexpected regular user subject resolution: sub=%+v err=%v", subUser, err)
	}

	// Owner-isolated private rule reads: each user reads own rule; admin CANNOT read regular user's rule.
	ownA, err := auth.GetOwnedPrivateRule(ctx, actorAdmin, "probe", time.Time{})
	if err != nil || ownA.Payload.URL != "https://sub-a.example.invalid/m12-owner-a?token=SYNTHETIC_M12_PRIV_SECRET_A" {
		t.Fatalf("admin failed to read own probe rule: rule=%+v err=%v", ownA, err)
	}
	if _, err := auth.GetOwnedPrivateRule(ctx, actorAdmin, "probe_user", time.Time{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("admin must NOT read another user's private rule probe_user, got err=%v", err)
	}

	ownB, err := auth.GetOwnedPrivateRule(ctx, actorUser, "probe_user", time.Time{})
	if err != nil || ownB.Payload.URL != "https://sub-b.example.invalid/m12-owner-b?token=SYNTHETIC_M12_PRIV_SECRET_B" {
		t.Fatalf("regular user failed to read own probe_user rule: rule=%+v err=%v", ownB, err)
	}
	if _, err := auth.GetOwnedPrivateRule(ctx, actorUser, "probe", time.Time{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("regular user must NOT read admin's private rule probe, got err=%v", err)
	}
}

func TestM12SyntheticServeTelegramExampleDisabledAndEnabled(t *testing.T) {
	servePath := filepath.Join("..", "..", "examples", "serve-telegram-m12.synthetic.yaml")

	rawBytes, err := os.ReadFile(servePath)
	if err != nil {
		t.Fatalf("read %s: %v", servePath, err)
	}
	assertSyntheticSafety(t, servePath, string(rawBytes))
	if strings.Contains(string(rawBytes), "SYNTHETIC_LEGACY_KOIPY_PLACEHOLDER_NEVER_REUSE") {
		t.Fatalf("serve-telegram-m12.synthetic.yaml must never reuse legacy Koipy bot-token")
	}

	// Core serve secrets (non-Telegram) only.
	hmacVal := "synth-m12-serve-hmac-root-0123456789abcdef"
	t.Setenv("KOIGO_SERVE_HMAC_SECRET", hmacVal)
	t.Setenv("KOIGO_API_DEMO_TOKEN", "synth-m12-api-demo-token-001")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "synth-m12-backend-bea-token-001")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "synth-m12-backend-beb-token-002")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "synth-m12-backend-behidden-token-003")

	// Explicitly guarantee Telegram token/key env vars are unset while telegram.enabled=false.
	unsetForTest(t, "KOIGO_TEST_BOT_TOKEN")
	unsetForTest(t, "KOIGO_TEST_DATA_KEY")
	unsetForTest(t, "KOIGO_TEST_INDEX_KEY")

	// 1. As-is LoadServeFile: telegram.enabled=false and management.enabled=false require ZERO Telegram secrets.
	cfgOff, err := LoadServeFile(servePath)
	if err != nil {
		t.Fatalf("LoadServeFile(%s) with telegram disabled failed: %v", servePath, err)
	}
	if cfgOff.Telegram.Enabled {
		t.Fatalf("serve-telegram-m12.synthetic.yaml MUST default to telegram.enabled=false")
	}
	if cfgOff.Management.Enabled {
		t.Fatalf("serve-telegram-m12.synthetic.yaml MUST default to management.enabled=false")
	}
	if cfgOff.Telegram.Token != "" || cfgOff.Telegram.Keys != nil || len(cfgOff.Telegram.HMACRoot) != 0 {
		t.Fatalf("disabled Telegram config must not resolve token, keys, or HMACRoot: %s", cfgOff.Telegram)
	}
	assertM12BackendCapabilities(t, cfgOff)

	// 2. Toggle ONLY telegram.enabled -> true in-memory with synthetic env vars (management stays disabled!).
	botTok := "900000001:SYNTHETIC_M12_SERVE_TEST_BOT_TOKEN_VALUE"
	dataKey := testBase64Key32(t)
	indexKey := testBase64Key32(t)
	t.Setenv("KOIGO_TEST_BOT_TOKEN", botTok)
	t.Setenv("KOIGO_TEST_DATA_KEY", dataKey)
	t.Setenv("KOIGO_TEST_INDEX_KEY", indexKey)

	enabledBytes := toggleTelegramEnabledInYAML(t, rawBytes)
	cfgOn, err := ParseServeConfig(enabledBytes, filepath.Dir(servePath))
	if err != nil {
		t.Fatalf("ParseServeConfig(%s toggled enabled=true) failed: %v", servePath, err)
	}
	if !cfgOn.Telegram.Enabled {
		t.Fatalf("expected Telegram.Enabled=true after toggle")
	}
	if cfgOn.Management.Enabled {
		t.Fatalf("enabling Telegram must NOT auto-enable Management")
	}

	tg := cfgOn.Telegram
	if tg.Transport != DefaultTelegramTransport {
		t.Fatalf("Transport = %q, want %q", tg.Transport, DefaultTelegramTransport)
	}
	if !tg.ProtectContent {
		t.Fatalf("ProtectContent = false, want true")
	}
	if tg.ExpectedBotID != m12BotID {
		t.Fatalf("ExpectedBotID = %d, want %d", tg.ExpectedBotID, m12BotID)
	}
	if !reflect.DeepEqual(tg.AllowedGroupIDs, []int64{m12GroupChatID}) {
		t.Fatalf("AllowedGroupIDs = %v, want [%d]", tg.AllowedGroupIDs, m12GroupChatID)
	}
	if !tg.IsGroupAllowed(m12GroupChatID) || tg.IsGroupAllowed(m12AdminUserUID) {
		t.Fatalf("IsGroupAllowed returned unexpected result")
	}
	wantCatalog := filepath.Join(filepath.Dir(servePath), "koipy-m12-bot.synthetic.yaml")
	if filepath.Clean(tg.CatalogPath) != filepath.Clean(wantCatalog) {
		t.Fatalf("CatalogPath = %q, want %q", tg.CatalogPath, wantCatalog)
	}
	if _, err := os.Stat(tg.CatalogPath); err != nil {
		t.Fatalf("resolved CatalogPath %q does not exist: %v", tg.CatalogPath, err)
	}
	if tg.DBPath != cfgOn.DBPath {
		t.Fatalf("Telegram.DBPath = %q, want main DBPath %q", tg.DBPath, cfgOn.DBPath)
	}
	if tg.HTTPProxy != "" {
		t.Fatalf("expected empty HTTPProxy when http_proxy_env is omitted, got %q", tg.HTTPProxy)
	}
	if tg.SessionTTL != 10*time.Minute || tg.ConfirmTTL != 2*time.Minute ||
		tg.DraftMaxTTL != 30*time.Minute || tg.PollTimeout != 25*time.Second ||
		tg.ProgressMinInterval != 3*time.Second {
		t.Fatalf("unexpected Telegram TTLs/intervals: session=%s confirm=%s draft=%s poll=%s progress=%s",
			tg.SessionTTL, tg.ConfirmTTL, tg.DraftMaxTTL, tg.PollTimeout, tg.ProgressMinInterval)
	}

	// Verify strict Telegram policy bounds & backend scoping (beHidden excluded).
	pol := tg.Policy
	if !reflect.DeepEqual(pol.Access.AllowedBackends, []string{"beA", "beB"}) {
		t.Fatalf("AllowedBackends = %v, want [beA beB]", pol.Access.AllowedBackends)
	}
	if !reflect.DeepEqual(pol.Access.AllowedModes, []string{"ping", "speed"}) {
		t.Fatalf("AllowedModes = %v, want [ping speed]", pol.Access.AllowedModes)
	}
	if pol.Access.MaxConcurrency != 2 || pol.Access.MaxQueueDepth != 6 ||
		pol.Access.MaxNodesPerTask != 50 || pol.Access.DailyNodeUnitLimit != 200 ||
		pol.Access.DailyWorkLimit != 2000 || pol.Access.MaxDownloadDurationS != 15 ||
		pol.Access.MaxDownloadThreads != 4 {
		t.Fatalf("unexpected Telegram policy bounds: %+v", pol.Access)
	}
	if pol.Access.AdminFullIPExempt || pol.Access.AllowSubscriptionImport ||
		pol.AllowDynamicAll || pol.AllowExternalSubconverter || pol.AllowPrivateRuleSubconverter {
		t.Fatalf("unexpected permissive policy flags: %+v", pol)
	}
	if pol.RenderLimits.RowsPerPage != 32 || pol.RenderLimits.MaxPixelsPerPage != 16000000 ||
		pol.RenderLimits.MaxConcurrency != 1 || pol.RenderLimits.MaxPagesPerTask != 8 {
		t.Fatalf("unexpected render limits: %+v", pol.RenderLimits)
	}

	assertM12BackendCapabilities(t, cfgOn)

	// Verify domain-separated HMAC derivation (restart-stable & strictly independent of Bot Token).
	wantRoot := DeriveTelegramDomainSecret(cfgOn.HMACSecret, TelegramHMACDomainRoot)
	if len(tg.HMACRoot) != 32 || !bytes.Equal(tg.HMACRoot, wantRoot) {
		t.Fatalf("HMACRoot mismatch with DeriveTelegramDomainSecret")
	}
	if bytes.Equal(tg.HMACRoot, cfgOn.HMACSecret) {
		t.Fatalf("HMACRoot must be domain-derived, not raw HMACSecret")
	}
	dCallback := tg.DeriveDomainSecret(TelegramHMACDomainCallback)
	dIdem := tg.DeriveDomainSecret(TelegramHMACDomainIdempotency)
	dSession := tg.DeriveDomainSecret(TelegramHMACDomainSession)
	dBotKey := tg.DeriveDomainSecret(TelegramHMACDomainBotKey)
	derived := [][]byte{dCallback, dIdem, dSession, dBotKey}
	for i := range derived {
		if len(derived[i]) != 32 {
			t.Fatalf("derived domain key[%d] length = %d, want 32", i, len(derived[i]))
		}
		for j := i + 1; j < len(derived); j++ {
			if bytes.Equal(derived[i], derived[j]) {
				t.Fatalf("derived domain keys %d and %d must be distinct", i, j)
			}
		}
	}

	// Rotating Bot Token must NOT alter HMACRoot.
	t.Setenv("KOIGO_TEST_BOT_TOKEN", "900000001:SYNTHETIC_ROTATED_TEST_BOT_TOKEN_VALUE")
	cfgRotated, err := ParseServeConfig(enabledBytes, filepath.Dir(servePath))
	if err != nil {
		t.Fatalf("ParseServeConfig after Bot Token rotation failed: %v", err)
	}
	if !bytes.Equal(tg.HMACRoot, cfgRotated.Telegram.HMACRoot) {
		t.Fatalf("HMACRoot changed after Bot Token rotation; must derive strictly from service HMAC")
	}

	// String()/GoString() redaction check.
	formatted := fmt.Sprintf("%s | %#v", tg.String(), tg)
	for _, secret := range []string{botTok, hmacVal, dataKey, indexKey, hex.EncodeToString(tg.HMACRoot)} {
		if strings.Contains(formatted, secret) {
			t.Fatalf("ResolvedTelegramConfig formatting leaked secret %q: %s", secret, formatted)
		}
	}
}

func assertM12BackendCapabilities(t *testing.T, cfg *ResolvedServeConfig) {
	t.Helper()
	if len(cfg.Backends) != 3 {
		t.Fatalf("expected 3 backends (beA, beB, beHidden), got %d", len(cfg.Backends))
	}

	capA, ok := cfg.BackendCapabilities["beA"]
	if !ok {
		t.Fatalf("missing BackendCapabilities[beA]")
	}
	if !capA.SupportsUDPConfigured || !capA.SupportsUDP ||
		!capA.FixedDownloadURLConfigured || !capA.FixedDownloadURL ||
		!capA.HasExplicitDNS || !reflect.DeepEqual(capA.DNSServers, []string{"198.51.100.53:53", "198.51.100.54:53"}) ||
		capA.STUNURL != "stun://stun.example.invalid:3478" || capA.Hidden {
		t.Fatalf("unexpected beA capability: %+v", capA)
	}
	if cfg.Backends[0].APIVersion != miaospeed.APIV1 || !cfg.Backends[0].HasFixedDownloadURL ||
		!cfg.Backends[0].SupportsUDP || cfg.Backends[0].MaxDownloadDurationS != 8 ||
		cfg.Backends[0].MaxDownloadThreads != 1 || len(cfg.Backends[0].DNSServers) != 2 {
		t.Fatalf("unexpected beA BackendSpec: %+v", cfg.Backends[0])
	}

	capB, ok := cfg.BackendCapabilities["beB"]
	if !ok {
		t.Fatalf("missing BackendCapabilities[beB]")
	}
	if !capB.SupportsUDPConfigured || !capB.SupportsUDP ||
		!capB.FixedDownloadURLConfigured || capB.FixedDownloadURL ||
		!capB.HasExplicitDNS || !reflect.DeepEqual(capB.DNSServers, []string{"203.0.113.53:53", "203.0.113.54:53", "203.0.113.55:53"}) ||
		capB.STUNURL != "stun://stun.example.invalid:3478" || capB.Hidden {
		t.Fatalf("unexpected beB capability: %+v", capB)
	}
	if cfg.Backends[1].APIVersion != miaospeed.APIV2 || cfg.Backends[1].HasFixedDownloadURL ||
		!cfg.Backends[1].SupportsUDP || cfg.Backends[1].MaxDownloadDurationS != 5 ||
		cfg.Backends[1].MaxDownloadThreads != 2 || len(cfg.Backends[1].DNSServers) != 3 {
		t.Fatalf("unexpected beB BackendSpec: %+v", cfg.Backends[1])
	}

	capH, ok := cfg.BackendCapabilities["beHidden"]
	if !ok {
		t.Fatalf("missing BackendCapabilities[beHidden]")
	}
	if !capH.SupportsUDPConfigured || capH.SupportsUDP ||
		!capH.FixedDownloadURLConfigured || capH.FixedDownloadURL ||
		!capH.HasExplicitDNS || capH.DNSServers == nil || len(capH.DNSServers) != 0 ||
		!capH.Hidden {
		t.Fatalf("unexpected beHidden capability: %+v", capH)
	}
	if cfg.Backends[2].APIVersion != miaospeed.APIV2 || cfg.Backends[2].SupportsUDP ||
		!cfg.Backends[2].HasExplicitDNS || cfg.Backends[2].DNSServers == nil || len(cfg.Backends[2].DNSServers) != 0 {
		t.Fatalf("unexpected beHidden BackendSpec: %+v", cfg.Backends[2])
	}
}

func toggleTelegramEnabledInYAML(t *testing.T, raw []byte) []byte {
	t.Helper()
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	target := "telegram:\n  enabled: false\n"
	replacement := "telegram:\n  enabled: true\n"
	if strings.Count(norm, target) != 1 {
		t.Fatalf("expected exactly one %q block in serve-telegram-m12.synthetic.yaml", target)
	}
	return []byte(strings.Replace(norm, target, replacement, 1))
}

func unsetForTest(t *testing.T, key string) {
	t.Helper()
	orig, existed := os.LookupEnv(key)
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv(key, orig)
		} else {
			_ = os.Unsetenv(key)
		}
	})
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("Unsetenv(%s): %v", key, err)
	}
}

func assertSyntheticSafety(t *testing.T, path, content string) {
	t.Helper()
	lower := strings.ToLower(content)
	for _, forbidden := range []string{
		"api.telegram.org",
		"t.me/",
		"cp.cloudflare.com",
		"google.com",
		"gstatic.com",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("%s must remain 100%% synthetic (.invalid domains only); found %q", path, forbidden)
		}
	}
}
