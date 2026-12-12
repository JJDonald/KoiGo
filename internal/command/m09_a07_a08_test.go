package command

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	m09UserAUID      int64  = 9007199254746001
	m09UserAUIDStr   string = "9007199254746001"
	m09UserBUID      int64  = 9007199254746002
	m09UserBUIDStr   string = "9007199254746002"
	m09AdminUID      int64  = 9007199254746003
	m09AdminUIDStr   string = "9007199254746003"
	m09RevokedUID    int64  = 9007199254746004
	m09RevokedUIDStr string = "9007199254746004"
	m09UnauthUID     int64  = 9007199254746099
	m09InviteChatID  int64  = -1009876543210

	m09SecretURLMark   = "SYNTH_M09_PRIVATE_URL_SECRET_7781"
	m09SecretRuleMark  = "SYNTH_M09_PRIVATE_RULE_NAME_7782"
	m09SecretRegexMark = "SYNTH_M09_REGEX_SECRET_7783"
	m09SecretJSMark    = "SYNTH_M09_JS_INLINE_SECRET_7784"
	m09SecretDNSMark   = "198.51.100.253"
	m09SecretTokMark   = "SYNTH_M09_BACKEND_TOK_SECRET_7785"
)

type m09TestEnv struct {
	t       *testing.T
	st      *store.Store
	keys    *store.CryptoKeyRing
	catalog *migrate.StaticCatalog
	tgAuth  *access.TelegramAuthorizer
	res     *Resolver
	now     time.Time
}

func dmActor(uid int64) access.VerifiedTelegramIdentity {
	return access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   uid,
		ChatID:   uid,
		ChatType: access.ChatPrivate,
	}
}

func groupActor(chatID int64) access.VerifiedTelegramIdentity {
	return access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorGroup,
		ChatID:   chatID,
		ChatType: access.ChatSupergroup,
	}
}

func newM09Env(t *testing.T, extraYAML string) *m09TestEnv {
	t.Helper()
	ctx := context.Background()

	dk := make([]byte, 32)
	ik := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(ik); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_M09_DATA_KEY", base64.StdEncoding.EncodeToString(dk))
	t.Setenv("TEST_M09_INDEX_KEY", base64.StdEncoding.EncodeToString(ik))
	keys, err := store.LoadCryptoKeyRingFromEnv("TEST_M09_DATA_KEY", "TEST_M09_INDEX_KEY")
	if err != nil {
		t.Fatal(err)
	}

	baseYAML := `log-level: info
bot:
  bot-token: "9988776655:SYNTH_BOT_TOKEN_M09"
  commands:
    - name: scan
      title: "Custom Scan"
      rule: Probe
      enable: true
      pin: true
      attachToInvite: false
    - name: bad_tpl_case
      rule: probe
      enable: true
    - name: url_bound_cmd
      rule: UrlRuleInYaml
      enable: true
    - name: disabled_scan
      rule: Probe
      enable: false
    - name: notice
      title: "Static Notice"
      text: "Synthetic plain notice text"
      enable: true
    - name: Probe
      text: "Plain command sharing template name"
      enable: true
    - name: mismatched_be_cmd
      rule: MismatchTpl
      enable: true
    - name: dup_cmd
      rule: Probe
      enable: true
    - name: dup_cmd
      rule: Probe
      enable: true
    - name: topo
      enable: true
    - name: analyze
      enable: true

rules:
  - name: Probe
    slaveid: "east"
    script:
      - TEST_PING_RTT
      - TEST_PING_CONN
    runtime:
      sort: "HTTP升序"
      excludeFilter: "模板排除"
      duration: 9
      speedThreads: 2
  - name: MismatchTpl
    slaveid:
      - "east"
      - "missing_be"
    script:
      - TEST_PING_RTT
    runtime:
      sort: "rtt"
  - name: UrlRuleInYaml
    url: "https://sub.example.invalid/should-never-be-public"
    owner: 9007199254746001
    slaveid: "east"

runtime:
  duration: 12
  speedThreads: 2
  sort: "origin"
  dnsServer:
    - "` + m09SecretDNSMark + `"

scriptConfig:
  scripts:
    - name: TEST_PING_CONN
      type: gofunc
      rank: 20
      enable: true
    - name: TEST_PING_RTT
      type: gofunc
      rank: 10
      enable: true
    - name: nf_check
      type: gojajs
      content: "function handler() { return '` + m09SecretJSMark + `'; }"
      rank: 15
      enable: true
    - name: GEOIP_INBOUND
      type: gofunc
      rank: 5
      enable: true
    - name: GEOIP_OUTBOUND
      type: gofunc
      rank: 6
      enable: true

slaveConfig:
  speedScheduling: pipeline
  slaves:
    - id: "east"
      type: miaospeed
      address: "east.example.invalid:443"
      path: "/ws"
      tls: true
      invoker: "100001"
      token: "` + m09SecretTokMark + `"
      option:
        apiVersion: 2
        downloadDuration: 8
        downloadThreading: 1
        dnsServer:
          - "` + m09SecretDNSMark + `"
    - id: "west"
      type: miaospeed
      address: "west.example.invalid:443"
      path: "/ws"
      tls: true
      invoker: "100001"
      token: "` + m09SecretTokMark + `"
      option:
        apiVersion: 1
        downloadDuration: 5
        downloadThreading: 2
    - id: "north"
      type: miaospeed
      address: "north.example.invalid:443"
      path: "/ws"
      tls: true
      invoker: "100001"
      token: "` + m09SecretTokMark + `"
      option:
        apiVersion: 1
        downloadDuration: 6
        downloadThreading: 1
    - id: "unauth_be"
      type: miaospeed
      address: "unauth.example.invalid:443"
      path: "/ws"
      tls: true
      invoker: "100001"
      token: "` + m09SecretTokMark + `"
      option:
        apiVersion: 1
    - id: "disabled_be"
      type: miaospeed
      address: "disabled.example.invalid:443"
      path: "/ws"
      tls: true
      enable: false
      invoker: "100001"
      token: "` + m09SecretTokMark + `"
    - id: "rev_be"
      type: miaospeed
      reverse: true
      reverseListen: "127.0.0.1:9999"
      token: "` + m09SecretTokMark + `"
` + extraYAML

	cat, err := migrate.LoadStaticCatalogBytes([]byte(baseYAML), "")
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes: %v", err)
	}
	cat.BotUsername = "koigo_synth_bot"

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "private", "m09-test.db")
	dummyCfg := filepath.Join(tmpDir, "src.yaml")

	incA := "规则包含A"
	excA := "规则排除A"
	durA := int64(7)
	thrA := int64(2)
	sortA := "rtt"
	sortO := "o"
	sortRas := "ras"
	limUserThr := int64(4)

	// Seed encrypted SQLite with User A, User B, Admin, Revoked User, and Invite Group!
	// Note: User A AND User B BOTH own a private rule with the EXACT SAME NAME ("probe") AND SAME URL!
	if _, err := store.ApplyTrialMigration(ctx, dbPath, dummyCfg, keys, store.TrialMigrationBatch{
		PlanID:        "mp1_m09_test_seed_0001",
		PolicyVersion: "m06-v2",
		SourceSHA256:  "m09-seed",
		CountsJSON:    `{"identities":5,"private_rules":5}`,
		BuildReceipt: func(runID string, appliedAt time.Time, auditOps int) (string, error) {
			b, err := json.Marshal(map[string]any{"run_id": runID, "audit_ops": auditOps})
			return string(b), err
		},
		Identities: []store.TrialIdentityInput{
			{
				Key: "userA", Kind: store.IdentityKindTelegramUID, LookupValue: m09UserAUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: m09UserAUIDStr},
				Source:  "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"},
				},
			},
			{
				Key: "userB", Kind: store.IdentityKindTelegramUID, LookupValue: m09UserBUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: m09UserBUIDStr},
				Source:  "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"},
				},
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
			{
				Key: "revoked", Kind: store.IdentityKindTelegramUID, LookupValue: m09RevokedUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: m09RevokedUIDStr},
				Source:  "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionUse, Enabled: false, Source: "koipy_yaml:revoked", ReasonCode: "seed_revoked"},
				},
			},
			{
				Key: "invGrp", Kind: store.IdentityKindTelegramGroup, LookupValue: "-1009876543210",
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramGroup, ChatID: "-1009876543210"},
				Source:  "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionInviteGroup, Enabled: true, Source: "koipy_yaml:invite", ReasonCode: "seed"},
				},
			},
		},
		PrivateRules: []store.TrialPrivateRuleInput{
			{
				OwnerKey: "userA", ExactName: "probe", Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "probe",
					URL:            "https://sub.example.invalid/shared-same-url/" + m09SecretURLMark,
					Scripts:        []string{"TEST_PING_RTT", "SPEED_AVERAGE"},
					SlaveIDs:       []string{"west"},
					Runtime: &store.PrivateRuleRuntime{
						IncludeFilter: &incA,
						ExcludeFilter: &excA,
						Duration:      &durA,
						SpeedThreads:  &thrA,
						Sort:          &sortA,
						LegacyLimits:  &store.LegacyRuleLimits{UserMaxThreads: &limUserThr},
					},
				},
			},
			{
				OwnerKey: "userA", ExactName: m09SecretRuleMark, Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           m09SecretRuleMark,
					URL:            "https://sub.example.invalid/" + m09SecretURLMark + "?token=abc&x=1+2%203",
				},
			},
			{
				OwnerKey: "userA", ExactName: "ping_only_sub", Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "ping_only_sub",
					URL:            "https://sub.example.invalid/r03-ping-only",
					SlaveIDs:       []string{"east"},
					Scripts:        []string{"TEST_PING_RTT", "TEST_PING_CONN"},
					Runtime:        &store.PrivateRuleRuntime{Sort: &sortO},
				},
			},
			{
				OwnerKey: "userA", ExactName: "no_scripts_sub", Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "no_scripts_sub",
					URL:            "https://sub.example.invalid/r03-no-scripts",
					SlaveIDs:       []string{"east"},
					Runtime:        &store.PrivateRuleRuntime{Sort: &sortRas},
				},
			},
			{
				OwnerKey: "userB", ExactName: "probe", Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "probe",
					URL:            "https://sub.example.invalid/shared-same-url/" + m09SecretURLMark,
				},
			},
			{
				OwnerKey: "userB", ExactName: "only_b_rule", Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "only_b_rule",
					URL:            "https://sub.example.invalid/only-b",
				},
			},
			{
				OwnerKey: "revoked", ExactName: "quarantined_sub", Status: store.PrivateRuleStatusQuarantined,
				QuarantineReason: "owner_unauthorized",
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "quarantined_sub",
					URL:            "https://sub.example.invalid/quarantined",
				},
			},
		},
	}); err != nil {
		t.Fatalf("ApplyTrialMigration seed: %v", err)
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	tgAuth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
		AllowedBackends:       []string{"east", "west", "north"},
		AllowedModes:          []string{"ping", "speed"},
		MaxConcurrency:        2,
		MaxQueueDepth:         6,
		MaxNodesPerTask:       100,
		DailyNodeUnitLimit:    500,
		DailyWorkLimit:        5000,
		MaxDownloadDurationS:  30,
		MaxDownloadThreads:    4,
		AdminFullIPExempt:     false,
		AllowedFullIPCommands: []string{"topo", "analyze"},
	})
	if err != nil {
		t.Fatalf("NewTelegramAuthorizer: %v", err)
	}

	resolver, err := NewResolver(cat, tgAuth)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	return &m09TestEnv{
		t:       t,
		st:      st,
		keys:    keys,
		catalog: cat,
		tgAuth:  tgAuth,
		res:     resolver,
		now:     time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}
}

func hasDiagCode(diags []Diagnostic, code string) bool {
	for _, d := range diags {
		if d.Code == code {
			return true
		}
	}
	return false
}

func TestM09_A07_RegistrationCaseIsolationPermissionsAndLiveClock(t *testing.T) {
	env := newM09Env(t, "")
	ctx := context.Background()

	// 1. Custom command name != template name (`/scan` -> template `Probe`), combined with personal rule differing only in case (`probe`):
	//    Template decides checks/backend/sort/exclude; personal rule provides encrypted source & fills missing include!
	pScan := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/scan probe",
		Now:     env.now,
	})
	prev := pScan.Preview()
	if prev.Status != StatusCandidateReady {
		t.Fatalf("/scan probe expected candidate_ready, got %s diags=%+v", prev.Status, prev.Diagnostics)
	}
	if prev.CommandKind != CommandKindCustomTest || prev.TemplateRef == "" {
		t.Fatalf("expected custom_test with TemplateRef, got %+v", prev)
	}
	if prev.Source.Category != "private_rule" || !prev.Source.Resolved || !strings.HasPrefix(prev.Source.PrivateRuleRef, "private_rule:pr_") {
		t.Fatalf("unexpected source: %+v", prev.Source)
	}
	// Template backend ("east") takes precedence over personal rule backend ("west")!
	if len(prev.Backends.Selected) != 1 || prev.Backends.Selected[0].Alias != "east" || prev.Backends.Source != "template" {
		t.Fatalf("template backend must override personal rule backend: %+v", prev.Backends)
	}
	// Template checks ([TEST_PING_RTT rank=10, TEST_PING_CONN rank=20]) override personal rule checks!
	if prev.Checks.Source != "template" || prev.Checks.Mode != "ping" || len(prev.Checks.Items) != 2 ||
		prev.Checks.Items[0].Identifier != "builtin:TEST_PING_RTT" || prev.Checks.Items[1].Identifier != "builtin:TEST_PING_CONN" {
		t.Fatalf("template checks must win and stay rank-sorted: %+v", prev.Checks)
	}
	// Template sort ("http_asc") wins over personal rule sort ("rtt_asc")!
	if prev.Sort.Effective != string(SortHTTPAsc) || prev.Sort.Source != "template" {
		t.Fatalf("template sort must win: %+v", prev.Sort)
	}
	// Template had excludeFilter but NO includeFilter -> exclude from template, include filled from personal_rule!
	if !prev.Filters.IncludeConfigured || prev.Filters.IncludeSource != "personal_rule" ||
		!prev.Filters.ExcludeConfigured || prev.Filters.ExcludeSource != "template" {
		t.Fatalf("expected include=personal_rule & exclude=template, got %+v", prev.Filters)
	}
	// Pure latency plan MUST NOT carry download duration/threads!
	if prev.Parameters.Duration.Applicable || prev.Parameters.Threads.Applicable {
		t.Fatalf("pure latency plan must mark duration/threads not applicable: %+v", prev.Parameters)
	}
	// Quota before M10 Prepare MUST be unknown (nil), NEVER 0!
	if prev.Quota.Status != "unknown_before_prepare" || prev.Quota.NodeCount != nil || prev.Quota.NodeUnits != nil || prev.Quota.WorkUnits != nil {
		t.Fatalf("quota before prepare must be unknown/nil, got %+v", prev.Quota)
	}
	// Ordinary command MUST NEVER gain full-IP eligibility!
	if prev.FullIP.Eligible {
		t.Fatalf("ordinary /scan must never be full_ip eligible: %+v", prev.FullIP)
	}

	// 2. Case-exact personal rule lookup: `/scan Probe` fails for User A who only owns lowercase `probe`!
	pCaseMiss := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/scan Probe",
		Now:     env.now,
	})
	if pCaseMiss.Status() != StatusBlocked || !hasDiagCode(pCaseMiss.Preview().Diagnostics, "source_private_rule_not_found") {
		t.Fatalf("case-mismatched private rule must block without fallback: %+v", pCaseMiss.Preview())
	}

	// 3. Command binding missing / case-mismatched template (`bad_tpl_case` -> `rule: probe`, while only template `Probe` exists):
	//    MUST block and NEVER fall back to User A's private rule `probe`!
	pBadTpl := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/bad_tpl_case probe",
		Now:     env.now,
	})
	if pBadTpl.Status() != StatusBlocked || !hasDiagCode(pBadTpl.Preview().Diagnostics, "command_template_not_found") {
		t.Fatalf("missing/case-mismatched template must block, never fall back to private rule: %+v", pBadTpl.Preview())
	}

	// 4. Command binding URL-bearing rule in YAML -> MUST block (`command_binds_url_rule_prohibited`)!
	pURLCmd := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/url_bound_cmd",
		Now:     env.now,
	})
	if pURLCmd.Status() != StatusBlocked || !hasDiagCode(pURLCmd.Preview().Diagnostics, "command_binds_url_rule_prohibited") {
		t.Fatalf("URL-bound command must be blocked: %+v", pURLCmd.Preview())
	}

	// 5. Duplicate command name in bot.commands[] -> MUST block, never silently override!
	pDup := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/dup_cmd probe",
		Now:     env.now,
	})
	if pDup.Status() != StatusBlocked || !hasDiagCode(pDup.Preview().Diagnostics, "command_name_duplicate_ambiguous") {
		t.Fatalf("duplicate command name must block: %+v", pDup.Preview())
	}

	// 6. Two users owning same-name ("probe") AND same-URL private rules are strictly isolated;
	//    Admin also CANNOT read User A's or User B's private rules!
	pUserBProbe := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserBUID),
		RawText: "/scan probe",
		Now:     env.now,
	})
	if pUserBProbe.Status() != StatusCandidateReady {
		t.Fatalf("User B own probe expected candidate_ready: %+v", pUserBProbe.Preview())
	}
	if pUserBProbe.Preview().Source.PrivateRuleRef == prev.Source.PrivateRuleRef {
		t.Fatalf("User A and User B must resolve distinct private rule IDs, both got %s", prev.Source.PrivateRuleRef)
	}
	// User A cannot see User B's exclusive rule `only_b_rule`.
	pCross := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/scan only_b_rule",
		Now:     env.now,
	})
	if pCross.Status() != StatusBlocked || !hasDiagCode(pCross.Preview().Diagnostics, "source_private_rule_not_found") {
		t.Fatalf("cross-user private rule must be invisible: %+v", pCross.Preview())
	}
	// Admin cannot see User A's `probe`!
	pAdminCross := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09AdminUID),
		RawText: "/scan probe",
		Now:     env.now,
	})
	if pAdminCross.Status() != StatusBlocked || !hasDiagCode(pAdminCross.Preview().Diagnostics, "source_private_rule_not_found") {
		t.Fatalf("admin must NOT see another user's private rule: %+v", pAdminCross.Preview())
	}

	// 7. Plain text commands, unbound command sharing template name (`Probe`), disabled command, invite buttons, deferred built-ins.
	pText := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: "/notice", Now: env.now})
	textBody, textOK := pText.TextReplyContent()
	if pText.Status() != StatusTextOnly || !textOK || textBody != "Synthetic plain notice text" ||
		pText.Preview().TextReply == nil || !pText.Preview().TextReply.Configured || pText.Preview().TextReply.ByteLength != len("Synthetic plain notice text") {
		t.Fatalf("plain text command mismatch: prev=%+v body=%q ok=%v", pText.Preview(), textBody, textOK)
	}
	if pTextJSON, err := json.Marshal(pText.Preview()); err != nil || strings.Contains(strings.ToLower(string(pTextJSON)), "synthetic plain notice text") {
		t.Fatalf("sanitized PlanPreview MUST NOT echo raw text_only body: err=%v json=%s", err, string(pTextJSON))
	}
	pUnboundSameName := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: "/Probe probe", Now: env.now})
	if pUnboundSameName.Status() != StatusTextOnly {
		t.Fatalf("unbound command sharing template name must stay text_only, got %+v", pUnboundSameName.Preview())
	}
	pDisabled := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: "/disabled_scan probe", Now: env.now})
	if pDisabled.Status() != StatusBlocked || !hasDiagCode(pDisabled.Preview().Diagnostics, "command_disabled") {
		t.Fatalf("disabled command must block: %+v", pDisabled.Preview())
	}
	for _, invBtn := range []string{"/full probe", "/ping probe", "/udptype probe"} {
		p := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: invBtn, Now: env.now})
		if p.Status() != StatusBlocked || !hasDiagCode(p.Preview().Diagnostics, "command_unknown") {
			t.Fatalf("invite button token %q must NOT auto-register as top-level command: %+v", invBtn, p.Preview())
		}
	}
	for _, tc := range []struct {
		cmd  string
		code string
	}{
		{"/uspeed probe", "command_uspeed_unsupported_api_v3"},
		{"/invite", "command_invite_deferred"},
		{"/re", "command_retest_deferred"},
	} {
		p := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: tc.cmd, Now: env.now})
		if p.Status() != StatusUnsupported || !hasDiagCode(p.Preview().Diagnostics, tc.code) {
			t.Fatalf("deferred builtin %q expected unsupported/%s, got %+v", tc.cmd, tc.code, p.Preview())
		}
	}

	// 8. Unauthorized, revoked, quarantined, invite-group, anonymous, bot, channel actors -> ALL blocked BEFORE reading source!
	unauthCases := []struct {
		name  string
		actor access.VerifiedTelegramIdentity
		code  string
	}{
		{"unauth_user", dmActor(m09UnauthUID), "actor_not_authorized"},
		{"revoked_user", dmActor(m09RevokedUID), "actor_use_not_authorized"},
		{"invite_group_actor", groupActor(m09InviteChatID), "actor_group_cannot_run_test"},
		{"anonymous_admin", access.VerifiedTelegramIdentity{Kind: access.TelegramActorPersonal, UserID: m09UserAUID, ChatID: m09InviteChatID, ChatType: access.ChatSupergroup, IsAnonymousAdmin: true}, "actor_not_verified_personal"},
		{"bot_actor", access.VerifiedTelegramIdentity{Kind: access.TelegramActorPersonal, UserID: m09UserAUID, ChatID: m09UserAUID, ChatType: access.ChatPrivate, IsBot: true}, "actor_not_verified_personal"},
		{"channel_post", access.VerifiedTelegramIdentity{Kind: access.TelegramActorPersonal, UserID: m09UserAUID, ChatID: m09InviteChatID, ChatType: access.ChatChannel, IsChannelPost: true}, "actor_not_verified_personal"},
	}
	for _, tc := range unauthCases {
		// Notice `/scan` has `pin: true` — pinned menu MUST NOT grant authorization!
		p := env.res.Resolve(ctx, ResolveInput{Actor: tc.actor, RawText: "/scan probe", Now: env.now})
		if p.Status() != StatusBlocked || !hasDiagCode(p.Preview().Diagnostics, tc.code) {
			t.Fatalf("%s: expected blocked/%s, got %+v", tc.name, tc.code, p.Preview())
		}
		if p.Preview().Source.Resolved {
			t.Fatalf("%s: unauthorized actor must never resolve source", tc.name)
		}
	}

	// Re-granting `use` to previously revoked owner MUST NOT un-quarantine their `quarantined_sub` rule!
	if _, err := env.st.ChangeTelegramGrant(ctx, env.keys, store.GrantChangeInput{
		CallerID: "portal", IdempotencyKey: "m09-regrant-revoked",
		TelegramUID: m09RevokedUID, Permission: store.PermissionUse, Enabled: true,
		ExpectedRevision: 1, Now: env.now,
	}); err != nil {
		t.Fatalf("re-grant revoked user: %v", err)
	}
	pQuar := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09RevokedUID), RawText: "/scan quarantined_sub", Now: env.now})
	if pQuar.Status() != StatusBlocked || !hasDiagCode(pQuar.Preview().Diagnostics, "source_private_rule_not_found") {
		t.Fatalf("quarantined private rule must stay invisible even after re-grant: %+v", pQuar.Preview())
	}

	// 9. /topo and /analyze: separate GEOIP_INBOUND & GEOIP_OUTBOUND, internal topo sort precedence,
	//    preview-only (M17), and live M07 DecideFullIP diagnostic!
	pTopo := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/analyze?s=east&sort=h probe",
		Now:     env.now,
	})
	prevTopo := pTopo.Preview()
	if prevTopo.Status != StatusUnsupported || !prevTopo.Capabilities.Parseable || !prevTopo.Capabilities.Previewable || prevTopo.Capabilities.Executable {
		t.Fatalf("/analyze expected previewable but unsupported execution: %+v", prevTopo)
	}
	if prevTopo.Sort.Effective != string(SortTopoInternal) || len(prevTopo.Checks.Items) != 2 ||
		prevTopo.Checks.Items[0].Identifier != "builtin:GEOIP_INBOUND" || prevTopo.Checks.Items[1].Identifier != "builtin:GEOIP_OUTBOUND" {
		t.Fatalf("/analyze must preserve separate GEOIP_INBOUND/GEOIP_OUTBOUND and topo_internal sort: %+v", prevTopo)
	}
	if !prevTopo.FullIP.Evaluated || prevTopo.FullIP.Eligible {
		t.Fatalf("/analyze for user without full_ip grant must report Eligible=false: %+v", prevTopo.FullIP)
	}

	// 10. @bot targeting: own bot works, other bot ignored, @bot + ?query rejected!
	pOwnBot := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: "/scan@koigo_synth_bot probe", Now: env.now})
	if pOwnBot.Status() != StatusCandidateReady {
		t.Fatalf("/scan@ownbot expected candidate_ready: %+v", pOwnBot.Preview())
	}
	pOtherBot := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UnauthUID), RawText: "/scan@other_bot probe", Now: env.now})
	if pOtherBot.Status() != StatusIgnored {
		t.Fatalf("/scan@otherbot must be ignored: %+v", pOtherBot.Preview())
	}
	pBotQuery := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: "/test@koigo_synth_bot?s=east probe", Now: env.now})
	if pBotQuery.Status() != StatusBlocked || !hasDiagCode(pBotQuery.Preview().Diagnostics, "command_bot_mention_with_query_unsupported") {
		t.Fatalf("@bot + ?query must be explicitly rejected: %+v", pBotQuery.Preview())
	}

	// 11. Live M07 clock under DB lock wait: Resolve with zero `Now` queued BEFORE expiry and executing AFTER expiry MUST reject on first call!
	const expUID int64 = 9007199254746055
	useExp := time.Now().UTC().Add(550 * time.Millisecond).Truncate(time.Millisecond)
	if _, err := env.st.ChangeTelegramGrant(ctx, env.keys, store.GrantChangeInput{
		CallerID: "portal", IdempotencyKey: "m09-live-exp-use",
		TelegramUID: expUID, Permission: store.PermissionUse, Enabled: true,
		ExpiresAt: &useExp, ExpectedRevision: 0,
	}); err != nil {
		t.Fatalf("seed short-lived user: %v", err)
	}
	locked := make(chan struct{})
	release := make(chan struct{})
	blockerDone := make(chan error, 1)
	go func() {
		_, err := env.st.ChangeTelegramGrant(ctx, env.keys, store.GrantChangeInput{
			CallerID: "blocker", IdempotencyKey: "m09-live-exp-block",
			TelegramUID: 9007199254746088, Permission: store.PermissionUse, Enabled: true, ExpectedRevision: 0,
			CommitHook: func(tx *sql.Tx) error {
				close(locked)
				<-release
				return tx.Commit()
			},
		})
		blockerDone <- err
	}()
	<-locked
	resCh := make(chan *ResolvedPlan, 1)
	go func() {
		// Pass ZERO Now -> live clock inside SQLite transaction!
		resCh <- env.res.Resolve(ctx, ResolveInput{
			Actor:   dmActor(expUID),
			RawText: "/test?s=east&script=TEST_PING_RTT&sort=o https://sub.example.invalid/live",
		})
	}()
	time.Sleep(60 * time.Millisecond)
	if !time.Now().UTC().Before(useExp) {
		close(release)
		<-blockerDone
		t.Fatalf("Resolve did not enqueue strictly before useExp")
	}
	time.Sleep(time.Until(useExp) + 160*time.Millisecond)
	close(release)
	if err := <-blockerDone; err != nil {
		t.Fatalf("blocker tx failed: %v", err)
	}
	liveRes := <-resCh
	if liveRes.Status() != StatusBlocked || !hasDiagCode(liveRes.Preview().Diagnostics, "actor_use_expired") {
		t.Fatalf("live Resolve crossing expiry during DB wait MUST deny with actor_use_expired on first call, got %+v", liveRes.Preview())
	}
}

func TestM09_A08_SyntaxPrecedenceSortingSanitizationAndCapabilities(t *testing.T) {
	env := newM09Env(t, "")
	ctx := context.Background()

	// 1. Mixed & repeated backend params preserve exact appearance order & exact dedup (no Go map randomization!).
	//    Use URL source (no personal-rule scripts) so `/speed` exercises its native 6-item entry_default matrix.
	pMix := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/speed?s=west&sg=north,west&slaves=east,north&slave=west&sort=平均速度降序&d=8&t=2 https://sub.example.invalid/feed",
		Now:     env.now,
	})
	prevMix := pMix.Preview()
	if prevMix.Status != StatusCandidateReady {
		t.Fatalf("mixed /speed expected candidate_ready: %+v", prevMix)
	}
	gotAliases := []string{prevMix.Backends.Selected[0].Alias, prevMix.Backends.Selected[1].Alias, prevMix.Backends.Selected[2].Alias}
	wantAliases := []string{"west", "north", "east"}
	if !reflect.DeepEqual(gotAliases, wantAliases) {
		t.Fatalf("backend order/dedup mismatch: got=%v want=%v", gotAliases, wantAliases)
	}
	// /speed MUST include all 6 native items including UDP_TYPE, unified rank sorted (RTT=10 before CONN=20)!
	if len(prevMix.Checks.Items) != 6 || prevMix.Checks.Mode != "speed" {
		t.Fatalf("/speed must have all 6 checks including UDP_TYPE: %+v", prevMix.Checks)
	}
	hasUDP := false
	rttPos, connPos := -1, -1
	for idx, it := range prevMix.Checks.Items {
		if it.Identifier == "builtin:UDP_TYPE" {
			hasUDP = true
		}
		if it.Identifier == "builtin:TEST_PING_RTT" {
			rttPos = idx
		}
		if it.Identifier == "builtin:TEST_PING_CONN" {
			connPos = idx
		}
	}
	if !hasUDP || rttPos < 0 || connPos < 0 || rttPos > connPos {
		t.Fatalf("expected UDP_TYPE preserved and RTT(rank 10) before CONN(rank 20): %+v", prevMix.Checks.Items)
	}
	if prevMix.Sort.Effective != string(SortAvgSpeedDesc) {
		t.Fatalf("expected avg_speed_desc from Chinese alias, got %+v", prevMix.Sort)
	}

	// 2. Source URL with its own ?, &, +, % in positional arg 1 is preserved verbatim (NOT parsed as command query)!
	rawURL := "https://sub.example.invalid/" + m09SecretURLMark + "?token=a&b=1+2%203&flag=x%2By&bad=999"
	pURL := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?s=east&script=TEST_PING_RTT&sort=o&include=HK%2B%20TW%251 " + rawURL + " " + m09SecretRegexMark,
		Now:     env.now,
	})
	if pURL.Status() != StatusCandidateReady {
		t.Fatalf("URL with own query params expected candidate_ready: %+v", pURL.Preview())
	}
	if pURL.private.sourceURL != rawURL {
		t.Fatalf("source URL mutated! got=%q want=%q", pURL.private.sourceURL, rawURL)
	}
	// Positional arg 2 overrides query include!
	if pURL.private.includePattern != m09SecretRegexMark || pURL.Preview().Filters.IncludeSource != "positional" {
		t.Fatalf("positional include must override query include: pattern=%q src=%s", pURL.private.includePattern, pURL.Preview().Filters.IncludeSource)
	}

	// Verify single-pass query decoding (`+` -> space, `%2B` -> `+`, `%25` -> `%`, `%2520` -> `%20` not double decoded!).
	parsedDec := ParseCommandText("/test?include=a+b%2Bc%2520d demo", "")
	if parsedDec.ParseErrorCode != "" || parsedDec.Query.Include != "a b+c%20d" {
		t.Fatalf("single-pass query decoding failed: err=%s got=%q want=%q", parsedDec.ParseErrorCode, parsedDec.Query.Include, "a b+c%20d")
	}

	// 3. Reply document with arbitrary non-empty placeholder + positional filters + multiple reply candidates ambiguity!
	pReply := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?s=east&script=TEST_PING_RTT,TEST_PING_CONN&sort=o × 香港 试用",
		Reply: ReplyContext{
			Present:     true,
			UseAsSource: true,
			Candidates:  []ReplyAttachment{{ID: "att#0", Kind: "document", Filename: "/etc/passwd", SizeBytes: 1024, HasContent: true}},
		},
		Now: env.now,
	})
	if pReply.Status() != StatusCandidateReady || !pReply.Preview().Source.PlaceholderUsed ||
		pReply.Preview().Source.Category != "reply_document" ||
		pReply.private.includePattern != "香港" || pReply.private.excludePattern != "试用" {
		t.Fatalf("reply placeholder parsing failed: prev=%+v inc=%q exc=%q", pReply.Preview(), pReply.private.includePattern, pReply.private.excludePattern)
	}
	// Direct `/test` reply with 0 positional args also works; multiple candidates require selection!
	pReplyMulti := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?s=east&script=TEST_PING_RTT&sort=o",
		Reply: ReplyContext{
			Present:     true,
			UseAsSource: true,
			Candidates: []ReplyAttachment{
				{ID: "att#0", Kind: "document", HasContent: true},
				{ID: "att#1", Kind: "text_url", URLCount: 1, RawURL: "https://sub.example.invalid/a"},
			},
		},
		Now: env.now,
	})
	if pReplyMulti.Status() != StatusNeedsSelection || !reflect.DeepEqual(pReplyMulti.Preview().MissingItems, []string{MissingSource}) {
		t.Fatalf("multiple reply candidates must return needs_source: %+v", pReplyMulti.Preview())
	}

	// 4. All 4 missing items returned together in deterministic order (and global runtime.sort does NOT auto-confirm!).
	pAllMissing := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test",
		Now:     env.now,
	})
	wantMissing := []string{MissingSource, MissingBackend, MissingChecks, MissingSort}
	if pAllMissing.Status() != StatusNeedsSelection || !reflect.DeepEqual(pAllMissing.Preview().MissingItems, wantMissing) {
		t.Fatalf("expected all 4 missing items %v, got status=%s items=%v", wantMissing, pAllMissing.Status(), pAllMissing.Preview().MissingItems)
	}
	if pAllMissing.Preview().Sort.GlobalHint != string(SortOrigin) || pAllMissing.Preview().Parameters.Duration.Source != "undetermined_until_backend_selected" {
		t.Fatalf("must expose global sort only as hint and not assume first backend params: sort=%+v dur=%+v", pAllMissing.Preview().Sort, pAllMissing.Preview().Parameters.Duration)
	}

	// 5. Template backend mismatch (`mismatched_be_cmd` -> ["east", "missing_be"]) returns `needs_backend` keeping candidates (NO subset!),
	//    while explicit query mismatch (`?s=east,missing_be` or `?s=local` or `?s=unauth_be`) returns `blocked`!
	pTplMismatch := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/mismatched_be_cmd probe",
		Now:     env.now,
	})
	if pTplMismatch.Status() != StatusNeedsSelection || !reflect.DeepEqual(pTplMismatch.Preview().MissingItems, []string{MissingBackend}) ||
		len(pTplMismatch.Preview().Backends.Selected) != 0 || len(pTplMismatch.Preview().Backends.Candidates) != 3 {
		t.Fatalf("template backend mismatch must return needs_backend with 3 candidates & 0 selected: %+v", pTplMismatch.Preview().Backends)
	}
	// Resolving via Selection.BackendIDs succeeds!
	pTplResolved := env.res.Resolve(ctx, ResolveInput{
		Actor:     dmActor(m09UserAUID),
		RawText:   "/mismatched_be_cmd probe",
		Selection: SelectionOverrides{BackendIDs: []string{"west"}},
		Now:       env.now,
	})
	if pTplResolved.Status() != StatusCandidateReady || pTplResolved.Preview().Backends.Selected[0].Alias != "west" {
		t.Fatalf("Selection.BackendIDs should fill template backend mismatch: %+v", pTplResolved.Preview())
	}
	for _, badBE := range []string{"/test?s=east,missing_be&script=TEST_PING_RTT&sort=o probe", "/test?s=local&script=TEST_PING_RTT&sort=o probe", "/test?s=unauth_be&script=TEST_PING_RTT&sort=o probe", "/test?s=disabled_be&script=TEST_PING_RTT&sort=o probe", "/test?s=rev_be&script=TEST_PING_RTT&sort=o probe"} {
		p := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: badBE, Now: env.now})
		if p.Status() != StatusBlocked || len(p.Preview().Backends.Selected) != 0 {
			t.Fatalf("explicit invalid/unauth backend %q must block without subset: %+v", badBE, p.Preview())
		}
	}

	// 6. Duration `d=61` (legacy out-of-range -> ignored with warning, falls back to backend option = 8s!) vs `d=45` (exceeds 30s cap -> blocked, NOT truncated!) vs `t=8` (exceeds cap 4 -> blocked!).
	pD61 := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/speed?d=61&s=east&sort=ras https://sub.example.invalid/a",
		Now:     env.now,
	})
	if pD61.Status() != StatusCandidateReady || !hasDiagCode(pD61.Preview().Diagnostics, "query_duration_out_of_legacy_range_ignored") ||
		pD61.Preview().Parameters.Duration.Source != "backend_option" || *pD61.Preview().Parameters.Duration.Effective != 8 {
		t.Fatalf("d=61 must be ignored with warning and fall back to backend_option=8: %+v", pD61.Preview())
	}
	pD45 := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/speed?d=45&s=east&sort=ras https://sub.example.invalid/a",
		Now:     env.now,
	})
	if pD45.Status() != StatusBlocked || !pD45.Preview().Capabilities.Parseable || pD45.Preview().Capabilities.Executable ||
		!hasDiagCode(pD45.Preview().Diagnostics, "duration_exceeds_policy_limit") {
		t.Fatalf("d=45 must be parseable but blocked (no silent truncation): %+v", pD45.Preview())
	}
	pT8 := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/speed?t=8&s=east&sort=ras https://sub.example.invalid/a",
		Now:     env.now,
	})
	if pT8.Status() != StatusBlocked || !hasDiagCode(pT8.Preview().Diagnostics, "threads_exceeds_policy_limit") {
		t.Fatalf("t=8 exceeding cap 4 must block (no silent truncation): %+v", pT8.Preview())
	}

	// 7. Scalar alias conflicts, unknown params, r=, invalid RE2, >3 positional args, script injection, unknown script.
	badInputs := []struct {
		raw  string
		stat ResolveStatus
		code string
	}{
		{"/speed?d=8&duration=10&s=east&sort=ras probe", StatusBlocked, "query_scalar_conflict"},
		{"/speed?t=1&thread=2&s=east&sort=ras probe", StatusBlocked, "query_scalar_conflict"},
		{"/test?sort=h&sort=ras&s=east probe", StatusBlocked, "query_scalar_conflict"},
		{"/test?r=Probe probe", StatusUnsupported, "query_param_r_unsupported"},
		{"/test?unknownKey=secretVal probe", StatusBlocked, "query_param_unknown"},
		{"/test?d=abc probe", StatusBlocked, "query_duration_invalid"},
		{"/test?realtime=yes probe", StatusBlocked, "query_bool_invalid"},
		{"/test?script=../escape.js probe", StatusBlocked, "query_script_injection_rejected"},
		{"/test?script=NO_SUCH_SCRIPT&s=east&sort=o probe", StatusBlocked, "check_unknown"},
		{"/test?s=east&script=TEST_PING_RTT&sort=o probe (?<=lookbehind)", StatusBlocked, "filter_include_regex_invalid_re2"},
		{"/test probe a b c", StatusBlocked, "positional_args_too_many"},
	}
	for _, tc := range badInputs {
		p := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: tc.raw, Now: env.now})
		if p.Status() != tc.stat || !hasDiagCode(p.Preview().Diagnostics, tc.code) {
			t.Fatalf("%q: got status=%s diags=%+v, want %s/%s", tc.raw, p.Status(), p.Preview().Diagnostics, tc.stat, tc.code)
		}
	}
	// Identical alias values collapse cleanly (`d=8&duration=8`, `sort=ras&sort=平均速度降序`)!
	pCollapse := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/speed?d=8&duration=8&t=2&thread=2&sort=ras&sort=平均速度降序&s=east https://sub.example.invalid/a",
		Now:     env.now,
	})
	if pCollapse.Status() != StatusCandidateReady {
		t.Fatalf("identical alias values should collapse cleanly: %+v", pCollapse.Preview())
	}

	// 8. Sort missing required metric -> `needs_sort` (NEVER auto-adds SPEED_AVERAGE!), resolvable via Selection.Sort!
	pSortMiss := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?s=east&script=TEST_PING_RTT&sort=ras https://sub.example.invalid/a",
		Now:     env.now,
	})
	if pSortMiss.Status() != StatusNeedsSelection || !reflect.DeepEqual(pSortMiss.Preview().MissingItems, []string{MissingSort}) ||
		len(pSortMiss.Preview().Checks.Items) != 1 {
		t.Fatalf("incompatible sort must return needs_sort without adding checks: %+v", pSortMiss.Preview())
	}
	pSortFixed := env.res.Resolve(ctx, ResolveInput{
		Actor:     dmActor(m09UserAUID),
		RawText:   "/test?s=east&script=TEST_PING_RTT&sort=ras https://sub.example.invalid/a",
		Selection: SelectionOverrides{Sort: "rtt"},
		Now:       env.now,
	})
	if pSortFixed.Status() != StatusCandidateReady || pSortFixed.Preview().Sort.Effective != string(SortRTTAsc) {
		t.Fatalf("Selection.Sort should resolve incompatible sort: %+v", pSortFixed.Preview())
	}

	// 9. Unsupported capabilities cleanly separated from parseable/previewable:
	//    gojajs script (`nf_check`), `USPEED_AVERAGE`, `TEST_PING_MAX_CONN`, `output=video`, `http://`, `vmess://`, `age`.
	unsupCases := []struct {
		raw   string
		reply ReplyContext
		code  string
	}{
		{"/test?s=east&script=TEST_PING_RTT,nf_check&sort=o https://sub.example.invalid/a", ReplyContext{}, "gojajs_execution_deferred"},
		{"/test?s=east&script=USPEED_AVERAGE&sort=o https://sub.example.invalid/a", ReplyContext{}, "upload_api_v3_unsupported"},
		{"/test?s=east&script=TEST_PING_MAX_CONN&sort=o https://sub.example.invalid/a", ReplyContext{}, "builtin_check_unsupported_execution"},
		{"/speed?s=east&sort=ras&output=video https://sub.example.invalid/a", ReplyContext{}, "output_video_unsupported"},
		{"/test?s=east&script=TEST_PING_RTT&sort=o http://plain.example.invalid/sub", ReplyContext{}, "source_plaintext_http_unsupported"},
		{"/test?s=east&script=TEST_PING_RTT&sort=o vmess://eyJhZGQiOiIxOTguNTEuMTAwLjEifQ==", ReplyContext{}, "source_direct_uri_unsupported"},
		{"/test?s=east&script=TEST_PING_RTT&sort=o", ReplyContext{Present: true, UseAsSource: true, Candidates: []ReplyAttachment{{ID: "att#age", Kind: "document", HasAgeArmor: true}}}, "source_age_encrypted_unsupported"},
	}
	for _, tc := range unsupCases {
		p := env.res.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: tc.raw, Reply: tc.reply, Now: env.now})
		if p.Status() != StatusUnsupported || !p.Preview().Capabilities.Parseable || !p.Preview().Capabilities.Previewable || p.Preview().Capabilities.Executable || !hasDiagCode(p.Preview().Diagnostics, tc.code) {
			t.Fatalf("unsupported case %q: got status=%s cap=%+v diags=%+v, want unsupported/%s",
				tc.raw, p.Status(), p.Preview().Capabilities, p.Preview().Diagnostics, tc.code)
		}
	}

	// 10. Strict sanitization & type-level serialization guard:
	//     json.Marshal(plan) MUST fail; Preview() JSON MUST contain ZERO sensitive markers!
	pSens := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?s=east&script=TEST_PING_RTT,nf_check&sort=o " + m09SecretRuleMark + " " + m09SecretRegexMark,
		Now:     env.now,
	})
	if _, err := json.Marshal(pSens); err == nil {
		t.Fatal("json.Marshal(ResolvedPlan) MUST fail to prevent leaking private execution data")
	}
	prevJSON, err := json.Marshal(pSens.Preview())
	if err != nil {
		t.Fatalf("json.Marshal(Preview): %v", err)
	}
	prevStr := string(prevJSON)
	for _, secret := range []string{
		m09UserAUIDStr,
		m09SecretURLMark,
		m09SecretRuleMark,
		m09SecretRegexMark,
		m09SecretJSMark,
		m09SecretDNSMark,
		m09SecretTokMark,
		"nf_check", // custom JS script name must appear ONLY as anonymous script#<index>!
	} {
		if strings.Contains(prevStr, secret) {
			t.Fatalf("sensitive marker %q leaked into PlanPreview JSON:\n%s", secret, prevStr)
		}
	}
	if !strings.Contains(prevStr, `"script#2"`) {
		t.Fatalf("expected anonymous script#2 reference in preview JSON:\n%s", prevStr)
	}
}

func TestM09SortAliasesAndViewSortingSemantics(t *testing.T) {
	// Verify all documented short aliases and Chinese full names.
	aliasChecks := map[string]SortMode{
		"origin": SortOrigin, "o": SortOrigin, "订阅原序": SortOrigin,
		"h": SortHTTPAsc, "http": SortHTTPAsc, "HTTP升序": SortHTTPAsc,
		"rh": SortHTTPDesc, "rhttp": SortHTTPDesc, "HTTP降序": SortHTTPDesc,
		"rtt": SortRTTAsc, "RTT升序": SortRTTAsc,
		"rrtt": SortRTTDesc, "RTT降序": SortRTTDesc,
		"as": SortAvgSpeedAsc, "aspeed": SortAvgSpeedAsc, "平均速度升序": SortAvgSpeedAsc,
		"ras": SortAvgSpeedDesc, "arspeed": SortAvgSpeedDesc, "raspeed": SortAvgSpeedDesc, "平均速度降序": SortAvgSpeedDesc,
		"ms": SortMaxSpeedAsc, "mspeed": SortMaxSpeedAsc, "最大速度升序": SortMaxSpeedAsc,
		"rms": SortMaxSpeedDesc, "rmspeed": SortMaxSpeedDesc, "mrspeed": SortMaxSpeedDesc, "最大速度降序": SortMaxSpeedDesc,
	}
	for raw, want := range aliasChecks {
		sp, ok := ParseSort(raw)
		if !ok || sp.Mode != want {
			t.Fatalf("ParseSort(%q): got (%v, %v), want %s", raw, sp, ok, want)
		}
	}

	// Verify stable tie-breaking, missing/zero-speed ALWAYS at tail (even descending!), and non-mutation of slot indices!
	f := func(v float64) *float64 { return &v }
	views := []SortSlotView{
		{InputIndex: 0, AvgSpeedBps: f(0)},     // zero speed -> invalid -> tail!
		{InputIndex: 1, AvgSpeedBps: f(50.0)},  // tie A
		{InputIndex: 2, AvgSpeedBps: nil},      // missing -> tail!
		{InputIndex: 3, AvgSpeedBps: f(100.0)}, // fastest
		{InputIndex: 4, AvgSpeedBps: f(50.0)},  // tie B (must stay after tie A)
	}

	desc := SortViewIndices(views, SortAvgSpeedDesc)
	wantDesc := []int{3, 1, 4, 0, 2} // 100, 50(idx 1), 50(idx 4), 0(idx 0), nil(idx 2)
	if !reflect.DeepEqual(desc, wantDesc) {
		t.Fatalf("descending sort with missing/zero failed: got=%v want=%v", desc, wantDesc)
	}
	asc := SortViewIndices(views, SortAvgSpeedAsc)
	wantAsc := []int{1, 4, 3, 0, 2} // 50(idx 1), 50(idx 4), 100, 0(idx 0), nil(idx 2)
	if !reflect.DeepEqual(asc, wantAsc) {
		t.Fatalf("ascending sort with missing/zero failed: got=%v want=%v", asc, wantAsc)
	}
	// Original slice must remain completely untouched (slot ownership / alignment invariant).
	if views[0].InputIndex != 0 || views[3].InputIndex != 3 {
		t.Fatalf("SortViewIndices mutated input views slice")
	}
}

func TestM09_A07_A08_EdgeCasesTopoTogglePerBackendAndPlainTestRule(t *testing.T) {
	env := newM09Env(t, "")
	ctx := context.Background()

	// 1. Generic `/test probe` directly uses User A's personal rule settings (scripts, backend=west, sort=rtt, filters, duration=7, threads=2).
	pPlainTest := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?output=json&nocvt=true probe",
		Now:     env.now,
	})
	prevPT := pPlainTest.Preview()
	if prevPT.Status != StatusCandidateReady {
		t.Fatalf("/test probe expected candidate_ready: %+v", prevPT)
	}
	if prevPT.Backends.Source != "personal_rule" || len(prevPT.Backends.Selected) != 1 || prevPT.Backends.Selected[0].Alias != "west" {
		t.Fatalf("/test probe must use personal_rule backend west: %+v", prevPT.Backends)
	}
	if prevPT.Checks.Source != "personal_rule" || prevPT.Checks.Mode != "speed" || len(prevPT.Checks.Items) != 2 {
		t.Fatalf("/test probe must use personal_rule checks: %+v", prevPT.Checks)
	}
	if prevPT.Sort.Source != "personal_rule" || prevPT.Sort.Effective != string(SortRTTAsc) {
		t.Fatalf("/test probe must use personal_rule sort rtt_asc: %+v", prevPT.Sort)
	}
	if *prevPT.Parameters.Duration.Effective != 7 || prevPT.Parameters.Duration.Source != "personal_rule" ||
		*prevPT.Parameters.Threads.Effective != 2 || prevPT.Parameters.Threads.Source != "personal_rule" {
		t.Fatalf("/test probe must use personal_rule duration=7/threads=2: %+v", prevPT.Parameters)
	}
	if !*prevPT.Parameters.DisableSubCvt.Effective || !hasDiagCode(prevPT.Diagnostics, "conversion_skipped_by_nocvt") {
		t.Fatalf("nocvt=true diagnostic missing: %+v", prevPT.Diagnostics)
	}
	if !prevPT.Capabilities.Renderable || prevPT.Parameters.Output.Effective != "json" {
		t.Fatalf("output=json without UDP/realtime should be Renderable=true: %+v", prevPT.Capabilities)
	}

	// 2. Per-backend heterogeneous option defaults (`/speed?s=east,west&sort=ras <url>`):
	//    east uses 8s/1t, west uses 5s/2t; top-level reports Source="per_backend"!
	pPerBE := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/speed?s=east,west&sort=ras&nocvt=false https://sub.example.invalid/multi",
		Now:     env.now,
	})
	prevBE := pPerBE.Preview()
	if prevBE.Status != StatusCandidateReady || len(prevBE.Backends.Selected) != 2 {
		t.Fatalf("per-backend /speed expected candidate_ready with 2 backends: %+v", prevBE)
	}
	if prevBE.Parameters.Duration.Source != "per_backend" || prevBE.Parameters.Threads.Source != "per_backend" {
		t.Fatalf("heterogeneous backend defaults must report per_backend, got dur=%+v thr=%+v", prevBE.Parameters.Duration, prevBE.Parameters.Threads)
	}
	bEast, bWest := prevBE.Backends.Selected[0], prevBE.Backends.Selected[1]
	if *bEast.Duration.Effective != 8 || *bEast.Threads.Effective != 1 || *bWest.Duration.Effective != 5 || *bWest.Threads.Effective != 2 {
		t.Fatalf("per-backend defaults mismatch: east=(%v,%v) west=(%v,%v)", bEast.Duration, bEast.Threads, bWest.Duration, bWest.Threads)
	}
	if !hasDiagCode(prevBE.Diagnostics, "nocvt_false_respects_policy") {
		t.Fatalf("expected nocvt=false policy note: %+v", prevBE.Diagnostics)
	}

	// 3. Grant User A full_ip: `/topo` in private DM reports FullIP.Eligible=true (still execution deferred M17),
	//    while ordinary `/test?script=GEOIP_INBOUND,GEOIP_OUTBOUND` MUST STILL report FullIP.Eligible=false!
	if _, err := env.st.ChangeTelegramGrant(ctx, env.keys, store.GrantChangeInput{
		CallerID: "portal", IdempotencyKey: "m09-grant-fullip-userA",
		TelegramUID: m09UserAUID, Permission: store.PermissionFullIP, Enabled: true,
		ExpectedRevision: 1, Now: env.now,
	}); err != nil {
		t.Fatalf("grant full_ip to userA: %v", err)
	}
	pTopoGranted := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/topo?s=east probe",
		Now:     env.now,
	})
	if !pTopoGranted.Preview().FullIP.Eligible || pTopoGranted.Preview().FullIP.ReasonCode != "allowed_by_full_ip_grant" {
		t.Fatalf("/topo with full_ip grant in DM should report Eligible=true: %+v", pTopoGranted.Preview().FullIP)
	}
	pOrdGeo := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?s=east&script=GEOIP_INBOUND,GEOIP_OUTBOUND&sort=o probe",
		Now:     env.now,
	})
	if pOrdGeo.Preview().FullIP.Eligible || pOrdGeo.Preview().FullIP.ReasonCode != "ordinary_command_never_gets_full_ip" {
		t.Fatalf("ordinary /test with GEO scripts MUST NEVER get full_ip eligibility: %+v", pOrdGeo.Preview().FullIP)
	}

	// 4. Same-family topo/analyze toggle: disabling topo disables analyze too; mismatch blocks both!
	disabledTopoYAML := `bot:
  commands:
    - name: topo
      enable: false
slaveConfig:
  slaves:
    - id: "east"
      type: miaospeed
      address: "east.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "tok"
`
	catDis, err := migrate.LoadStaticCatalogBytes([]byte(disabledTopoYAML), "")
	if err != nil {
		t.Fatal(err)
	}
	resDis, err := NewResolver(catDis, env.tgAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"/topo probe", "/analyze probe"} {
		p := resDis.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: cmd, Now: env.now})
		if p.Status() != StatusBlocked || !hasDiagCode(p.Preview().Diagnostics, "command_disabled") {
			t.Fatalf("disabled topo family must disable %q: %+v", cmd, p.Preview())
		}
	}

	mismatchTopoYAML := `bot:
  commands:
    - name: topo
      enable: false
    - name: analyze
      enable: true
slaveConfig:
  slaves:
    - id: "east"
      type: miaospeed
      address: "east.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "tok"
`
	catMis, err := migrate.LoadStaticCatalogBytes([]byte(mismatchTopoYAML), "")
	if err != nil {
		t.Fatal(err)
	}
	resMis, err := NewResolver(catMis, env.tgAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"/topo probe", "/analyze probe"} {
		p := resMis.Resolve(ctx, ResolveInput{Actor: dmActor(m09UserAUID), RawText: cmd, Now: env.now})
		if p.Status() != StatusBlocked || !hasDiagCode(p.Preview().Diagnostics, "command_topo_analyze_mismatch") {
			t.Fatalf("mismatched topo/analyze must block %q: %+v", cmd, p.Preview())
		}
	}
}

func TestM09_PreviewImmutabilitySinglePassDecodeSelectionsAndExampleConfig(t *testing.T) {
	ctx := context.Background()
	env := newM09Env(t, "")

	// 1. Preview() deep-copy immutability: mutating returned nested pointers/slices MUST NOT alter internal plan preview.
	pImm := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/speed?s=east&sort=ras https://sub.example.invalid/imm",
		Now:     env.now,
	})
	if pImm.Status() != StatusCandidateReady {
		t.Fatalf("expected candidate_ready, got %+v", pImm.Preview())
	}
	v1 := pImm.Preview()
	if len(v1.Backends.Selected) == 0 || v1.Backends.Selected[0].Duration == nil || v1.Backends.Selected[0].Duration.Effective == nil {
		t.Fatalf("expected populated per-backend duration view: %+v", v1.Backends.Selected)
	}
	origDur := *v1.Backends.Selected[0].Duration.Effective
	*v1.Backends.Selected[0].Duration.Effective = 999
	v1.Backends.Selected[0].Alias = "tampered"
	v1.Checks.Items[0].Identifier = "tampered"

	v2 := pImm.Preview()
	if *v2.Backends.Selected[0].Duration.Effective != origDur || v2.Backends.Selected[0].Alias == "tampered" || v2.Checks.Items[0].Identifier == "tampered" {
		t.Fatalf("Preview() mutation leaked back into ResolvedPlan: origDur=%d got=%+v", origDur, v2)
	}

	// 2. Single-pass query decoding ONLY (no double-decode: %252B -> literal "%2B", %2B -> "+", + -> " ", %20 -> " ").
	pDec := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?s=east&script=TEST_PING_RTT&sort=rtt&include=HK+1%20A%2BB%25C%252B probe",
		Now:     env.now,
	})
	if pDec.Status() != StatusCandidateReady {
		t.Fatalf("expected candidate_ready for single-pass decode: %+v", pDec.Preview())
	}
	if got, want := pDec.private.includePattern, "HK 1 A+B%C%2B"; got != want {
		t.Fatalf("single-pass query decode mismatch: got %q, want %q", got, want)
	}

	// 3. SelectionOverrides fills ONLY missing fields and NEVER overrides already-decided query/template fields.
	pNoOverride := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/scan probe",
		Selection: SelectionOverrides{
			BackendIDs: []string{"west"},
			Checks:     []string{"TEST_PING_RTT"},
			Sort:       "o",
		},
		Now: env.now,
	})
	pvNo := pNoOverride.Preview()
	if pvNo.Status != StatusCandidateReady {
		t.Fatalf("expected candidate_ready: %+v", pvNo)
	}
	if pvNo.Backends.Source != "template" || pvNo.Checks.Source != "template" || pvNo.Sort.Source != "template" {
		t.Fatalf("SelectionOverrides must NOT override already-decided template fields: be=%s chk=%s sort=%s",
			pvNo.Backends.Source, pvNo.Checks.Source, pvNo.Sort.Source)
	}

	// 4. Unauthorized Sub-Store alias selection MUST be blocked cleanly.
	pSubStore := env.res.Resolve(ctx, ResolveInput{
		Actor:   dmActor(m09UserAUID),
		RawText: "/test?s=east&script=TEST_PING_RTT&sort=rtt",
		Selection: SelectionOverrides{
			SourceKind: "substore_alias",
			SourceRef:  "unapproved_alias",
		},
		Now: env.now,
	})
	if pSubStore.Status() != StatusBlocked || !hasDiagCode(pSubStore.Preview().Diagnostics, "substore_resource_unauthorized") {
		t.Fatalf("unauthorized substore_alias must be blocked: %+v", pSubStore.Preview())
	}

	// 5. Bare unsupported sources (http://, vmess://) MUST return StatusUnsupported immediately (not needs_selection).
	for _, tc := range []struct {
		raw      string
		wantCode string
	}{
		{"/test http://plain.example.invalid/sub", "source_plaintext_http_unsupported"},
		{"/test vmess://eyJ2IjoiMiJ9", "source_direct_uri_unsupported"},
	} {
		pUns := env.res.Resolve(ctx, ResolveInput{
			Actor:   dmActor(m09UserAUID),
			RawText: tc.raw,
			Now:     env.now,
		})
		if pUns.Status() != StatusUnsupported || !hasDiagCode(pUns.Preview().Diagnostics, tc.wantCode) {
			t.Fatalf("bare unsupported source %q expected status=unsupported code=%s, got status=%s diags=%+v",
				tc.raw, tc.wantCode, pUns.Status(), pUns.Preview().Diagnostics)
		}
	}

	// 6. Validate examples/koipy-m09-resolve.synthetic.yaml passes migrate.Check (0 blockers, 0 unknown fields),
	// migrate.Plan, migrate.Apply, AND migrate.LoadStaticCatalog cleanly.
	examplePath := filepath.Join("..", "..", "examples", "koipy-m09-resolve.synthetic.yaml")
	chkRep, chkCode := migrate.Check(migrate.Options{ConfigPath: examplePath})
	if chkCode != migrate.ExitOK || chkRep.Status != migrate.StatusOK || chkRep.Counts.FindingsBlocker != 0 || chkRep.Counts.UnknownFields != 0 {
		t.Fatalf("example synthetic YAML must pass migrate.Check cleanly: exit=%d status=%s blockers=%d unknown=%d",
			chkCode, chkRep.Status, chkRep.Counts.FindingsBlocker, chkRep.Counts.UnknownFields)
	}

	dk := make([]byte, 32)
	ik := make([]byte, 32)
	_, _ = rand.Read(dk)
	_, _ = rand.Read(ik)
	t.Setenv("TEST_M09_EX_DK", base64.StdEncoding.EncodeToString(dk))
	t.Setenv("TEST_M09_EX_IK", base64.StdEncoding.EncodeToString(ik))

	exDir := filepath.Join(t.TempDir(), "isolated")
	if err := os.MkdirAll(exDir, 0o700); err != nil {
		t.Fatalf("mkdir isolated dir: %v", err)
	}
	if err := os.Chmod(exDir, 0o700); err != nil {
		t.Fatalf("chmod isolated dir 0700: %v", err)
	}
	exDB := filepath.Join(exDir, "example-m09.db")
	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  examplePath,
		TargetPath:  exDB,
		KeyEnv:      "TEST_M09_EX_DK",
		IndexKeyEnv: "TEST_M09_EX_IK",
	})
	if planCode != migrate.ExitOK || planRep.PlanID == "" {
		t.Fatalf("example synthetic YAML migrate.Plan failed: exit=%d status=%s findings=%+v", planCode, planRep.Status, planRep.Findings)
	}
	applyRep, applyCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   examplePath,
		TargetPath:   exDB,
		KeyEnv:       "TEST_M09_EX_DK",
		IndexKeyEnv:  "TEST_M09_EX_IK",
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != migrate.ExitOK || applyRep.Status != migrate.ApplyStatusApplied {
		t.Fatalf("example synthetic YAML migrate.Apply failed: exit=%d status=%s findings=%+v", applyCode, applyRep.Status, applyRep.Findings)
	}
	exCat, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: examplePath})
	if err != nil {
		t.Fatalf("example synthetic YAML LoadStaticCatalog failed: %v", err)
	}
	if len(exCat.Commands) != 6 || len(exCat.Templates) != 2 || len(exCat.Backends) != 4 {
		t.Fatalf("unexpected example catalog counts: cmds=%d tpls=%d backends=%d",
			len(exCat.Commands), len(exCat.Templates), len(exCat.Backends))
	}
}

func TestM09_R01_StrictExplicitSourceSelectionAndHTTPSHostValidation(t *testing.T) {
	ctx := context.Background()
	env := newM09Env(t, "")
	actor := dmActor(m09UserAUID)

	oneDoc := ReplyContext{
		Present:     true,
		UseAsSource: false,
		Candidates: []ReplyAttachment{
			{ID: "att#1", Kind: "document", Filename: "doc1.yaml", SizeBytes: 256, HasContent: true},
		},
	}
	twoDocs := ReplyContext{
		Present:     true,
		UseAsSource: false,
		Candidates: []ReplyAttachment{
			{ID: "att#1", Kind: "document", Filename: "doc1.yaml", SizeBytes: 256, HasContent: true},
			{ID: "att#2", Kind: "document", Filename: "doc2.yaml", SizeBytes: 512, HasContent: true},
		},
	}

	// --- Astra R01 Repro 1: `/scan https://example.invalid/in` + 1 reply doc `att#1` ---
	// 1a. No explicit selection -> ambiguous `needs_source` (2 candidates).
	pAmb := env.res.Resolve(ctx, ResolveInput{
		Actor:   actor,
		RawText: "/scan https://example.invalid/in",
		Reply:   oneDoc,
		Now:     env.now,
	})
	if pAmb.Status() != StatusNeedsSelection || !reflect.DeepEqual(pAmb.Preview().MissingItems, []string{MissingSource}) ||
		pAmb.Preview().Source.CandidateCount != 2 || pAmb.Preview().Capabilities.Executable {
		t.Fatalf("competing URL + 1 reply doc without selection must require selection: %+v", pAmb.Preview())
	}

	// 1b. Invalid reply candidate ID `att#missing` MUST BLOCK (NEVER silently pick `att#1`!).
	pBadID := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan https://example.invalid/in",
		Reply:     oneDoc,
		Selection: SelectionOverrides{SourceKind: "reply_candidate", SourceRef: "att#missing"},
		Now:       env.now,
	})
	if pBadID.Status() != StatusBlocked || pBadID.Preview().Capabilities.Executable ||
		!hasDiagCode(pBadID.Preview().Diagnostics, "reply_candidate_not_found") || pBadID.Preview().Source.ReplyRef != "" {
		t.Fatalf("invalid reply_candidate ID with 1 reply doc MUST block, NEVER pick att#1: %+v", pBadID.Preview())
	}

	// 1c. Exact valid reply candidate ID `att#1` succeeds.
	pGoodDoc := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan https://example.invalid/in",
		Reply:     oneDoc,
		Selection: SelectionOverrides{SourceKind: "reply_candidate", SourceRef: "att#1"},
		Now:       env.now,
	})
	if pGoodDoc.Status() != StatusCandidateReady || pGoodDoc.Preview().Source.Category != "reply_document" || pGoodDoc.Preview().Source.ReplyRef != "att#1" {
		t.Fatalf("valid reply_candidate ID att#1 must succeed: %+v", pGoodDoc.Preview())
	}

	// 1d. Exact valid HTTPS URL candidate succeeds; mismatched HTTPS URL MUST BLOCK.
	pGoodURL := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan https://example.invalid/in",
		Reply:     oneDoc,
		Selection: SelectionOverrides{SourceKind: "https_url", SourceRef: "https://example.invalid/in"},
		Now:       env.now,
	})
	if pGoodURL.Status() != StatusCandidateReady || pGoodURL.Preview().Source.Category != "https_url" {
		t.Fatalf("exact matching https_url selection must succeed: %+v", pGoodURL.Preview())
	}
	pWrongURL := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan https://example.invalid/in",
		Reply:     oneDoc,
		Selection: SelectionOverrides{SourceKind: "https_url", SourceRef: "https://example.invalid/different"},
		Now:       env.now,
	})
	if pWrongURL.Status() != StatusBlocked || pWrongURL.Preview().Capabilities.Executable ||
		!hasDiagCode(pWrongURL.Preview().Diagnostics, "selection_source_not_in_candidates") {
		t.Fatalf("mismatched https_url ref MUST block: %+v", pWrongURL.Preview())
	}

	// --- Astra R01 Repro 2: Same URL + reply doc, Selection `{private_rule, probe}` NOT in current candidates ---
	pOutOfSet := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan https://example.invalid/in",
		Reply:     oneDoc,
		Selection: SelectionOverrides{SourceKind: "private_rule", SourceRef: "probe"},
		Now:       env.now,
	})
	if pOutOfSet.Status() != StatusBlocked || pOutOfSet.Preview().Capabilities.Executable ||
		!hasDiagCode(pOutOfSet.Preview().Diagnostics, "selection_source_not_in_candidates") ||
		pOutOfSet.Preview().Source.Category == "https_url" {
		t.Fatalf("out-of-set private_rule selection MUST block (NEVER silently pick https_url): %+v", pOutOfSet.Preview())
	}

	// --- Astra R01 Repro 3: `/scan` with ZERO reply attachments, Selection `{reply_candidate, probe}` ---
	pNoReply := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan",
		Selection: SelectionOverrides{SourceKind: "reply_candidate", SourceRef: "probe"},
		Now:       env.now,
	})
	if pNoReply.Status() != StatusBlocked || pNoReply.Preview().Capabilities.Executable ||
		!hasDiagCode(pNoReply.Preview().Diagnostics, "reply_candidate_not_found") ||
		pNoReply.Preview().Source.Category == "private_rule" {
		t.Fatalf("reply_candidate selection with 0 reply attachments MUST block (NEVER fall back to private_rule): %+v", pNoReply.Preview())
	}

	// --- Zero / Single / Multi candidate controls & placeholder preservation ---
	// 0 reply candidates + valid explicit private_rule selection -> succeeds; https_url selection with rule name -> blocks!
	pZeroValidRule := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan",
		Selection: SelectionOverrides{SourceKind: "private_rule", SourceRef: "probe"},
		Now:       env.now,
	})
	if pZeroValidRule.Status() != StatusCandidateReady || pZeroValidRule.Preview().Source.Category != "private_rule" {
		t.Fatalf("0 candidates + explicit private_rule=probe must succeed: %+v", pZeroValidRule.Preview())
	}
	pZeroWrongKind := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan",
		Selection: SelectionOverrides{SourceKind: "https_url", SourceRef: "probe"},
		Now:       env.now,
	})
	if pZeroWrongKind.Status() != StatusBlocked || !hasDiagCode(pZeroWrongKind.Preview().Diagnostics, "source_https_url_invalid") {
		t.Fatalf("https_url selection with non-URL ref MUST block (never fall back to private_rule): %+v", pZeroWrongKind.Preview())
	}
	for _, badSel := range []SelectionOverrides{
		{SourceKind: "unknown_kind", SourceRef: "probe"},
		{SourceKind: "private_rule", SourceRef: ""},
		{SourceKind: "", SourceRef: "probe"},
	} {
		pBad := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/scan", Selection: badSel, Now: env.now})
		if pBad.Status() != StatusBlocked || pBad.Preview().Capabilities.Executable {
			t.Fatalf("malformed selection %+v MUST block: %+v", badSel, pBad.Preview())
		}
	}

	// Single reply candidate with UseAsSource=true: no selection keeps arbitrary placeholder; bad ID blocks!
	oneDocAsSource := ReplyContext{Present: true, UseAsSource: true, Candidates: oneDoc.Candidates}
	pSingleAuto := env.res.Resolve(ctx, ResolveInput{
		Actor:   actor,
		RawText: "/scan × HK",
		Reply:   oneDocAsSource,
		Now:     env.now,
	})
	if pSingleAuto.Status() != StatusCandidateReady || !pSingleAuto.Preview().Source.PlaceholderUsed ||
		pSingleAuto.Preview().Source.ReplyRef != "att#1" || pSingleAuto.private.includePattern != "HK" {
		t.Fatalf("single UseAsSource reply with arbitrary placeholder must auto-select att#1: %+v", pSingleAuto.Preview())
	}
	pSingleBadID := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan × HK",
		Reply:     oneDocAsSource,
		Selection: SelectionOverrides{SourceKind: "reply_candidate", SourceRef: "att#missing"},
		Now:       env.now,
	})
	if pSingleBadID.Status() != StatusBlocked || !hasDiagCode(pSingleBadID.Preview().Diagnostics, "reply_candidate_not_found") {
		t.Fatalf("single UseAsSource reply with invalid ID MUST block: %+v", pSingleBadID.Preview())
	}

	// Two reply candidates: no selection -> needs_source; valid ID `att#2` -> ready; invalid ID -> blocked!
	pMultiNone := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/scan", Reply: twoDocs, Now: env.now})
	if pMultiNone.Status() != StatusNeedsSelection || !reflect.DeepEqual(pMultiNone.Preview().MissingItems, []string{MissingSource}) {
		t.Fatalf("2 reply candidates without selection must return needs_source: %+v", pMultiNone.Preview())
	}
	pMultiOK := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan",
		Reply:     twoDocs,
		Selection: SelectionOverrides{SourceKind: "reply_candidate", SourceRef: "att#2"},
		Now:       env.now,
	})
	if pMultiOK.Status() != StatusCandidateReady || pMultiOK.Preview().Source.ReplyRef != "att#2" {
		t.Fatalf("2 reply candidates + valid att#2 must succeed: %+v", pMultiOK.Preview())
	}
	pMultiBad := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan",
		Reply:     twoDocs,
		Selection: SelectionOverrides{SourceKind: "reply_candidate", SourceRef: "att#missing"},
		Now:       env.now,
	})
	if pMultiBad.Status() != StatusBlocked || !hasDiagCode(pMultiBad.Preview().Diagnostics, "reply_candidate_not_found") {
		t.Fatalf("2 reply candidates + missing ID MUST block: %+v", pMultiBad.Preview())
	}

	// Competing private_rule `probe` + reply doc `att#1`: exact private_rule succeeds; other rule blocks!
	pCompRuleOK := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan probe",
		Reply:     oneDoc,
		Selection: SelectionOverrides{SourceKind: "private_rule", SourceRef: "probe"},
		Now:       env.now,
	})
	if pCompRuleOK.Status() != StatusCandidateReady || pCompRuleOK.Preview().Source.Category != "private_rule" {
		t.Fatalf("competing probe + att#1 with exact private_rule=probe must succeed: %+v", pCompRuleOK.Preview())
	}
	pCompRuleWrong := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan probe",
		Reply:     oneDoc,
		Selection: SelectionOverrides{SourceKind: "private_rule", SourceRef: "other_rule"},
		Now:       env.now,
	})
	if pCompRuleWrong.Status() != StatusBlocked || !hasDiagCode(pCompRuleWrong.Preview().Diagnostics, "selection_source_not_in_candidates") {
		t.Fatalf("competing probe + att#1 with wrong private_rule MUST block: %+v", pCompRuleWrong.Preview())
	}

	// --- Empty-host HTTPS URL rejection ---
	for _, emptyHostCmd := range []string{
		"/scan https://",
		"/scan https:///path-only",
		"/scan https://:443/no-host",
	} {
		pEmpty := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: emptyHostCmd, Now: env.now})
		if pEmpty.Status() != StatusBlocked || pEmpty.Preview().Capabilities.Executable ||
			!hasDiagCode(pEmpty.Preview().Diagnostics, "source_https_url_invalid") {
			t.Fatalf("empty-host HTTPS URL %q MUST block: %+v", emptyHostCmd, pEmpty.Preview())
		}
	}
	pEmptyReplyURL := env.res.Resolve(ctx, ResolveInput{
		Actor:   actor,
		RawText: "/scan",
		Reply: ReplyContext{
			Present:     true,
			UseAsSource: true,
			Candidates:  []ReplyAttachment{{ID: "att#empty", Kind: "text_url", URLCount: 1, RawURL: "https://"}},
		},
		Now: env.now,
	})
	if pEmptyReplyURL.Status() != StatusBlocked || !hasDiagCode(pEmptyReplyURL.Preview().Diagnostics, "source_https_url_invalid") {
		t.Fatalf("reply text_url with empty HTTPS host MUST block: %+v", pEmptyReplyURL.Preview())
	}
}

func TestM09_R02_PlanPreviewSanitizationTextReplyAndUnknownOutput(t *testing.T) {
	ctx := context.Background()
	env := newM09Env(t, "")
	actor := dmActor(m09UserAUID)

	const (
		textMarker   = "R02_SYNTH_TEXT_URL_AbCdEf77"
		outputMarker = "R02_SYNTH_OUTPUT_URL_XyZ889"
	)

	r02YAML := `log-level: info
bot:
  bot-token: "9988776655:SYNTH_R02_TOKEN"
  commands:
    - name: notice
      text: "Check https://example.invalid/` + textMarker + `?tok=secret"
      enable: true
    - name: plain_ok
      text: "Ordinary harmless notice"
      enable: true
    - name: bad_out_scan
      rule: BadOutTpl
      enable: true
    - name: good_scan
      rule: GoodTpl
      enable: true
rules:
  - name: BadOutTpl
    slaveid: "east"
    script:
      - TEST_PING_RTT
    runtime:
      sort: "rtt"
      output: "https://example.invalid/` + outputMarker + `?k=1"
  - name: GoodTpl
    slaveid: "east"
    script:
      - TEST_PING_RTT
    runtime:
      sort: "rtt"
      output: "json"
slaveConfig:
  slaves:
    - id: "east"
      type: miaospeed
      address: "east.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "synth-r02-east-tok"
`
	cat, err := migrate.LoadStaticCatalogBytes([]byte(r02YAML), "")
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes: %v", err)
	}
	res, err := NewResolver(cat, env.tgAuth)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}

	assertNoCaseNormalizedLeak := func(label string, p *ResolvedPlan, markers ...string) {
		t.Helper()
		b, err := json.Marshal(p.Preview())
		if err != nil {
			t.Fatalf("%s: json.Marshal(Preview): %v", label, err)
		}
		raw := string(b)
		lower := strings.ToLower(raw)
		for _, m := range markers {
			if strings.Contains(raw, m) || strings.Contains(lower, strings.ToLower(m)) {
				t.Fatalf("%s: PlanPreview JSON leaked marker %q (case-insensitive check failed):\n%s", label, m, raw)
			}
		}
	}

	// 1. Text command containing URL marker -> status=text_only, actual text accessible via TextReplyContent(),
	//    sanitized PlanPreview JSON contains ZERO raw URL or marker (exact or lowercased)!
	pNotice := res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/notice", Now: env.now})
	if pNotice.Status() != StatusTextOnly || pNotice.Preview().TextReply == nil || !pNotice.Preview().TextReply.Configured {
		t.Fatalf("/notice must remain text_only with metadata: %+v", pNotice.Preview())
	}
	body, ok := pNotice.TextReplyContent()
	if !ok || !strings.Contains(body, textMarker) {
		t.Fatalf("TextReplyContent must deliver actual reply text for chat adapter: ok=%v body=%q", ok, body)
	}
	assertNoCaseNormalizedLeak("text_only_with_url", pNotice, textMarker, "example.invalid")
	pNotice.ClearSensitive()
	if cleared, ok := pNotice.TextReplyContent(); ok || cleared != "" {
		t.Fatalf("ClearSensitive must wipe TextReplyContent: ok=%v body=%q", ok, cleared)
	}

	// Ordinary harmless text command stays usable via TextReplyContent() while keeping PlanPreview sanitized.
	pPlain := res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/plain_ok", Now: env.now})
	plainBody, plainOK := pPlain.TextReplyContent()
	if pPlain.Status() != StatusTextOnly || !plainOK || plainBody != "Ordinary harmless notice" {
		t.Fatalf("/plain_ok must remain usable: status=%s ok=%v body=%q", pPlain.Status(), plainOK, plainBody)
	}
	assertNoCaseNormalizedLeak("text_only_plain", pPlain, "Ordinary harmless notice")

	// 2. Unknown runtime.output containing URL marker -> status=unsupported, output.requested="unsupported_value",
	//    output.effective="", and ZERO case-normalized leak of marker or URL!
	pBadOut := res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/bad_out_scan probe", Now: env.now})
	pvBad := pBadOut.Preview()
	if pvBad.Status != StatusUnsupported || !hasDiagCode(pvBad.Diagnostics, "output_format_unsupported") ||
		pvBad.Parameters.Output.Requested != "unsupported_value" || pvBad.Parameters.Output.Effective != "" ||
		pvBad.Parameters.Output.Source != "template" {
		t.Fatalf("unknown runtime.output must report unsupported_value without echoing raw config: %+v", pvBad)
	}
	assertNoCaseNormalizedLeak("unsupported_output", pBadOut, outputMarker, "example.invalid", m09UserAUIDStr, m09SecretURLMark)

	// 3. Success (candidate_ready) & Blocked JSON checks with case-normalized leak assertions!
	pOK := res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/good_scan probe", Now: env.now})
	if pOK.Status() != StatusCandidateReady {
		t.Fatalf("expected candidate_ready: %+v", pOK.Preview())
	}
	assertNoCaseNormalizedLeak("candidate_ready", pOK, m09UserAUIDStr, m09SecretURLMark, "probe")

	pBlk := res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/good_scan https://example.invalid/" + outputMarker, Selection: SelectionOverrides{SourceKind: "reply_candidate", SourceRef: "att#missing"}, Now: env.now})
	if pBlk.Status() != StatusBlocked {
		t.Fatalf("expected blocked: %+v", pBlk.Preview())
	}
	assertNoCaseNormalizedLeak("blocked", pBlk, outputMarker, "example.invalid", m09UserAUIDStr)
}

func TestM09_R03_SpeedCheckPrecedenceAndTopoPreservation(t *testing.T) {
	ctx := context.Background()
	env := newM09Env(t, "")
	actor := dmActor(m09UserAUID)

	// 1. Control: `/test ping_only_sub` -> personal_rule, 2 items, mode=ping.
	pTest := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/test ping_only_sub", Now: env.now})
	if pTest.Status() != StatusCandidateReady || pTest.Preview().Checks.Source != "personal_rule" ||
		len(pTest.Preview().Checks.Items) != 2 || pTest.Preview().Checks.Mode != "ping" {
		t.Fatalf("/test ping_only_sub expected personal_rule/2/ping: %+v", pTest.Preview().Checks)
	}

	// 2. R03 Core Fix: `/speed ping_only_sub` MUST respect personal_rule's explicit 2-item latency matrix (NO silent download upgrade!).
	pSpeedRule := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/speed ping_only_sub", Now: env.now})
	if pSpeedRule.Status() != StatusCandidateReady || pSpeedRule.Preview().Checks.Source != "personal_rule" ||
		len(pSpeedRule.Preview().Checks.Items) != 2 || pSpeedRule.Preview().Checks.Mode != "ping" {
		t.Fatalf("/speed ping_only_sub MUST inherit personal_rule (2 items, ping) instead of entry_default: %+v", pSpeedRule.Preview().Checks)
	}

	// 3. Control (no personal rule scripts - URL): `/speed` uses full native 6-item entry_default incl. UDP_TYPE!
	pSpeedURL := env.res.Resolve(ctx, ResolveInput{
		Actor:   actor,
		RawText: "/speed?s=east&sort=o https://sub.example.invalid/sub",
		Now:     env.now,
	})
	if pSpeedURL.Status() != StatusCandidateReady || pSpeedURL.Preview().Checks.Source != "entry_default" ||
		len(pSpeedURL.Preview().Checks.Items) != 6 || pSpeedURL.Preview().Checks.Mode != "speed" {
		t.Fatalf("/speed with URL must use 6-item entry_default: %+v", pSpeedURL.Preview().Checks)
	}
	foundUDP := false
	for _, it := range pSpeedURL.Preview().Checks.Items {
		if it.Identifier == "builtin:UDP_TYPE" {
			foundUDP = true
		}
	}
	if !foundUDP {
		t.Fatalf("/speed entry_default MUST retain UDP_TYPE: %+v", pSpeedURL.Preview().Checks.Items)
	}

	// 4. Control (personal rule WITHOUT scripts): `/speed no_scripts_sub` falls through to 6-item entry_default!
	pSpeedNoScripts := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/speed no_scripts_sub", Now: env.now})
	if pSpeedNoScripts.Status() != StatusCandidateReady || pSpeedNoScripts.Preview().Checks.Source != "entry_default" ||
		len(pSpeedNoScripts.Preview().Checks.Items) != 6 || pSpeedNoScripts.Preview().Checks.Mode != "speed" {
		t.Fatalf("/speed with personal rule lacking scripts must use 6-item entry_default: %+v", pSpeedNoScripts.Preview().Checks)
	}

	// 5. Control (explicit query override): `/speed?script=TEST_PING_RTT&sort=o ping_only_sub` -> query, 1 item, ping!
	pSpeedQuery := env.res.Resolve(ctx, ResolveInput{
		Actor:   actor,
		RawText: "/speed?script=TEST_PING_RTT&sort=o ping_only_sub",
		Now:     env.now,
	})
	if pSpeedQuery.Status() != StatusCandidateReady || pSpeedQuery.Preview().Checks.Source != "query" ||
		len(pSpeedQuery.Preview().Checks.Items) != 1 || pSpeedQuery.Preview().Checks.Mode != "ping" {
		t.Fatalf("/speed explicit query script must win: %+v", pSpeedQuery.Preview().Checks)
	}

	// 6. Control (template over personal rule): `/scan probe` -> template overrides personal rule's scripts!
	pTplOverRule := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/scan probe", Now: env.now})
	if pTplOverRule.Status() != StatusCandidateReady || pTplOverRule.Preview().Checks.Source != "template" {
		t.Fatalf("/scan probe must prefer template scripts over personal_rule: %+v", pTplOverRule.Preview().Checks)
	}

	// 7. Control (`/topo` / `/analyze` preservation): separate GEOIP_INBOUND + GEOIP_OUTBOUND & privacy constraints remain intact!
	for _, topoCmd := range []string{"/topo?s=east ping_only_sub", "/analyze?s=east ping_only_sub"} {
		pTopo := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: topoCmd, Now: env.now})
		pv := pTopo.Preview()
		if pv.Status != StatusUnsupported || pv.Checks.Source != "entry_default" || len(pv.Checks.Items) != 2 ||
			pv.Checks.Items[0].Identifier != "builtin:GEOIP_INBOUND" || pv.Checks.Items[1].Identifier != "builtin:GEOIP_OUTBOUND" ||
			pv.Sort.Effective != string(SortTopoInternal) {
			t.Fatalf("%q must preserve separate GEOIP_INBOUND/OUTBOUND and topo_internal sort: %+v", topoCmd, pv)
		}
	}
}

func TestM09_Round2_EmptyUseAsSourceReplyAndInvalidSourceKindSanitization(t *testing.T) {
	ctx := context.Background()
	env := newM09Env(t, "")
	actor := dmActor(m09UserAUID)

	emptyUseReply := ReplyContext{Present: true, UseAsSource: true, Candidates: nil}
	oneDocUseReply := ReplyContext{
		Present:     true,
		UseAsSource: true,
		Candidates: []ReplyAttachment{
			{ID: "att#1", Kind: "document", Filename: "doc1.yaml", SizeBytes: 256, HasContent: true},
		},
	}

	// --- R01 Round-2 Residual: UseAsSource=true with 0 candidates MUST NEVER fall back to pos[0] ---
	for _, cmd := range []string{
		"/scan probe HK Trial",
		"/scan https://example.invalid/sub HK Trial",
		"/scan x HK Trial",
	} {
		// With 0 candidates: MUST return needs_source (never private_rule / https_url / source_private_rule_not_found),
		// executable=false, PlaceholderUsed=true, AND preserve pos[1..2] filters (HK / Trial)!
		pZero := env.res.Resolve(ctx, ResolveInput{
			Actor:   actor,
			RawText: cmd,
			Reply:   emptyUseReply,
			Now:     env.now,
		})
		pvZero := pZero.Preview()
		if pvZero.Status != StatusNeedsSelection || !reflect.DeepEqual(pvZero.MissingItems, []string{MissingSource}) ||
			pvZero.Capabilities.Executable || pvZero.Source.Category != "none" || !pvZero.Source.PlaceholderUsed ||
			!hasDiagCode(pvZero.Diagnostics, "reply_source_no_candidates") ||
			hasDiagCode(pvZero.Diagnostics, "source_private_rule_not_found") {
			t.Fatalf("UseAsSource=true with 0 candidates for %q MUST require source without fallback or rule lookup: %+v", cmd, pvZero)
		}
		if !pvZero.Filters.IncludeConfigured || pvZero.Filters.IncludeSource != "positional" ||
			!pvZero.Filters.ExcludeConfigured || pvZero.Filters.ExcludeSource != "positional" ||
			pZero.private.includePattern != "HK" || pZero.private.excludePattern != "Trial" {
			t.Fatalf("UseAsSource=true with 0 candidates for %q MUST preserve positional include/exclude filters: prev=%+v inc=%q exc=%q",
				cmd, pvZero.Filters, pZero.private.includePattern, pZero.private.excludePattern)
		}

		// Control: same command with 1 valid reply doc still selects reply_document with filters intact!
		pOne := env.res.Resolve(ctx, ResolveInput{
			Actor:   actor,
			RawText: cmd,
			Reply:   oneDocUseReply,
			Now:     env.now,
		})
		if pOne.Status() != StatusCandidateReady || pOne.Preview().Source.Category != "reply_document" ||
			pOne.Preview().Source.ReplyRef != "att#1" || !pOne.Preview().Source.PlaceholderUsed ||
			pOne.private.includePattern != "HK" || pOne.private.excludePattern != "Trial" {
			t.Fatalf("UseAsSource=true with 1 doc for %q must select att#1 with filters: %+v", cmd, pOne.Preview())
		}
	}

	// Explicit stale reply attachment ID with UseAsSource=true & 0 candidates MUST still block!
	pStaleID := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan probe HK Trial",
		Reply:     emptyUseReply,
		Selection: SelectionOverrides{SourceKind: "reply_candidate", SourceRef: "att#old"},
		Now:       env.now,
	})
	if pStaleID.Status() != StatusBlocked || pStaleID.Preview().Capabilities.Executable ||
		!hasDiagCode(pStaleID.Preview().Diagnostics, "reply_candidate_not_found") {
		t.Fatalf("UseAsSource=true + 0 candidates + stale reply_candidate ID MUST block: %+v", pStaleID.Preview())
	}

	// Explicit non-reply selection with UseAsSource=true & 0 candidates MUST still block (never switch to private_rule)!
	pWrongKindEmpty := env.res.Resolve(ctx, ResolveInput{
		Actor:     actor,
		RawText:   "/scan probe HK Trial",
		Reply:     emptyUseReply,
		Selection: SelectionOverrides{SourceKind: "private_rule", SourceRef: "probe"},
		Now:       env.now,
	})
	if pWrongKindEmpty.Status() != StatusBlocked || pWrongKindEmpty.Preview().Capabilities.Executable ||
		!hasDiagCode(pWrongKindEmpty.Preview().Diagnostics, "selection_source_not_in_candidates") {
		t.Fatalf("UseAsSource=true + 0 candidates + private_rule selection MUST block: %+v", pWrongKindEmpty.Preview())
	}

	// Control: normal no-reply positional input still works cleanly.
	pNormRule := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/scan probe HK Trial", Now: env.now})
	if pNormRule.Status() != StatusCandidateReady || pNormRule.Preview().Source.Category != "private_rule" {
		t.Fatalf("normal no-reply /scan probe HK Trial must succeed: %+v", pNormRule.Preview())
	}
	pNormURL := env.res.Resolve(ctx, ResolveInput{Actor: actor, RawText: "/scan https://example.invalid/sub HK Trial", Now: env.now})
	if pNormURL.Status() != StatusCandidateReady || pNormURL.Preview().Source.Category != "https_url" {
		t.Fatalf("normal no-reply /scan https://example.invalid/sub HK Trial must succeed: %+v", pNormURL.Preview())
	}

	// --- R02 Round-2 Residual: Invalid Selection.SourceKind (with empty OR non-empty SourceRef) MUST NOT leak ---
	const badKindMarker = "DEMO_MARKER_R02_R2_991"
	badKindURL := "https://example.invalid/" + badKindMarker

	for _, tc := range []struct {
		name      string
		sel       SelectionOverrides
		wantCat   string
		wantCode  string
		forbidStr []string
	}{
		{
			name:      "invalid_kind_empty_ref",
			sel:       SelectionOverrides{SourceKind: badKindURL, SourceRef: ""},
			wantCat:   "none",
			wantCode:  "selection_source_kind_invalid",
			forbidStr: []string{badKindMarker, "example.invalid"},
		},
		{
			name:      "invalid_kind_non_empty_ref",
			sel:       SelectionOverrides{SourceKind: badKindURL, SourceRef: "https://example.invalid/REF_SECRET_992"},
			wantCat:   "none",
			wantCode:  "selection_source_kind_invalid",
			forbidStr: []string{badKindMarker, "REF_SECRET_992", "example.invalid"},
		},
		{
			name:      "valid_kind_reply_candidate_empty_ref",
			sel:       SelectionOverrides{SourceKind: "reply_candidate", SourceRef: ""},
			wantCat:   "reply_candidate",
			wantCode:  "selection_source_ref_missing",
			forbidStr: []string{badKindMarker, "example.invalid"},
		},
		{
			name:      "valid_kind_private_rule_empty_ref",
			sel:       SelectionOverrides{SourceKind: "private_rule", SourceRef: ""},
			wantCat:   "private_rule",
			wantCode:  "selection_source_ref_missing",
			forbidStr: []string{badKindMarker, "example.invalid"},
		},
		{
			name:      "empty_kind_non_empty_ref",
			sel:       SelectionOverrides{SourceKind: "", SourceRef: "https://example.invalid/" + badKindMarker},
			wantCat:   "none",
			wantCode:  "selection_source_kind_missing",
			forbidStr: []string{badKindMarker, "example.invalid"},
		},
	} {
		p := env.res.Resolve(ctx, ResolveInput{
			Actor:     actor,
			RawText:   "/scan",
			Selection: tc.sel,
			Now:       env.now,
		})
		pv := p.Preview()
		if pv.Status != StatusBlocked || pv.Capabilities.Executable || pv.Source.Category != tc.wantCat ||
			!hasDiagCode(pv.Diagnostics, tc.wantCode) {
			t.Fatalf("%s: expected blocked cat=%q code=%q, got %+v", tc.name, tc.wantCat, tc.wantCode, pv)
		}
		rawJSON, err := json.Marshal(pv)
		if err != nil {
			t.Fatalf("%s: json.Marshal(Preview): %v", tc.name, err)
		}
		s := string(rawJSON)
		sLower := strings.ToLower(s)
		for _, m := range tc.forbidStr {
			if strings.Contains(s, m) || strings.Contains(sLower, strings.ToLower(m)) {
				t.Fatalf("%s: PlanPreview JSON leaked marker %q:\n%s", tc.name, m, s)
			}
		}
	}
}
