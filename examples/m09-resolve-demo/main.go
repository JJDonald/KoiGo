// Command m09-resolve-demo runs a self-contained, 100% offline synthetic walkthrough of
// KoiGo v0.3.3 M09 (command registration, template + personal-rule merging, Koipy native
// query/positional parsing, live M07 permission gating, and strictly sanitized PlanPreview).
//
// Zero network access, zero Telegram API calls, zero scheduler execution, zero production files.
// All SQLite state lives in a temporary 0700 directory cleaned up automatically on exit.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	demoDataKeyEnv  = "KOIGO_M09_DEMO_DATA_KEY"
	demoIndexKeyEnv = "KOIGO_M09_DEMO_INDEX_KEY"
)

type demoCase struct {
	Name  string
	Input command.ResolveInput
}

type demoOutput struct {
	DemoVersion        string                          `json:"demo_version"`
	OfflineOnly        bool                            `json:"offline_only"`
	RegisteredCommands []command.RegisteredCommandView `json:"registered_commands"`
	Cases              []demoCaseResult                `json:"cases"`
}

type demoCaseResult struct {
	CaseName string              `json:"case_name"`
	Preview  command.PlanPreview `json:"preview"`
}

func main() {
	cfgPath := flag.String("config", filepath.Join("examples", "koipy-m09-resolve.synthetic.yaml"), "Path to synthetic Koipy YAML config (never pass real/production configs or subscriptions)")
	flag.Parse()

	if err := run(*cfgPath); err != nil {
		fmt.Fprintf(os.Stderr, "m09-resolve-demo failed: %v\n", err)
		os.Exit(1)
	}
}

func run(cfgPath string) error {
	ctx := context.Background()

	// 1. Create an isolated 0700 temporary directory (removed automatically on exit).
	tmpDir, err := os.MkdirTemp("", "koigo-m09-demo-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return fmt.Errorf("chmod temp dir 0700: %w", err)
	}

	dbPath := filepath.Join(tmpDir, "trial-m09.db")

	// 2. Generate ephemeral in-memory random 32-byte keys for this demo process only.
	dataKey := make([]byte, 32)
	indexKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return fmt.Errorf("generate ephemeral data key: %w", err)
	}
	if _, err := rand.Read(indexKey); err != nil {
		return fmt.Errorf("generate ephemeral index key: %w", err)
	}
	if err := os.Setenv(demoDataKeyEnv, base64.StdEncoding.EncodeToString(dataKey)); err != nil {
		return fmt.Errorf("set ephemeral data key env: %w", err)
	}
	defer os.Unsetenv(demoDataKeyEnv)
	if err := os.Setenv(demoIndexKeyEnv, base64.StdEncoding.EncodeToString(indexKey)); err != nil {
		return fmt.Errorf("set ephemeral index key env: %w", err)
	}
	defer os.Unsetenv(demoIndexKeyEnv)

	// 3. Run M06 isolated trial migration (Plan -> Apply) into the temporary SQLite database.
	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  cfgPath,
		TargetPath:  dbPath,
		KeyEnv:      demoDataKeyEnv,
		IndexKeyEnv: demoIndexKeyEnv,
	})
	if planCode != migrate.ExitOK || planRep.PlanID == "" {
		return fmt.Errorf("M06 trial plan did not succeed: status=%s exit=%d", planRep.Status, planCode)
	}

	applyRep, applyCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   cfgPath,
		TargetPath:   dbPath,
		KeyEnv:       demoDataKeyEnv,
		IndexKeyEnv:  demoIndexKeyEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != migrate.ExitOK || applyRep.Status != migrate.ApplyStatusApplied {
		return fmt.Errorf("M06 trial apply did not succeed: status=%s exit=%d", applyRep.Status, applyCode)
	}

	// 4. Load the static-only catalog (excludes admin/user/inviteGroup and all private URLs).
	catalog, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: cfgPath})
	if err != nil {
		return fmt.Errorf("load static catalog: %w", err)
	}
	catalog.BotUsername = "koigo_demo_bot"

	// 5. Open SQLite store and build live M07 TelegramAuthorizer + M09 command.Resolver.
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("open temp store: %w", err)
	}
	defer st.Close()

	keys, err := store.LoadCryptoKeyRingFromEnv(demoDataKeyEnv, demoIndexKeyEnv)
	if err != nil {
		return fmt.Errorf("load ephemeral crypto keyring: %w", err)
	}

	tgAuth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
		AllowedBackends:       []string{"east", "west"},
		AllowedModes:          []string{"ping", "speed"},
		MaxConcurrency:        2,
		MaxQueueDepth:         4,
		MaxNodesPerTask:       100,
		DailyNodeUnitLimit:    1000,
		DailyWorkLimit:        10000,
		MaxDownloadDurationS:  30,
		MaxDownloadThreads:    4,
		AdminFullIPExempt:     false,
		AllowedFullIPCommands: []string{"topo", "analyze"},
	})
	if err != nil {
		return fmt.Errorf("init M07 authorizer: %w", err)
	}

	resolver, err := command.NewResolver(catalog, tgAuth)
	if err != nil {
		return fmt.Errorf("init M09 resolver: %w", err)
	}

	userA := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   9007199254741002,
		ChatID:   9007199254741002,
		ChatType: access.ChatPrivate,
	}
	userB := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   9007199254741003,
		ChatID:   9007199254741003,
		ChatType: access.ChatPrivate,
	}
	adminUser := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   9007199254741001,
		ChatID:   9007199254741001,
		ChatType: access.ChatPrivate,
	}
	userC := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   9007199254741004,
		ChatID:   9007199254741004,
		ChatType: access.ChatPrivate,
	}
	unauthorizedUser := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   9007199254749999,
		ChatID:   9007199254749999,
		ChatType: access.ChatPrivate,
	}

	// Revoke User C's use grant live in the temporary DB to demonstrate immediate M07 enforcement.
	subC, err := tgAuth.ResolveSubject(ctx, userC, command.ResolveInput{}.Now)
	if err != nil || !subC.Exists {
		return fmt.Errorf("resolve userC before revocation: exists=%v err=%v", subC.Exists, err)
	}
	if _, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID:         "demo-admin",
		IdempotencyKey:   "demo-revoke-userc-01",
		TelegramUID:      userC.UserID,
		Permission:       store.PermissionUse,
		Enabled:          false,
		ExpectedRevision: subC.Revision,
	}); err != nil {
		return fmt.Errorf("revoke userC use grant: %w", err)
	}

	cases := []demoCase{
		{
			Name: "A07_custom_command_template_Probe_plus_personal_rule_probe",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/scan probe",
			},
		},
		{
			Name: "A07_case_mismatch_personal_rule_Probe_not_found",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/scan Probe",
			},
		},
		{
			Name: "A07_cross_owner_isolation_userB_cannot_read_userA_probe",
			Input: command.ResolveInput{
				Actor:   userB,
				RawText: "/scan probe",
			},
		},
		{
			Name: "A07_revoked_user_blocked_live_and_admin_cannot_read_other_private_rule",
			Input: command.ResolveInput{
				Actor:   userC,
				RawText: "/scan revoked_sub",
			},
		},
		{
			Name: "A07_admin_cannot_read_other_users_private_rule",
			Input: command.ResolveInput{
				Actor:   adminUser,
				RawText: "/scan probe",
			},
		},
		{
			Name: "A07_disabled_command_blocked_before_source_fetch",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/disabled_scan probe",
			},
		},
		{
			Name: "A07_plain_text_command_never_upgraded_to_test",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/notice probe",
			},
		},
		{
			Name: "A07_unauthorized_user_blocked_before_source_fetch",
			Input: command.ResolveInput{
				Actor:   unauthorizedUser,
				RawText: "/test?s=east&script=TEST_PING_RTT&sort=rtt https://sub.example.invalid/never-fetched?k=v",
			},
		},
		{
			Name: "A08_mixed_backend_aliases_order_dedup_and_url_query_preserved",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/test?s=west&sg=east,west&slave=east&script=TEST_PING_RTT,TEST_PING_CONN&sort=HTTP升序 https://sub.example.invalid/feed?token=URL_SECRET_999&a=1+2&b=%25raw HK Trial",
			},
		},
		{
			Name: "A08_reply_document_arbitrary_placeholder_and_positional_filter_override",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/test?script=TEST_PING_RTT,TEST_PING_CONN&include=JP&exclude=Old&s=east&sort=o × HK",
				Reply: command.ReplyContext{
					Present:     true,
					UseAsSource: true,
					Candidates: []command.ReplyAttachment{
						{ID: "att#0", Kind: "document", Filename: "synthetic-nodes.yaml", SizeBytes: 512, HasContent: true},
					},
				},
			},
		},
		{
			Name: "A08_missing_selections_deterministic_order",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/test",
			},
		},
		{
			Name: "A08_template_mismatched_backend_returns_needs_backend_not_subset",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/mismatch probe",
			},
		},
		{
			Name: "A08_speed_respects_personal_rule_matrix_no_silent_download_upgrade",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/speed?s=west&sort=o probe",
			},
		},
		{
			Name: "A08_speed_6_items_entry_default_with_d61_ignored_falling_back_to_backend_option",
			Input: command.ResolveInput{
				Actor:   userB,
				RawText: "/speed?d=61&s=west&sort=ras probe_b",
			},
		},
		{
			Name: "A08_speed_d45_blocked_not_silently_truncated",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/speed?d=45&s=east&sort=ras https://sub.example.invalid/speed-feed",
			},
		},
		{
			Name: "A08_scalar_alias_conflict_blocked",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/speed?d=8&duration=10&s=east&sort=ras probe",
			},
		},
		{
			Name: "A08_topo_preview_only_separate_geo_checks_and_topo_internal_sort",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/topo?s=east probe",
			},
		},
		{
			Name: "A08_gojajs_rank_order_preview_only",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/test?script=SPEED_AVERAGE,demo_unlock,TEST_PING_RTT&s=east&sort=o probe",
			},
		},
		{
			Name: "A08_uspeed_deferred_unsupported",
			Input: command.ResolveInput{
				Actor:   userA,
				RawText: "/uspeed probe",
			},
		},
	}

	out := demoOutput{
		DemoVersion:        "v0.3.3-m09",
		OfflineOnly:        true,
		RegisteredCommands: resolver.RegisteredCommands(),
		Cases:              make([]demoCaseResult, 0, len(cases)),
	}

	for _, tc := range cases {
		plan := resolver.Resolve(ctx, tc.Input)
		// Verify type-level safety: ResolvedPlan MUST NOT be directly JSON-serializable.
		if _, err := json.Marshal(plan); err == nil {
			return fmt.Errorf("case %s: direct json.Marshal(plan) unexpectedly succeeded", tc.Name)
		}
		// Verify text_only business body is accessible via TextReplyContent() without leaking into Preview().
		if plan.Status() == command.StatusTextOnly {
			if body, ok := plan.TextReplyContent(); !ok || body == "" {
				return fmt.Errorf("case %s: text_only plan missing business TextReplyContent", tc.Name)
			}
		}
		out.Cases = append(out.Cases, demoCaseResult{
			CaseName: tc.Name,
			Preview:  plan.Preview(),
		})
		plan.ClearSensitive()
	}

	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal sanitized preview output: %w", err)
	}

	// Final self-check (both exact and case-normalized): zero sensitive markers or raw text bodies in stdout!
	s := string(encoded)
	sLower := strings.ToLower(s)
	for _, forbidden := range []string{
		"9007199254741001", "9007199254741002", "9007199254741003", "9007199254741004", "9007199254749999",
		"SYNTHETIC_SECRET_ALPHA", "SYNTHETIC_REVOKED_XYZ", "URL_SECRET_999",
		"SYNTHETIC_JS_SOURCE_DO_NOT_LEAK", "synthetic-only-east-token", "synthetic-nodes.yaml",
		"https://sub.example.invalid", "Synthetic notice response only",
	} {
		if strings.Contains(s, forbidden) || strings.Contains(sLower, strings.ToLower(forbidden)) {
			return fmt.Errorf("sanitization self-check failed: output leaked sensitive marker %q", forbidden)
		}
	}

	fmt.Println(s)
	return nil
}
