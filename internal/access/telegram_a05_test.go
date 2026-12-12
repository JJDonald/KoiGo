package access_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/task"
)

func setupA05Keys(t *testing.T) (dataEnv, indexEnv string, keys *store.CryptoKeyRing) {
	t.Helper()
	dk := make([]byte, 32)
	ik := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(ik); err != nil {
		t.Fatal(err)
	}
	dataEnv = "KOIGO_A05_DATA_KEY"
	indexEnv = "KOIGO_A05_INDEX_KEY"
	t.Setenv(dataEnv, base64.StdEncoding.EncodeToString(dk))
	t.Setenv(indexEnv, base64.StdEncoding.EncodeToString(ik))
	var err error
	keys, err = store.LoadCryptoKeyRingFromEnv(dataEnv, indexEnv)
	if err != nil {
		t.Fatal(err)
	}
	return dataEnv, indexEnv, keys
}

func dmActor(uid int64) access.VerifiedTelegramIdentity {
	return access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   uid,
		ChatID:   uid,
		ChatType: access.ChatPrivate,
	}
}

func groupActor(uid, chatID int64) access.VerifiedTelegramIdentity {
	return access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   uid,
		ChatID:   chatID,
		ChatType: access.ChatSupergroup,
	}
}

func TestM07_A05_TelegramIDParsingAndActorValidation(t *testing.T) {
	// Lossless large 64-bit personal UIDs (> 2^53).
	if v, err := access.ParseTelegramUID("9007199254740993"); err != nil || v != 9007199254740993 {
		t.Fatalf("ParseTelegramUID large int64 failed: v=%d err=%v", v, err)
	}
	for _, bad := range []string{"", "0", "-100123", "+123", "0123", "123 ", " 123", "1e10", "9223372036854775808", "alice"} {
		if _, err := access.ParseTelegramUID(bad); !errors.Is(err, access.ErrInvalidTelegramID) {
			t.Fatalf("expected ErrInvalidTelegramID for %q, got %v", bad, err)
		}
	}
	if v, err := access.ParseTelegramGroupChatID("-1002000300040"); err != nil || v != -1002000300040 {
		t.Fatalf("ParseTelegramGroupChatID failed: v=%d err=%v", v, err)
	}
	for _, bad := range []string{"", "0", "100123", "-0123", "-9223372036854775809", "-abc"} {
		if _, err := access.ParseTelegramGroupChatID(bad); !errors.Is(err, access.ErrInvalidTelegramID) {
			t.Fatalf("expected ErrInvalidTelegramID for group %q, got %v", bad, err)
		}
	}
}

func TestM07_A05_TwoUserIsolationFourIdentityKindsFullIPExpiryAndA03RevocationReplay(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	dataEnv, indexEnv, keys := setupA05Keys(t)

	const (
		adminUID        int64 = 9007199254740993 // admin + use
		userUID         int64 = 9007199254740995 // regular user only
		revokedOwnerUID int64 = 9007199254740999 // revoked numeric owner with quarantined rule
		inviteGroupID   int64 = -1002000300040   // invite group only
	)

	cfgYAML := `log-level: INFO
admin:
  - 9007199254740993
user:
  - 9007199254740993
  - 9007199254740995
bot:
  inviteGroup:
    - -1002000300040
rules:
  - name: AdminPrivateSub
    url: "https://admin-sub.example.invalid/feed?k=ADM1"
    owner: 9007199254740993
  - name: UserPrivateSub
    url: "https://user-sub.example.invalid/feed?k=USR2"
    owner: 9007199254740995
  - name: QuarantinedSub
    url: "https://revoked-sub.example.invalid/feed?k=REV3"
    owner: 9007199254740999
`
	cfgPath := filepath.Join(workDir, "a05_koipy.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(workDir, "a05_priv", "a05.db")

	// Migrate via M06 plan + apply.
	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  cfgPath,
		TargetPath:  dbPath,
		KeyEnv:      dataEnv,
		IndexKeyEnv: indexEnv,
	})
	if planCode != migrate.ExitOK || planRep.PlanID == "" {
		t.Fatalf("M06 plan failed: code=%d rep=%+v", planCode, planRep)
	}
	applyRep, applyCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   cfgPath,
		TargetPath:   dbPath,
		KeyEnv:       dataEnv,
		IndexKeyEnv:  indexEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != migrate.ExitOK || applyRep.Replayed {
		t.Fatalf("M06 apply failed: code=%d rep=%+v", applyCode, applyRep)
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)

	// 0. Unconfigured execution policy MUST NOT widen to all backends or unlimited quota!
	unboundedAuth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	unboundedSubj, err := unboundedAuth.ResolveSubject(ctx, dmActor(userUID), now)
	if err != nil || !unboundedSubj.EffectiveUse || unboundedSubj.ExecutionPolicyReady || unboundedSubj.Principal != nil {
		t.Fatalf("unconfigured execution policy must not synthesize permissive principal: %+v err=%v", unboundedSubj, err)
	}
	if dec := unboundedAuth.CheckTaskEligibility(ctx, dmActor(userUID), "east", "ping", now); dec.Allowed || dec.ReasonCode != "execution_policy_unconfigured" {
		t.Fatalf("expected execution_policy_unconfigured deny, got %+v", dec)
	}

	// Default policy: explicit bounded backends/modes/quota, AdminFullIPExempt=FALSE (default closed!).
	basePolicy := access.TelegramPolicy{
		AllowedBackends:       []string{"east"},
		AllowedModes:          []string{"ping"},
		MaxConcurrency:        1,
		MaxQueueDepth:         2,
		MaxNodesPerTask:       50,
		DailyNodeUnitLimit:    100,
		AdminFullIPExempt:     false,
		AllowedFullIPCommands: []string{"topo", "analyze"},
	}
	tgAuth, err := access.NewTelegramAuthorizer(st, keys, basePolicy)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Two-user isolation + distinct internal IDs + namespace isolation from static Bearer principals.
	admSubj, err := tgAuth.ResolveSubject(ctx, dmActor(adminUID), now)
	if err != nil {
		t.Fatal(err)
	}
	usrSubj, err := tgAuth.ResolveSubject(ctx, dmActor(userUID), now)
	if err != nil {
		t.Fatal(err)
	}
	revSubj, err := tgAuth.ResolveSubject(ctx, dmActor(revokedOwnerUID), now)
	if err != nil {
		t.Fatal(err)
	}
	grpSubj, err := tgAuth.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorGroup,
		ChatID:   inviteGroupID,
		ChatType: access.ChatSupergroup,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	if !admSubj.Exists || !admSubj.IsAdmin || !admSubj.EffectiveUse || admSubj.Principal == nil {
		t.Fatalf("admin subject mismatch: %+v", admSubj)
	}
	if !usrSubj.Exists || usrSubj.IsAdmin || !usrSubj.EffectiveUse || usrSubj.Principal == nil {
		t.Fatalf("user subject mismatch: %+v", usrSubj)
	}
	if admSubj.IdentityID == usrSubj.IdentityID || admSubj.OwnerID == usrSubj.OwnerID {
		t.Fatalf("two TG users must never map to the same account: %s vs %s", admSubj.OwnerID, usrSubj.OwnerID)
	}
	if !strings.HasPrefix(admSubj.OwnerID, "tg:id_") || !strings.HasPrefix(usrSubj.OwnerID, "tg:id_") {
		t.Fatalf("TG owner IDs must use isolated tg: namespace: %s %s", admSubj.OwnerID, usrSubj.OwnerID)
	}
	// Static Bearer principal "alice" stays independent & untouched.
	t.Setenv("A05_STATIC_ALICE_TOK", "synthetic-static-bearer-token-alice")
	bearerAuth, err := access.NewAuthorizer([]access.PrincipalConfig{{
		ID:              "alice",
		Role:            "user",
		TokenEnv:        "A05_STATIC_ALICE_TOK",
		AllowedBackends: []string{"east", "west"},
		AllowedModes:    []string{"ping", "speed"},
		MaxConcurrency:  2,
		MaxQueueDepth:   4,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := bearerAuth.GetPrincipal(usrSubj.OwnerID); exists {
		t.Fatalf("TG subject must never auto-merge into static Bearer principals")
	}
	// TG principal must NOT exceed explicit policy (west & speed disallowed!).
	if usrSubj.Principal.CanAccessBackend("west") || usrSubj.Principal.CanUseMode("speed") {
		t.Fatalf("TG principal widened beyond explicit policy")
	}
	if dec := tgAuth.CheckTaskEligibility(ctx, dmActor(userUID), "west", "ping", now); dec.Allowed || dec.ReasonCode != "backend_not_allowed" {
		t.Fatalf("expected backend_not_allowed, got %+v", dec)
	}
	if dec := tgAuth.CheckTaskEligibility(ctx, dmActor(userUID), "east", "speed", now); dec.Allowed || dec.ReasonCode != "mode_not_allowed" {
		t.Fatalf("expected mode_not_allowed, got %+v", dec)
	}

	// Revoked identity (4th kind): exists with 0 effective use and no principal.
	if !revSubj.Exists || revSubj.EffectiveUse || revSubj.IsAdmin || revSubj.Principal != nil {
		t.Fatalf("revoked subject mismatch: %+v", revSubj)
	}
	// Invite group (3rd kind): ONLY invite_group, NEVER use/admin/full_ip/personal principal!
	if !grpSubj.Exists || !grpSubj.CanInviteGroup || grpSubj.EffectiveUse || grpSubj.IsAdmin || grpSubj.EffectiveFullIP || grpSubj.Principal != nil {
		t.Fatalf("invite group subject mismatch: %+v", grpSubj)
	}
	if ig := tgAuth.CheckInviteGroup(ctx, inviteGroupID, now); !ig.Allowed {
		t.Fatalf("expected invite group allowed, got %+v", ig)
	}
	// Negative group ID masquerading as personal user MUST fail!
	if _, err := tgAuth.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   inviteGroupID,
		ChatID:   inviteGroupID,
		ChatType: access.ChatPrivate,
	}, now); !errors.Is(err, access.ErrInvalidTelegramActor) {
		t.Fatalf("group ID masquerading as personal user must fail, got %v", err)
	}

	// 2. Owner-only private rule isolation (cross-user invisible; admin has NO bulk cross-user read!).
	usrRule, err := tgAuth.GetOwnedPrivateRule(ctx, dmActor(userUID), "UserPrivateSub", now)
	if err != nil || usrRule.Payload.URL != "https://user-sub.example.invalid/feed?k=USR2" {
		t.Fatalf("owner reading own active private rule failed: %+v err=%v", usrRule, err)
	}
	// User cannot see Admin's rule (invisible -> ErrNotFound).
	if _, err := tgAuth.GetOwnedPrivateRule(ctx, dmActor(userUID), "AdminPrivateSub", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-user rule read must return ErrNotFound, got %v", err)
	}
	// Admin ALSO cannot read User's private rule (no admin plaintext override!).
	if _, err := tgAuth.GetOwnedPrivateRule(ctx, dmActor(adminUID), "UserPrivateSub", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("admin reading another user's private rule must return ErrNotFound, got %v", err)
	}
	admRules, err := tgAuth.ListOwnedPrivateRules(ctx, dmActor(adminUID), now)
	if err != nil || len(admRules) != 1 || admRules[0].Payload.Name != "AdminPrivateSub" {
		t.Fatalf("admin ListOwnedPrivateRules leaked or missed rules: %+v err=%v", admRules, err)
	}
	// Revoked owner gets ErrForbidden on private rule access.
	if _, err := tgAuth.GetOwnedPrivateRule(ctx, dmActor(revokedOwnerUID), "QuarantinedSub", now); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("revoked owner must get ErrForbidden, got %v", err)
	}

	// 3. Full-IP decision matrix (default AdminFullIPExempt=false, explicit grant, group/anonymous/retest/normal-topo/expiry!).
	if d := tgAuth.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(adminUID), RawCommand: "topo"}, now); d.Allowed || d.ReasonCode != "full_ip_not_authorized" {
		t.Fatalf("admin without AdminFullIPExempt or explicit grant must be denied, got %+v", d)
	}
	// With AdminFullIPExempt=true, admin gets full IP ONLY in private DM on allowlisted raw command!
	exemptPolicy := basePolicy
	exemptPolicy.AdminFullIPExempt = true
	tgAuthExempt, err := access.NewTelegramAuthorizer(st, keys, exemptPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if d := tgAuthExempt.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(adminUID), RawCommand: "/topo@demo_bot"}, now); !d.Allowed || d.ReasonCode != "allowed_by_admin_exempt" {
		t.Fatalf("admin with AdminFullIPExempt in DM on /topo should be allowed, got %+v", d)
	}
	if d := tgAuthExempt.DecideFullIP(ctx, access.FullIPRequest{Actor: groupActor(adminUID, inviteGroupID), RawCommand: "topo"}, now); d.Allowed || d.ReasonCode != "not_private_dm" {
		t.Fatalf("admin in group chat must be denied full IP, got %+v", d)
	}

	// Grant independent full_ip with UTC expiry to regular user (now + 10m).
	expAt := now.Add(10 * time.Minute)
	grantFullRes, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID:         "portal-a05",
		IdempotencyKey:   "a05-grant-fullip-1",
		TelegramUID:      userUID,
		Permission:       store.PermissionFullIP,
		Enabled:          true,
		ExpiresAt:        &expAt,
		ExpectedRevision: usrSubj.Revision,
		Now:              now,
	})
	if err != nil || !grantFullRes.Changed || grantFullRes.Revision != 2 {
		t.Fatalf("grant full_ip failed: res=%+v err=%v", grantFullRes, err)
	}

	// Immediately takes effect on next check (zero startup cache!):
	if d := tgAuth.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "analyze"}, now); !d.Allowed || d.ReasonCode != "allowed_by_full_ip_grant" || d.PolicyRevision != 2 {
		t.Fatalf("expected live full_ip allow right after commit, got %+v", d)
	}
	// Denied scenarios even with valid full_ip grant:
	denyCases := []struct {
		name string
		req  access.FullIPRequest
		at   time.Time
		want string
	}{
		{"group_chat", access.FullIPRequest{Actor: groupActor(userUID, inviteGroupID), RawCommand: "topo"}, now, "not_private_dm"},
		{"mismatched_dm_chat_id", access.FullIPRequest{Actor: access.VerifiedTelegramIdentity{Kind: access.TelegramActorPersonal, UserID: userUID, ChatID: adminUID, ChatType: access.ChatPrivate}, RawCommand: "topo"}, now, "not_private_dm"},
		{"normal_topology", access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "topo", IsNormalTopology: true}, now, "normal_topology_redacted_only"},
		{"invite_callback", access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "topo", IsInviteCallback: true}, now, "invite_callback_denied"},
		{"retest_without_src", access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "topo", IsRetestWithoutSrc: true}, now, "retest_source_missing"},
		{"disallowed_command", access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "ping"}, now, "command_not_allowed"},
		{"anonymous_admin", access.FullIPRequest{Actor: access.VerifiedTelegramIdentity{Kind: access.TelegramActorPersonal, UserID: userUID, ChatID: userUID, ChatType: access.ChatPrivate, IsAnonymousAdmin: true}, RawCommand: "topo"}, now, "non_personal_or_anonymous_actor"},
		{"bot_actor", access.FullIPRequest{Actor: access.VerifiedTelegramIdentity{Kind: access.TelegramActorPersonal, UserID: userUID, ChatID: userUID, ChatType: access.ChatPrivate, IsBot: true}, RawCommand: "topo"}, now, "non_personal_or_anonymous_actor"},
		{"exact_expiry_boundary_now_eq_expires_at", access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "topo"}, expAt, "full_ip_expired"},
		{"after_expiry", access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "topo"}, expAt.Add(time.Millisecond), "full_ip_expired"},
	}
	for _, tc := range denyCases {
		if d := tgAuth.DecideFullIP(ctx, tc.req, tc.at); d.Allowed || d.ReasonCode != tc.want {
			t.Fatalf("full_ip deny case %s: got %+v, want deny(%s)", tc.name, d, tc.want)
		}
	}
	// Just 1ms before expiry -> STILL allowed!
	if d := tgAuth.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "topo"}, expAt.Add(-time.Millisecond)); !d.Allowed {
		t.Fatalf("expected allowed 1ms before expires_at, got %+v", d)
	}

	// Record a v0.2 task & daily quota row for userUID's owner namespace to prove revocation/re-grant NEVER wipes quota or task history!
	admTask, err := st.AdmitTask(ctx, store.AdmitInput{
		OwnerID:        usrSubj.OwnerID,
		IdemHash:       store.HMACHash([]byte("a05-secret"), usrSubj.OwnerID, "t1"),
		RequestHash:    store.HMACHash([]byte("a05-secret"), "req1"),
		Mode:           task.ModePing,
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"n0", "n1"},
		PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 2, SourceKind: "inline"},
		Limits:         usrSubj.Principal.QuotaLimits(),
		Now:            now,
	})
	if err != nil {
		t.Fatalf("admit task for TG owner: %v", err)
	}

	// 4. Revoke `use` on BOTH adminUID (proving admin role is NOT deleted!) AND userUID (proving full_ip cascades off in same tx!).
	revAdminRes, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID:         "portal-a05",
		IdempotencyKey:   "a05-revoke-admin-use",
		TelegramUID:      adminUID,
		Permission:       store.PermissionUse,
		Enabled:          false,
		ExpectedRevision: admSubj.Revision,
		Now:              now,
	})
	if err != nil || !revAdminRes.Changed || revAdminRes.Revision != 2 {
		t.Fatalf("revoke admin use failed: res=%+v err=%v", revAdminRes, err)
	}
	admAfterRev, err := tgAuth.ResolveSubject(ctx, dmActor(adminUID), now)
	if err != nil || !admAfterRev.IsAdmin || admAfterRev.EffectiveUse {
		t.Fatalf("revoking use must NOT delete admin while disabling EffectiveUse: %+v err=%v", admAfterRev, err)
	}
	// Even with AdminFullIPExempt=true, revoked `use` MUST deny full IP!
	if d := tgAuthExempt.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(adminUID), RawCommand: "topo"}, now); d.Allowed || d.ReasonCode != "use_not_authorized" {
		t.Fatalf("admin with revoked use must be denied full IP even when exempt, got %+v", d)
	}

	// Revoke `use` on userUID -> MUST atomically disable `full_ip` too!
	revUserRes, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID:         "portal-a05",
		IdempotencyKey:   "a05-revoke-user-use",
		TelegramUID:      userUID,
		Permission:       store.PermissionUse,
		Enabled:          false,
		ExpectedRevision: grantFullRes.Revision,
		Now:              now,
	})
	if err != nil || !revUserRes.Changed || revUserRes.Revision != 3 || revUserRes.ReasonCode != "revoked_use_and_cascaded_full_ip" {
		t.Fatalf("revoke user use cascade failed: res=%+v err=%v", revUserRes, err)
	}
	usrAfterRev, err := tgAuth.ResolveSubject(ctx, dmActor(userUID), now)
	if err != nil || usrAfterRev.EffectiveUse || usrAfterRev.FullIPGrantEnabled || usrAfterRev.EffectiveFullIP {
		t.Fatalf("revoking use must atomically disable full_ip: %+v", usrAfterRev)
	}
	if _, err := tgAuth.GetOwnedPrivateRule(ctx, dmActor(userUID), "UserPrivateSub", now); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("revoked user must get ErrForbidden reading own rule, got %v", err)
	}

	// 5. A03 + M07 integrated verification: close store, replay original M06 plan_id -> MUST NOT resurrect revoked grants!
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	replayRep, replayCode := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:   cfgPath,
		TargetPath:   dbPath,
		KeyEnv:       dataEnv,
		IndexKeyEnv:  indexEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if replayCode != migrate.ExitOK || !replayRep.Replayed {
		t.Fatalf("old M06 plan replay failed: code=%d rep=%+v", replayCode, replayRep)
	}

	st2, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	tgAuth2, err := access.NewTelegramAuthorizer(st2, keys, basePolicy)
	if err != nil {
		t.Fatal(err)
	}
	usrAfterReplay, err := tgAuth2.ResolveSubject(ctx, dmActor(userUID), now)
	if err != nil || usrAfterReplay.EffectiveUse || usrAfterReplay.FullIPGrantEnabled || usrAfterReplay.Revision != 3 {
		t.Fatalf("M06 old-plan replay resurrected revoked user or reset revision! %+v err=%v", usrAfterReplay, err)
	}
	admAfterReplay, err := tgAuth2.ResolveSubject(ctx, dmActor(adminUID), now)
	if err != nil || !admAfterReplay.IsAdmin || admAfterReplay.EffectiveUse || admAfterReplay.Revision != 2 {
		t.Fatalf("M06 old-plan replay altered revoked admin state! %+v err=%v", admAfterReplay, err)
	}

	// 6. Re-grant `use` to userUID -> restores `EffectiveUse` & own active rule access,
	//    does NOT auto-restore `full_ip`, and preserves task/quota history!
	regrantRes, err := st2.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID:         "portal-a05",
		IdempotencyKey:   "a05-regrant-user-use",
		TelegramUID:      userUID,
		Permission:       store.PermissionUse,
		Enabled:          true,
		ExpectedRevision: usrAfterReplay.Revision,
		Now:              now,
	})
	if err != nil || !regrantRes.Changed || regrantRes.Revision != 4 {
		t.Fatalf("re-grant user use failed: res=%+v err=%v", regrantRes, err)
	}
	usrRegranted, err := tgAuth2.ResolveSubject(ctx, dmActor(userUID), now)
	if err != nil || !usrRegranted.EffectiveUse || usrRegranted.FullIPGrantEnabled || usrRegranted.EffectiveFullIP {
		t.Fatalf("re-granting use must NOT auto-restore full_ip: %+v", usrRegranted)
	}
	if d := tgAuth2.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "topo"}, now); d.Allowed || d.ReasonCode != "full_ip_not_authorized" {
		t.Fatalf("full_ip must remain denied after re-granting use alone, got %+v", d)
	}
	// Active rule & prior task history are still intact!
	if r, err := tgAuth2.GetOwnedPrivateRule(ctx, dmActor(userUID), "UserPrivateSub", now); err != nil || r.Payload.Name != "UserPrivateSub" {
		t.Fatalf("own active private rule lost after revoke+re-grant: r=%+v err=%v", r, err)
	}
	if snap, err := st2.GetTaskSnapshot(ctx, usrSubj.OwnerID, admTask.Task.ID); err != nil || snap.ID != admTask.Task.ID {
		t.Fatalf("prior task history lost after revoke+re-grant: err=%v", err)
	}

	// Re-granting `use` to previously revoked rule owner MUST NOT auto-unquarantine their quarantined rule!
	if _, err := st2.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID:         "portal-a05",
		IdempotencyKey:   "a05-grant-revoked-owner-use",
		TelegramUID:      revokedOwnerUID,
		Permission:       store.PermissionUse,
		Enabled:          true,
		ExpectedRevision: revSubj.Revision,
		Now:              now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tgAuth2.GetOwnedPrivateRule(ctx, dmActor(revokedOwnerUID), "QuarantinedSub", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("re-granting use must NEVER auto-unquarantine private rule, got err=%v", err)
	}

	// 7. Storage fault / closed store MUST fail-closed on DecideFullIP and CheckTaskEligibility!
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	if d := tgAuth2.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "topo"}, now); d.Allowed || d.ReasonCode != "storage_error" {
		t.Fatalf("closed store must fail-closed on DecideFullIP, got %+v", d)
	}
	if d := tgAuth2.CheckTaskEligibility(ctx, dmActor(userUID), "east", "ping", now); d.Allowed || d.ReasonCode != "storage_error" {
		t.Fatalf("closed store must fail-closed on CheckTaskEligibility, got %+v", d)
	}
}

func TestM07R01NaturalExpiryRegrantNeverResurrectsFullIPAndPreservesInValidityRenewal(t *testing.T) {
	ctx := context.Background()
	_, _, keys := setupA05Keys(t)
	dbPath := filepath.Join(t.TempDir(), "private", "m07-r01.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.EnsureIdentityKeyMetadata(ctx, keys, store.DBPurposeTrialMigration); err != nil {
		t.Fatalf("EnsureIdentityKeyMetadata: %v", err)
	}

	tgAuth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
		AllowedBackends:       []string{"east"},
		AllowedModes:          []string{"ping"},
		MaxConcurrency:        1,
		MaxQueueDepth:         4,
		MaxNodesPerTask:       20,
		DailyNodeUnitLimit:    100,
		DailyWorkLimit:        200,
		AdminFullIPExempt:     false,
		AllowedFullIPCommands: []string{"topo"},
	})
	if err != nil {
		t.Fatalf("NewTelegramAuthorizer: %v", err)
	}

	const uid int64 = 9007199254742001
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	useExp1 := t0.Add(10 * time.Minute)
	fullIPExp := t0.Add(20 * time.Minute)

	// 1. Grant use (10m) and full_ip (20m).
	r1, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID: "portal-r01", IdempotencyKey: "m07-r01-1",
		TelegramUID: uid, Permission: store.PermissionUse, Enabled: true,
		ExpiresAt: &useExp1, ExpectedRevision: 0, Now: t0,
	})
	if err != nil || r1.Revision != 1 {
		t.Fatalf("grant use: res=%+v err=%v", r1, err)
	}
	r2, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID: "portal-r01", IdempotencyKey: "m07-r01-2",
		TelegramUID: uid, Permission: store.PermissionFullIP, Enabled: true,
		ExpiresAt: &fullIPExp, ExpectedRevision: 1, Now: t0,
	})
	if err != nil || r2.Revision != 2 {
		t.Fatalf("grant full_ip: res=%+v err=%v", r2, err)
	}

	// 2. Renew `use` BEFORE expiry (at t0+5m, extending use to t0+15m): preserves active full_ip & original full_ip expiry!
	useExpRenew := t0.Add(15 * time.Minute)
	r3, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID: "portal-r01", IdempotencyKey: "m07-r01-3",
		TelegramUID: uid, Permission: store.PermissionUse, Enabled: true,
		ExpiresAt: &useExpRenew, ExpectedRevision: 2, Now: t0.Add(5 * time.Minute),
	})
	if err != nil || r3.Revision != 3 || r3.ReasonCode != "renewed_use" {
		t.Fatalf("in-validity renewal: res=%+v err=%v", r3, err)
	}
	if d := tgAuth.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(uid), RawCommand: "topo"}, t0.Add(6*time.Minute)); !d.Allowed {
		t.Fatalf("full_ip should stay allowed after in-validity renewal, got %+v", d)
	}

	// 3. Let renewed `use` expire naturally at t0+15m (full_ip's row still has expires_at=t0+20m > t0+16m!).
	// With ZERO intermediate lookup, re-grant `use` at t0+16m -> MUST atomically clear stale full_ip!
	useExpRegrant := t0.Add(2 * time.Hour)
	r4, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID: "portal-r01", IdempotencyKey: "m07-r01-4",
		TelegramUID: uid, Permission: store.PermissionUse, Enabled: true,
		ExpiresAt: &useExpRegrant, ExpectedRevision: 3, Now: t0.Add(16 * time.Minute),
	})
	if err != nil || r4.Revision != 4 || r4.ReasonCode != "regranted_use_and_cleared_stale_full_ip" {
		t.Fatalf("re-grant after natural expiry: res=%+v err=%v", r4, err)
	}

	// Even at t0+17m (still BEFORE original fullIPExp=t0+20m!), full_ip MUST be disabled and denied!
	subj, err := tgAuth.ResolveSubject(ctx, dmActor(uid), t0.Add(17*time.Minute))
	if err != nil || !subj.EffectiveUse || subj.FullIPGrantEnabled || subj.EffectiveFullIP {
		t.Fatalf("stale full_ip must be disabled after use expiry re-grant: %+v err=%v", subj, err)
	}
	if d := tgAuth.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(uid), RawCommand: "topo"}, t0.Add(17*time.Minute)); d.Allowed || d.ReasonCode != "full_ip_not_authorized" {
		t.Fatalf("DecideFullIP must deny after natural-expiry re-grant, got %+v", d)
	}

	// Replaying old full_ip grant receipt (m07-r01-2) MUST return historical receipt without resurrecting full_ip!
	rReplay, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
		CallerID: "portal-r01", IdempotencyKey: "m07-r01-2",
		TelegramUID: uid, Permission: store.PermissionFullIP, Enabled: true,
		ExpiresAt: &fullIPExp, ExpectedRevision: 1, Now: t0.Add(17 * time.Minute),
	})
	if err != nil || !rReplay.Replayed || rReplay.Revision != 2 || rReplay.OperationID != r2.OperationID {
		t.Fatalf("old full_ip replay mismatch: res=%+v err=%v", rReplay, err)
	}
	if d := tgAuth.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(uid), RawCommand: "topo"}, t0.Add(17*time.Minute)); d.Allowed {
		t.Fatalf("old full_ip replay must NOT resurrect full_ip, got %+v", d)
	}
}

func TestM07LockWaitLiveReadSemantics(t *testing.T) {
	ctx := context.Background()
	_, _, keys := setupA05Keys(t)

	const userUID int64 = 9007199254745001
	const userUIDStr = "9007199254745001"
	const ruleName = "UserLockWaitRule"

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "private", "m07-lockwait.db")
	dummyCfg := filepath.Join(tmpDir, "src.yaml")

	// Seed user with active use grant and an active private rule via M06 trial migration batch.
	if _, err := store.ApplyTrialMigration(ctx, dbPath, dummyCfg, keys, store.TrialMigrationBatch{
		PlanID:        "mp1_m07_lockwait_seed_001",
		PolicyVersion: "m06-v2",
		SourceSHA256:  "seed-sha",
		CountsJSON:    `{"identities":1,"private_rules":1}`,
		BuildReceipt: func(runID string, appliedAt time.Time, auditOps int) (string, error) {
			b, err := json.Marshal(map[string]any{"run_id": runID, "audit_ops": auditOps})
			return string(b), err
		},
		Identities: []store.TrialIdentityInput{{
			Key:         "u1",
			Kind:        store.IdentityKindTelegramUID,
			LookupValue: userUIDStr,
			Profile:     store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: userUIDStr},
			Source:      "koipy_yaml",
			Grants: []store.TrialGrantInput{{
				Permission: store.PermissionUse,
				Enabled:    true,
				Source:     "koipy_yaml:user",
				ReasonCode: "seed_use",
			}},
		}},
		PrivateRules: []store.TrialPrivateRuleInput{{
			OwnerKey:  "u1",
			ExactName: ruleName,
			Status:    store.PrivateRuleStatusActive,
			Payload: store.PrivateRulePayload{
				PayloadVersion: store.TrialPayloadFormatVersion,
				Name:           ruleName,
				URL:            "https://sub.example.invalid/lockwait-user",
				SourceIndex:    0,
			},
		}},
	}); err != nil {
		t.Fatalf("ApplyTrialMigration seed: %v", err)
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	tgAuth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
		AllowedBackends:       []string{"east"},
		AllowedModes:          []string{"ping"},
		MaxConcurrency:        1,
		MaxQueueDepth:         4,
		MaxNodesPerTask:       20,
		DailyNodeUnitLimit:    100,
		DailyWorkLimit:        200,
		AdminFullIPExempt:     false,
		AllowedFullIPCommands: []string{"topo"},
	})
	if err != nil {
		t.Fatalf("NewTelegramAuthorizer: %v", err)
	}

	holdDBConn := func(t *testing.T, blockerUID int64, idemKey string) func() {
		t.Helper()
		locked := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
				CallerID:         "m07-lock-blocker",
				IdempotencyKey:   idemKey,
				TelegramUID:      blockerUID,
				Permission:       store.PermissionUse,
				Enabled:          true,
				ExpectedRevision: 0,
				CommitHook: func(tx *sql.Tx) error {
					close(locked)
					<-release
					return tx.Commit()
				},
			})
			done <- err
		}()
		<-locked
		return func() {
			close(release)
			if err := <-done; err != nil {
				t.Fatalf("blocker tx failed: %v", err)
			}
		}
	}

	type fiveReadResults struct {
		fullIPDec access.FullIPDecision
		subj      access.ResolvedTelegramSubject
		subjErr   error
		eligDec   access.TaskEligibilityDecision
		rule      *store.OwnedPrivateRule
		ruleErr   error
		rules     []store.OwnedPrivateRule
		rulesErr  error
	}

	// launchAllFiveLiveStarts runs all 5 M07 read methods concurrently with zero `now` (live clock)
	// and waits until every goroutine has started and entered the DB queue wait.
	launchAllFiveLive := func() (started <-chan struct{}, done <-chan fiveReadResults) {
		stCh := make(chan struct{})
		resCh := make(chan fiveReadResults, 1)
		go func() {
			var res fiveReadResults
			var startWG, endWG sync.WaitGroup
			startWG.Add(5)
			endWG.Add(5)

			go func() {
				defer endWG.Done()
				startWG.Done()
				res.fullIPDec = tgAuth.DecideFullIP(ctx, access.FullIPRequest{
					Actor:      dmActor(userUID),
					RawCommand: "/topo",
				}, time.Time{})
			}()
			go func() {
				defer endWG.Done()
				startWG.Done()
				res.subj, res.subjErr = tgAuth.ResolveSubject(ctx, dmActor(userUID), time.Time{})
			}()
			go func() {
				defer endWG.Done()
				startWG.Done()
				res.eligDec = tgAuth.CheckTaskEligibility(ctx, dmActor(userUID), "east", "ping", time.Time{})
			}()
			go func() {
				defer endWG.Done()
				startWG.Done()
				res.rule, res.ruleErr = tgAuth.GetOwnedPrivateRule(ctx, dmActor(userUID), ruleName, time.Time{})
			}()
			go func() {
				defer endWG.Done()
				startWG.Done()
				res.rules, res.rulesErr = tgAuth.ListOwnedPrivateRules(ctx, dmActor(userUID), time.Time{})
			}()

			startWG.Wait()
			close(stCh)
			endWG.Wait()
			resCh <- res
		}()
		return stCh, resCh
	}

	rev := int64(1)

	// Scenario 1: `use` expires while all 5 live M07 reads are queued waiting on DB (`full_ip` is permanent).
	// Every FIRST call MUST observe post-wait expiry without needing a second query.
	t.Run("use_expires_during_db_wait_first_call_denies", func(t *testing.T) {
		useExp := time.Now().UTC().Add(650 * time.Millisecond).Truncate(time.Millisecond)
		r1, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "m07-lw-1-use",
			TelegramUID: userUID, Permission: store.PermissionUse, Enabled: true,
			ExpiresAt: &useExp, ExpectedRevision: rev,
		})
		if err != nil {
			t.Fatalf("set short use: %v", err)
		}
		rev = r1.Revision
		r2, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "m07-lw-1-ip",
			TelegramUID: userUID, Permission: store.PermissionFullIP, Enabled: true,
			ExpectedRevision: rev,
		})
		if err != nil {
			t.Fatalf("set permanent full_ip: %v", err)
		}
		rev = r2.Revision

		release := holdDBConn(t, 9007199254745091, "m07-lw-1-blocker")
		startedCh, resCh := launchAllFiveLive()
		<-startedCh
		time.Sleep(60 * time.Millisecond)
		if !time.Now().UTC().Before(useExp) {
			release()
			t.Fatalf("reads did not queue strictly before useExp")
		}
		// Keep DB connection blocked until strictly AFTER useExp (+180ms), then release!
		time.Sleep(time.Until(useExp) + 180*time.Millisecond)
		release()

		res := <-resCh
		if res.fullIPDec.Allowed || res.fullIPDec.ReasonCode != "use_expired" {
			t.Fatalf("first DecideFullIP must deny with use_expired after DB wait, got %+v", res.fullIPDec)
		}
		if res.subjErr != nil || res.subj.EffectiveUse || res.subj.EffectiveFullIP || res.subj.Principal != nil {
			t.Fatalf("first ResolveSubject must report expired use/full_ip, got subj=%+v err=%v", res.subj, res.subjErr)
		}
		if res.eligDec.Allowed || res.eligDec.ReasonCode != "use_expired" {
			t.Fatalf("first CheckTaskEligibility must deny with use_expired, got %+v", res.eligDec)
		}
		if !errors.Is(res.ruleErr, access.ErrForbidden) {
			t.Fatalf("first GetOwnedPrivateRule must return ErrForbidden, got rule=%+v err=%v", res.rule, res.ruleErr)
		}
		if !errors.Is(res.rulesErr, access.ErrForbidden) {
			t.Fatalf("first ListOwnedPrivateRules must return ErrForbidden, got rules=%+v err=%v", res.rules, res.rulesErr)
		}

		// Explicit fixed time BEFORE useExp MUST still preserve deterministic test semantics!
		fixedBefore := useExp.Add(-100 * time.Millisecond)
		if dec := tgAuth.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "/topo"}, fixedBefore); !dec.Allowed || dec.ReasonCode != "allowed_by_full_ip_grant" {
			t.Fatalf("explicit fixed time before expiry should still allow, got %+v", dec)
		}
		if r, err := tgAuth.GetOwnedPrivateRule(ctx, dmActor(userUID), ruleName, fixedBefore); err != nil || r.Payload.Name != ruleName {
			t.Fatalf("explicit fixed time GetOwnedPrivateRule should still allow, got r=%+v err=%v", r, err)
		}
	})

	// Scenario 2: `full_ip` expires while live M07 reads are queued waiting on DB (`use` remains permanent).
	// First DecideFullIP / ResolveSubject MUST deny full_ip while general use & private rules remain allowed.
	t.Run("full_ip_expires_during_db_wait_first_call_denies", func(t *testing.T) {
		r1, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "m07-lw-2-use",
			TelegramUID: userUID, Permission: store.PermissionUse, Enabled: true,
			ExpectedRevision: rev,
		})
		if err != nil {
			t.Fatalf("restore permanent use: %v", err)
		}
		rev = r1.Revision

		fullIPExp := time.Now().UTC().Add(650 * time.Millisecond).Truncate(time.Millisecond)
		r2, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "m07-lw-2-ip",
			TelegramUID: userUID, Permission: store.PermissionFullIP, Enabled: true,
			ExpiresAt: &fullIPExp, ExpectedRevision: rev,
		})
		if err != nil {
			t.Fatalf("set short full_ip: %v", err)
		}
		rev = r2.Revision

		release := holdDBConn(t, 9007199254745092, "m07-lw-2-blocker")
		startedCh, resCh := launchAllFiveLive()
		<-startedCh
		time.Sleep(60 * time.Millisecond)
		if !time.Now().UTC().Before(fullIPExp) {
			release()
			t.Fatalf("reads did not queue strictly before fullIPExp")
		}
		time.Sleep(time.Until(fullIPExp) + 180*time.Millisecond)
		release()

		res := <-resCh
		if res.fullIPDec.Allowed || res.fullIPDec.ReasonCode != "full_ip_expired" {
			t.Fatalf("first DecideFullIP must deny with full_ip_expired after DB wait, got %+v", res.fullIPDec)
		}
		if res.subjErr != nil || !res.subj.EffectiveUse || !res.subj.FullIPGrantEnabled || res.subj.EffectiveFullIP {
			t.Fatalf("first ResolveSubject must report use=true full_ip=false, got subj=%+v err=%v", res.subj, res.subjErr)
		}
		if !res.eligDec.Allowed || res.eligDec.ReasonCode != "allowed" {
			t.Fatalf("first CheckTaskEligibility must stay allowed when only full_ip expired, got %+v", res.eligDec)
		}
		if res.ruleErr != nil || res.rule == nil || res.rule.Payload.Name != ruleName {
			t.Fatalf("first GetOwnedPrivateRule must stay allowed when only full_ip expired, got rule=%+v err=%v", res.rule, res.ruleErr)
		}
		if res.rulesErr != nil || len(res.rules) != 1 {
			t.Fatalf("first ListOwnedPrivateRules must stay allowed when only full_ip expired, got rules=%+v err=%v", res.rules, res.rulesErr)
		}

		// Explicit fixed time before fullIPExp preserves deterministic fixed-clock semantics.
		if dec := tgAuth.DecideFullIP(ctx, access.FullIPRequest{Actor: dmActor(userUID), RawCommand: "/topo"}, fullIPExp.Add(-100*time.Millisecond)); !dec.Allowed || dec.ReasonCode != "allowed_by_full_ip_grant" {
			t.Fatalf("explicit fixed time before fullIPExp should allow, got %+v", dec)
		}
	})

	// Scenario 3: Live M07 reads wait behind DB lock and complete strictly WITHIN validity -> all 5 allow on first call.
	t.Run("within_validity_after_db_wait_first_call_allows", func(t *testing.T) {
		useExp := time.Now().UTC().Add(10 * time.Second).Truncate(time.Millisecond)
		fullIPExp := time.Now().UTC().Add(8 * time.Second).Truncate(time.Millisecond)
		r1, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "m07-lw-3-use",
			TelegramUID: userUID, Permission: store.PermissionUse, Enabled: true,
			ExpiresAt: &useExp, ExpectedRevision: rev,
		})
		if err != nil {
			t.Fatalf("set valid use: %v", err)
		}
		rev = r1.Revision
		r2, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "m07-lw-3-ip",
			TelegramUID: userUID, Permission: store.PermissionFullIP, Enabled: true,
			ExpiresAt: &fullIPExp, ExpectedRevision: rev,
		})
		if err != nil {
			t.Fatalf("set valid full_ip: %v", err)
		}
		rev = r2.Revision

		release := holdDBConn(t, 9007199254745093, "m07-lw-3-blocker")
		startedCh, resCh := launchAllFiveLive()
		<-startedCh
		time.Sleep(120 * time.Millisecond)
		release()

		res := <-resCh
		if !res.fullIPDec.Allowed || res.fullIPDec.ReasonCode != "allowed_by_full_ip_grant" {
			t.Fatalf("first DecideFullIP within validity must allow, got %+v", res.fullIPDec)
		}
		if res.subjErr != nil || !res.subj.EffectiveUse || !res.subj.EffectiveFullIP || res.subj.Principal == nil {
			t.Fatalf("first ResolveSubject within validity must allow, got subj=%+v err=%v", res.subj, res.subjErr)
		}
		if !res.eligDec.Allowed || res.eligDec.ReasonCode != "allowed" {
			t.Fatalf("first CheckTaskEligibility within validity must allow, got %+v", res.eligDec)
		}
		if res.ruleErr != nil || res.rule == nil || res.rule.Payload.Name != ruleName {
			t.Fatalf("first GetOwnedPrivateRule within validity must succeed, got rule=%+v err=%v", res.rule, res.ruleErr)
		}
		if res.rulesErr != nil || len(res.rules) != 1 || res.rules[0].Payload.Name != ruleName {
			t.Fatalf("first ListOwnedPrivateRules within validity must succeed, got rules=%+v err=%v", res.rules, res.rulesErr)
		}
	})
}
