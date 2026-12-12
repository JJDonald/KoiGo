package access

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/store"
)

var (
	ErrInvalidTelegramID    = errors.New("access: invalid telegram numeric id")
	ErrInvalidTelegramActor = errors.New("access: unverified, anonymous, or non-personal telegram actor")
)

// TelegramActorKind distinguishes verified personal Telegram users from groups and anonymous actors.
type TelegramActorKind string

const (
	TelegramActorPersonal  TelegramActorKind = "personal"
	TelegramActorGroup     TelegramActorKind = "group"
	TelegramActorAnonymous TelegramActorKind = "anonymous"
)

// TelegramChatType classifies the Telegram chat context delivered by a trusted adapter.
type TelegramChatType string

const (
	ChatPrivate    TelegramChatType = "private"
	ChatGroup      TelegramChatType = "group"
	ChatSupergroup TelegramChatType = "supergroup"
	ChatChannel    TelegramChatType = "channel"
)

// VerifiedTelegramIdentity represents an identity already authenticated by a trusted in-process
// Telegram adapter. It MUST NEVER be constructed from unverified HTTP headers (e.g. X-Telegram-UID).
type VerifiedTelegramIdentity struct {
	Kind             TelegramActorKind
	UserID           int64 // strictly > 0 for personal users
	ChatID           int64 // > 0 (== UserID) for private DM; < 0 for groups/supergroups/channels
	ChatType         TelegramChatType
	IsAnonymousAdmin bool
	IsBot            bool
	IsChannelPost    bool
}

// IsVerifiedPersonal reports whether v represents a concrete, non-anonymous personal Telegram account.
func (v VerifiedTelegramIdentity) IsVerifiedPersonal() bool {
	return v.Kind == TelegramActorPersonal && v.UserID > 0 && !v.IsAnonymousAdmin && !v.IsBot && !v.IsChannelPost
}

// IsPrivateDM reports whether v is a verified personal user speaking in their own 1:1 private chat.
func (v VerifiedTelegramIdentity) IsPrivateDM() bool {
	return v.IsVerifiedPersonal() && v.ChatType == ChatPrivate && v.ChatID > 0 && v.ChatID == v.UserID
}

// ParseTelegramUID strictly parses a lossless positive signed 64-bit decimal Telegram personal UID.
func ParseTelegramUID(raw string) (int64, error) {
	if len(raw) == 0 || len(raw) > 19 {
		return 0, ErrInvalidTelegramID
	}
	if raw[0] < '1' || raw[0] > '9' {
		return 0, ErrInvalidTelegramID
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, ErrInvalidTelegramID
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, ErrInvalidTelegramID
	}
	return v, nil
}

// ParseTelegramGroupChatID strictly parses a lossless negative signed 64-bit decimal Telegram group chat ID.
func ParseTelegramGroupChatID(raw string) (int64, error) {
	if len(raw) < 2 || len(raw) > 20 || raw[0] != '-' {
		return 0, ErrInvalidTelegramID
	}
	if raw[1] < '1' || raw[1] > '9' {
		return 0, ErrInvalidTelegramID
	}
	for i := 2; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, ErrInvalidTelegramID
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v >= 0 {
		return 0, ErrInvalidTelegramID
	}
	return v, nil
}

// FormatTelegramID renders a signed 64-bit Telegram ID losslessly as a decimal string.
func FormatTelegramID(id int64) string {
	return strconv.FormatInt(id, 10)
}

// TelegramPolicy defines the explicit admin-configured execution bounds and full-IP policy for
// Telegram subjects. Unconfigured backends, modes, quotas, and exemptions default to DENY (never widened).
type TelegramPolicy struct {
	AllowedBackends            []string
	AllowedModes               []string // "ping" and/or "speed"; empty denies task execution
	MaxConcurrency             int
	MaxQueueDepth              int
	MaxNodesPerTask            int
	DailyNodeUnitLimit         int
	DailyWorkLimit             int
	MaxDownloadDurationS       int64
	MaxDownloadThreads         uint
	AdminFullIPExempt          bool     // default false; must be explicitly opted in
	AllowedFullIPCommands      []string // explicit allowlist of raw commands (e.g. "topo", "analyze")
	AllowSubscriptionImport    bool     // default false; explicit opt-in for controlled HTTPS subscription import (M10)
	AllowedSubscriptionSources []string // optional principal-level HTTPS host/prefix allowlist (M10)
	AllowedSubStoreResources   []string // explicit allowlist of admin-approved Sub-Store resource aliases (M10)
}

// ResolvedTelegramSubject is the live, non-cached resolution of a verified Telegram actor.
type ResolvedTelegramSubject struct {
	Exists               bool
	IdentityKind         string // store.IdentityKindTelegramUID or store.IdentityKindTelegramGroup
	IdentityID           string // stable opaque internal ID ("id_...")
	OwnerID              string // stable isolated namespace ("tg:id_..."), never collides with Bearer principals
	Revision             int64
	IsAdmin              bool
	UseGrantEnabled      bool
	EffectiveUse         bool
	UseExpiresAt         *time.Time
	FullIPGrantEnabled   bool
	EffectiveFullIP      bool
	FullIPExpiresAt      *time.Time
	CanInviteGroup       bool
	ExecutionPolicyReady bool
	Principal            *Principal // non-nil only when personal + EffectiveUse + explicit execution policy
}

// TaskEligibilityDecision is the fail-closed live decision for pre-submit/claim/read/send checks.
type TaskEligibilityDecision struct {
	Allowed    bool
	ReasonCode string
	IdentityID string
	OwnerID    string
	Revision   int64
	Principal  *Principal
}

// InviteGroupDecision is the live decision for group-level invite initiation eligibility.
type InviteGroupDecision struct {
	Allowed    bool
	ReasonCode string
	IdentityID string
	Revision   int64
}

// FullIPRequest carries the verified context for an independent full-IP authorization check.
type FullIPRequest struct {
	Actor              VerifiedTelegramIdentity
	RawCommand         string
	IsInviteCallback   bool
	IsRetestWithoutSrc bool
	IsNormalTopology   bool
}

// FullIPDecision returns ONLY allow/deny, sanitized reason code, opaque internal ID, and policy revision.
// It never logs or prints real IPs or raw Telegram UIDs.
type FullIPDecision struct {
	Allowed        bool
	ReasonCode     string
	IdentityID     string
	PolicyRevision int64
}

// TelegramAuthorizer performs strictly live (uncached) Telegram identity resolution,
// owner-isolated private rule access, and independent full-IP authorization decisions (M07).
type TelegramAuthorizer struct {
	store              *store.Store
	keys               *store.CryptoKeyRing
	allowedBackends    map[string]struct{}
	allowedModes       map[string]struct{}
	allowedFullIPCmds  map[string]struct{}
	allowedSubSources  []string
	allowedSubStoreRes map[string]struct{}
	policy             TelegramPolicy
	execPolicyReady    bool
	policyFingerprint  string
}

// NewTelegramAuthorizer constructs an in-process Telegram authorization engine bound to an
// isolated SQLite store and crypto keyring without caching authorization state in memory.
func NewTelegramAuthorizer(st *store.Store, keys *store.CryptoKeyRing, policy TelegramPolicy) (*TelegramAuthorizer, error) {
	if st == nil {
		return nil, errors.New("access: store is required for TelegramAuthorizer")
	}
	if keys == nil {
		return nil, errors.New("access: crypto keyring is required for TelegramAuthorizer")
	}

	backends := make(map[string]struct{}, len(policy.AllowedBackends))
	for _, b := range policy.AllowedBackends {
		if b = strings.TrimSpace(b); b != "" {
			backends[b] = struct{}{}
		}
	}

	modes := make(map[string]struct{}, len(policy.AllowedModes))
	for _, m := range policy.AllowedModes {
		m = strings.ToLower(strings.TrimSpace(m))
		if m == "" {
			continue
		}
		if m != "ping" && m != "speed" {
			return nil, fmt.Errorf("access: unsupported telegram policy mode %q", m)
		}
		modes[m] = struct{}{}
	}

	fullIPCmds := make(map[string]struct{}, len(policy.AllowedFullIPCommands))
	for _, c := range policy.AllowedFullIPCommands {
		c = normalizeRawCommand(c)
		if c != "" {
			fullIPCmds[c] = struct{}{}
		}
	}

	subSources := make([]string, 0, len(policy.AllowedSubscriptionSources))
	for _, s := range policy.AllowedSubscriptionSources {
		if s = strings.TrimSpace(s); s != "" {
			subSources = append(subSources, s)
		}
	}

	subStoreRes := make(map[string]struct{}, len(policy.AllowedSubStoreResources))
	for _, r := range policy.AllowedSubStoreResources {
		if r = strings.TrimSpace(r); r != "" {
			subStoreRes[r] = struct{}{}
		}
	}

	// Explicit execution policy requires non-empty backends, non-empty modes, and bounded concurrency/queue/quota.
	ready := len(backends) > 0 &&
		len(modes) > 0 &&
		policy.MaxConcurrency > 0 &&
		policy.MaxQueueDepth > 0 &&
		policy.MaxNodesPerTask > 0 &&
		policy.DailyNodeUnitLimit > 0
	if _, hasSpeed := modes["speed"]; hasSpeed {
		if policy.DailyWorkLimit <= 0 || policy.MaxDownloadDurationS <= 0 || policy.MaxDownloadThreads == 0 {
			ready = false
		}
	}

	fp := computeTelegramPolicyFingerprint(backends, modes, fullIPCmds, subSources, subStoreRes, policy, ready)

	return &TelegramAuthorizer{
		store:              st,
		keys:               keys,
		allowedBackends:    backends,
		allowedModes:       modes,
		allowedFullIPCmds:  fullIPCmds,
		allowedSubSources:  subSources,
		allowedSubStoreRes: subStoreRes,
		policy:             policy,
		execPolicyReady:    ready,
		policyFingerprint:  fp,
	}, nil
}

// PolicyFingerprint returns a deterministic, non-secret SHA-256 hex digest of the active
// TelegramPolicy so plans compiled under an older policy instance cannot silently bypass
// tightened backend, mode, or limit policies at Admit time (R01).
func (a *TelegramAuthorizer) PolicyFingerprint() string {
	if a == nil {
		return ""
	}
	return a.policyFingerprint
}

func computeTelegramPolicyFingerprint(
	backends map[string]struct{},
	modes map[string]struct{},
	fullIPCmds map[string]struct{},
	subSources []string,
	subStoreRes map[string]struct{},
	policy TelegramPolicy,
	ready bool,
) string {
	sortedKeys := func(m map[string]struct{}) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	sources := append([]string(nil), subSources...)
	sort.Strings(sources)

	payload := struct {
		Backends          []string `json:"backends"`
		Modes             []string `json:"modes"`
		MaxConcurrency    int      `json:"max_concurrency"`
		MaxQueueDepth     int      `json:"max_queue_depth"`
		MaxNodesPerTask   int      `json:"max_nodes_per_task"`
		DailyNodeLimit    int      `json:"daily_node_limit"`
		DailyWorkLimit    int      `json:"daily_work_limit"`
		MaxDownloadDurS   int64    `json:"max_download_dur_s"`
		MaxDownloadThr    uint     `json:"max_download_thr"`
		AdminFullIPExempt bool     `json:"admin_full_ip_exempt"`
		FullIPCmds        []string `json:"full_ip_cmds"`
		AllowSubImport    bool     `json:"allow_sub_import"`
		SubSources        []string `json:"sub_sources"`
		SubStoreRes       []string `json:"substore_res"`
		ExecReady         bool     `json:"exec_ready"`
	}{
		Backends:          sortedKeys(backends),
		Modes:             sortedKeys(modes),
		MaxConcurrency:    policy.MaxConcurrency,
		MaxQueueDepth:     policy.MaxQueueDepth,
		MaxNodesPerTask:   policy.MaxNodesPerTask,
		DailyNodeLimit:    policy.DailyNodeUnitLimit,
		DailyWorkLimit:    policy.DailyWorkLimit,
		MaxDownloadDurS:   policy.MaxDownloadDurationS,
		MaxDownloadThr:    policy.MaxDownloadThreads,
		AdminFullIPExempt: policy.AdminFullIPExempt,
		FullIPCmds:        sortedKeys(fullIPCmds),
		AllowSubImport:    policy.AllowSubscriptionImport,
		SubSources:        sources,
		SubStoreRes:       sortedKeys(subStoreRes),
		ExecReady:         ready,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func normalizeEvalTime(now time.Time) time.Time {
	if now.IsZero() {
		return time.Time{}
	}
	return now.UTC()
}

func (a *TelegramAuthorizer) buildPrincipal(st store.TelegramGrantState) *Principal {
	if !st.EffectiveUse || !a.execPolicyReady {
		return nil
	}
	role := "user"
	if st.Admin.Effective {
		role = "admin"
	}
	return &Principal{
		ID:                         st.OwnerNamespaceID,
		Name:                       st.IdentityID, // opaque internal ID, never raw UID or username
		Role:                       role,
		AllowedBackends:            cloneStringSet(a.allowedBackends),
		AllowedModes:               cloneStringSet(a.allowedModes),
		MaxConcurrency:             a.policy.MaxConcurrency,
		MaxQueueDepth:              a.policy.MaxQueueDepth,
		MaxNodesPerTask:            a.policy.MaxNodesPerTask,
		DailyNodeUnitLimit:         a.policy.DailyNodeUnitLimit,
		DailyWorkLimit:             a.policy.DailyWorkLimit,
		MaxDownloadDurationS:       a.policy.MaxDownloadDurationS,
		MaxDownloadThreads:         a.policy.MaxDownloadThreads,
		AllowSubscriptionImport:    a.policy.AllowSubscriptionImport,
		AllowedSubscriptionSources: append([]string(nil), a.allowedSubSources...),
		AllowedSubStoreResources:   cloneStringSet(a.allowedSubStoreRes),
	}
}

// ResolveSubject reads live subject state from SQLite at `now` (UTC).
// When `now` is zero, it is passed through as zero so the store captures the real UTC time
// inside the SQLite read transaction AFTER reading grant rows (preventing pre-wait clock skew).
// Personal actors and group actors are strictly separated; groups can never masquerade as personal users.
func (a *TelegramAuthorizer) ResolveSubject(ctx context.Context, actor VerifiedTelegramIdentity, now time.Time) (ResolvedTelegramSubject, error) {
	evalTime := normalizeEvalTime(now)

	if actor.Kind == TelegramActorGroup {
		if actor.ChatID >= 0 || actor.IsAnonymousAdmin || actor.IsBot {
			return ResolvedTelegramSubject{}, ErrInvalidTelegramActor
		}
		gs, err := a.store.LookupGroupGrantState(ctx, a.keys, actor.ChatID, evalTime)
		if err != nil {
			return ResolvedTelegramSubject{}, err
		}
		return ResolvedTelegramSubject{
			Exists:         gs.Exists,
			IdentityKind:   store.IdentityKindTelegramGroup,
			IdentityID:     gs.IdentityID,
			OwnerID:        gs.OwnerNamespaceID,
			Revision:       gs.Revision,
			CanInviteGroup: gs.InviteGroup.Effective,
		}, nil
	}

	if !actor.IsVerifiedPersonal() {
		return ResolvedTelegramSubject{}, ErrInvalidTelegramActor
	}

	st, err := a.store.LookupTelegramGrantState(ctx, a.keys, actor.UserID, evalTime)
	if err != nil {
		return ResolvedTelegramSubject{}, err
	}
	if !st.Exists {
		return ResolvedTelegramSubject{
			Exists:       false,
			IdentityKind: store.IdentityKindTelegramUID,
			Revision:     0,
		}, nil
	}

	res := ResolvedTelegramSubject{
		Exists:               true,
		IdentityKind:         store.IdentityKindTelegramUID,
		IdentityID:           st.IdentityID,
		OwnerID:              st.OwnerNamespaceID,
		Revision:             st.Revision,
		IsAdmin:              st.Admin.Effective,
		UseGrantEnabled:      st.Use.Enabled,
		EffectiveUse:         st.EffectiveUse,
		UseExpiresAt:         st.Use.ExpiresAt,
		FullIPGrantEnabled:   st.FullIP.Enabled,
		EffectiveFullIP:      st.EffectiveFullIP,
		FullIPExpiresAt:      st.FullIP.ExpiresAt,
		ExecutionPolicyReady: a.execPolicyReady,
		Principal:            a.buildPrincipal(st),
	}
	return res, nil
}

// CheckInviteGroup evaluates live invite-group eligibility for a negative Telegram group chat ID.
// Invite group authorization NEVER grants general task use, admin, or full IP rights.
func (a *TelegramAuthorizer) CheckInviteGroup(ctx context.Context, chatID int64, now time.Time) InviteGroupDecision {
	if chatID >= 0 {
		return InviteGroupDecision{Allowed: false, ReasonCode: "invalid_group_chat_id"}
	}
	gs, err := a.store.LookupGroupGrantState(ctx, a.keys, chatID, normalizeEvalTime(now))
	if err != nil {
		return InviteGroupDecision{Allowed: false, ReasonCode: "storage_error"}
	}
	if !gs.Exists || !gs.InviteGroup.Effective {
		if gs.InviteGroup.Enabled && gs.InviteGroup.ExpiresAt != nil {
			return InviteGroupDecision{Allowed: false, ReasonCode: "invite_group_expired", IdentityID: gs.IdentityID, Revision: gs.Revision}
		}
		return InviteGroupDecision{Allowed: false, ReasonCode: "invite_group_not_authorized", IdentityID: gs.IdentityID, Revision: gs.Revision}
	}
	return InviteGroupDecision{
		Allowed:    true,
		ReasonCode: "allowed_invite_group",
		IdentityID: gs.IdentityID,
		Revision:   gs.Revision,
	}
}

// CheckTaskEligibility performs a live (uncached) authorization check suitable for re-verification
// before submit, claim, read, and send. Never widens unconfigured backends, modes, or quotas.
// When `now` is zero, the store captures live UTC time inside the read transaction after reading grants.
func (a *TelegramAuthorizer) CheckTaskEligibility(ctx context.Context, actor VerifiedTelegramIdentity, backendID, mode string, now time.Time) TaskEligibilityDecision {
	if !actor.IsVerifiedPersonal() {
		return TaskEligibilityDecision{Allowed: false, ReasonCode: "non_personal_or_anonymous_actor"}
	}
	st, err := a.store.LookupTelegramGrantState(ctx, a.keys, actor.UserID, normalizeEvalTime(now))
	if err != nil {
		return TaskEligibilityDecision{Allowed: false, ReasonCode: "storage_error"}
	}
	if !st.Exists {
		return TaskEligibilityDecision{Allowed: false, ReasonCode: "identity_not_found"}
	}
	if !st.EffectiveUse {
		if st.Use.Enabled && st.Use.ExpiresAt != nil {
			return TaskEligibilityDecision{
				Allowed:    false,
				ReasonCode: "use_expired",
				IdentityID: st.IdentityID,
				OwnerID:    st.OwnerNamespaceID,
				Revision:   st.Revision,
			}
		}
		return TaskEligibilityDecision{
			Allowed:    false,
			ReasonCode: "use_not_authorized",
			IdentityID: st.IdentityID,
			OwnerID:    st.OwnerNamespaceID,
			Revision:   st.Revision,
		}
	}
	if !a.execPolicyReady {
		return TaskEligibilityDecision{
			Allowed:    false,
			ReasonCode: "execution_policy_unconfigured",
			IdentityID: st.IdentityID,
			OwnerID:    st.OwnerNamespaceID,
			Revision:   st.Revision,
		}
	}
	if backendID != "" {
		if _, ok := a.allowedBackends[backendID]; !ok {
			return TaskEligibilityDecision{
				Allowed:    false,
				ReasonCode: "backend_not_allowed",
				IdentityID: st.IdentityID,
				OwnerID:    st.OwnerNamespaceID,
				Revision:   st.Revision,
			}
		}
	}
	if mode != "" {
		if _, ok := a.allowedModes[strings.ToLower(strings.TrimSpace(mode))]; !ok {
			return TaskEligibilityDecision{
				Allowed:    false,
				ReasonCode: "mode_not_allowed",
				IdentityID: st.IdentityID,
				OwnerID:    st.OwnerNamespaceID,
				Revision:   st.Revision,
			}
		}
	}
	principal := a.buildPrincipal(st)
	if principal == nil {
		return TaskEligibilityDecision{Allowed: false, ReasonCode: "storage_error"}
	}
	return TaskEligibilityDecision{
		Allowed:    true,
		ReasonCode: "allowed",
		IdentityID: st.IdentityID,
		OwnerID:    st.OwnerNamespaceID,
		Revision:   st.Revision,
		Principal:  principal,
	}
}

// GetOwnedPrivateRule decrypts an active private rule strictly for its verified, currently-authorized owner.
// Cross-user rules and quarantined/disabled rules are treated as invisible (store.ErrNotFound).
// Revoked/expired users receive ErrForbidden while their persisted rules remain intact in SQLite.
// When `now` is zero, the store captures live UTC time inside the read transaction after reading grants.
func (a *TelegramAuthorizer) GetOwnedPrivateRule(ctx context.Context, actor VerifiedTelegramIdentity, exactRuleName string, now time.Time) (*store.OwnedPrivateRule, error) {
	if !actor.IsVerifiedPersonal() {
		return nil, ErrInvalidTelegramActor
	}
	st, err := a.store.LookupTelegramGrantState(ctx, a.keys, actor.UserID, normalizeEvalTime(now))
	if err != nil {
		return nil, err
	}
	if !st.Exists || !st.EffectiveUse {
		return nil, ErrForbidden
	}
	rec, payload, err := a.store.GetPrivateRuleByOwnerAndExactName(ctx, a.keys, st.IdentityID, exactRuleName, false)
	if err != nil {
		return nil, err
	}
	return &store.OwnedPrivateRule{
		ID:               rec.ID,
		OwnerIdentityID:  rec.OwnerIdentityID,
		Status:           rec.Status,
		QuarantineReason: rec.QuarantineReason,
		Payload:          *payload,
	}, nil
}

// ListOwnedPrivateRules decrypts ONLY status='active' private rules owned by the verified,
// currently-authorized personal actor. Admins have no bulk cross-user plaintext read access.
// When `now` is zero, the store captures live UTC time inside the read transaction after reading grants.
func (a *TelegramAuthorizer) ListOwnedPrivateRules(ctx context.Context, actor VerifiedTelegramIdentity, now time.Time) ([]store.OwnedPrivateRule, error) {
	if !actor.IsVerifiedPersonal() {
		return nil, ErrInvalidTelegramActor
	}
	st, err := a.store.LookupTelegramGrantState(ctx, a.keys, actor.UserID, normalizeEvalTime(now))
	if err != nil {
		return nil, err
	}
	if !st.Exists || !st.EffectiveUse {
		return nil, ErrForbidden
	}
	return a.store.ListActivePrivateRulesByOwner(ctx, a.keys, st.IdentityID)
}

// DecideFullIP evaluates the independent, fail-closed full-IP authorization policy live against SQLite.
// Requirements:
//   - verified personal actor (not group/anonymous/bot/channel)
//   - personal 1:1 private DM (ChatType==ChatPrivate && ChatID==UserID>0)
//   - NOT normal redacted topology, NOT invite callback back to group, NOT retest without clear origin
//   - raw command explicitly allowlisted in policy.AllowedFullIPCommands
//   - active general `use` eligibility at `now` UTC (`now >= expires_at` => expired; zero `now` evaluated inside tx)
//   - EITHER active independent `full_ip` grant at `now` UTC OR explicit `policy.AdminFullIPExempt && active admin`
//   - fail-closed on storage error or unknown state
func (a *TelegramAuthorizer) DecideFullIP(ctx context.Context, req FullIPRequest, now time.Time) FullIPDecision {
	if a == nil || a.store == nil || a.keys == nil {
		return FullIPDecision{Allowed: false, ReasonCode: "storage_unavailable"}
	}
	if !req.Actor.IsVerifiedPersonal() {
		return FullIPDecision{Allowed: false, ReasonCode: "non_personal_or_anonymous_actor"}
	}
	if !req.Actor.IsPrivateDM() {
		return FullIPDecision{Allowed: false, ReasonCode: "not_private_dm"}
	}
	if req.IsNormalTopology {
		return FullIPDecision{Allowed: false, ReasonCode: "normal_topology_redacted_only"}
	}
	if req.IsInviteCallback {
		return FullIPDecision{Allowed: false, ReasonCode: "invite_callback_denied"}
	}
	if req.IsRetestWithoutSrc {
		return FullIPDecision{Allowed: false, ReasonCode: "retest_source_missing"}
	}

	cmd := normalizeRawCommand(req.RawCommand)
	if cmd == "" {
		return FullIPDecision{Allowed: false, ReasonCode: "raw_command_missing"}
	}
	if _, ok := a.allowedFullIPCmds[cmd]; !ok {
		return FullIPDecision{Allowed: false, ReasonCode: "command_not_allowed"}
	}

	st, err := a.store.LookupTelegramGrantState(ctx, a.keys, req.Actor.UserID, normalizeEvalTime(now))
	if err != nil {
		return FullIPDecision{Allowed: false, ReasonCode: "storage_error"}
	}
	if !st.Exists {
		return FullIPDecision{Allowed: false, ReasonCode: "identity_not_found"}
	}
	if !st.EffectiveUse {
		if st.Use.Enabled && st.Use.ExpiresAt != nil {
			return FullIPDecision{
				Allowed:        false,
				ReasonCode:     "use_expired",
				IdentityID:     st.IdentityID,
				PolicyRevision: st.Revision,
			}
		}
		return FullIPDecision{
			Allowed:        false,
			ReasonCode:     "use_not_authorized",
			IdentityID:     st.IdentityID,
			PolicyRevision: st.Revision,
		}
	}

	if st.FullIP.Effective {
		return FullIPDecision{
			Allowed:        true,
			ReasonCode:     "allowed_by_full_ip_grant",
			IdentityID:     st.IdentityID,
			PolicyRevision: st.Revision,
		}
	}
	if a.policy.AdminFullIPExempt && st.Admin.Effective {
		return FullIPDecision{
			Allowed:        true,
			ReasonCode:     "allowed_by_admin_exempt",
			IdentityID:     st.IdentityID,
			PolicyRevision: st.Revision,
		}
	}
	if st.FullIP.Enabled && st.FullIP.ExpiresAt != nil {
		return FullIPDecision{
			Allowed:        false,
			ReasonCode:     "full_ip_expired",
			IdentityID:     st.IdentityID,
			PolicyRevision: st.Revision,
		}
	}
	return FullIPDecision{
		Allowed:        false,
		ReasonCode:     "full_ip_not_authorized",
		IdentityID:     st.IdentityID,
		PolicyRevision: st.Revision,
	}
}

func normalizeRawCommand(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "/")
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func cloneStringSet(src map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(src))
	for k := range src {
		out[k] = struct{}{}
	}
	return out
}
