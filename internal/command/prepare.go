package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
)

// NodeIndexMapping records the exact mapping from pre-filter original subscription index
// to post-filter Miaospeed protocol input_index (0-based), shared identically across all backends.
type NodeIndexMapping struct {
	OriginalIndex int `json:"original_index"`
	InputIndex    int `json:"input_index"`
}

// SourceReader abstracts controlled bounded input acquisition for M10 Prepare.
// Production callers MUST use ImporterSourceReader (backed by *importer.Service), which enforces
// strict HTTPS, admin/principal allowlists, no redirects by default, public-IP DNS/dial checks,
// 10s timeout, 2 MiB decompressed limit, and unified T07 NodePolicy.
// Local loopback tests and demos may inject a countable stand-in without relaxing production SSRF checks.
type SourceReader interface {
	FetchHTTPS(ctx context.Context, principal *access.Principal, rawURL string, hardMaxNodes int) ([]miaospeed.RequestNode, error)
	FetchConvertedHTTPS(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, renderedConverterURL string, hardMaxNodes int) ([]miaospeed.RequestNode, error)
	FetchSubStore(ctx context.Context, principal *access.Principal, resourceID string, hardMaxNodes int) ([]miaospeed.RequestNode, error)
	ValidateDocument(body []byte, hardMaxNodes int) ([]miaospeed.RequestNode, error)
	ValidateLocalNodes(nodes []miaospeed.RequestNode, hardMaxNodes int) ([]miaospeed.RequestNode, error)
	MaxBodyBytes() int64
	InputHardMaxNodes() int
}

// ImporterSourceReader is the production SourceReader backed directly by *importer.Service.
type ImporterSourceReader struct {
	svc *importer.Service
}

// NewImporterSourceReader wraps a validated production *importer.Service for M10 Prepare.
func NewImporterSourceReader(svc *importer.Service) (*ImporterSourceReader, error) {
	if svc == nil {
		return nil, errors.New("command: importer.Service is required")
	}
	return &ImporterSourceReader{svc: svc}, nil
}

func (r *ImporterSourceReader) FetchHTTPS(ctx context.Context, principal *access.Principal, rawURL string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ImportSubscription(ctx, principal, rawURL, hardMaxNodes)
}

func (r *ImporterSourceReader) FetchConvertedHTTPS(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, _ string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ImportConvertedSubscription(ctx, principal, policy, ownerID, isPrivateRule, rawSourceURL, hardMaxNodes)
}

func (r *ImporterSourceReader) FetchSubStore(ctx context.Context, principal *access.Principal, resourceID string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ImportSubStore(ctx, principal, resourceID, hardMaxNodes)
}

func (r *ImporterSourceReader) ValidateDocument(body []byte, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ParseAndValidateDocument(body, hardMaxNodes)
}

func (r *ImporterSourceReader) ValidateLocalNodes(nodes []miaospeed.RequestNode, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ValidateLocalNodes(nodes, hardMaxNodes)
}

func (r *ImporterSourceReader) MaxBodyBytes() int64 {
	return r.svc.MaxBodyBytes()
}

func (r *ImporterSourceReader) InputHardMaxNodes() int {
	return r.svc.InputHardMaxNodes()
}

// PrepareInput carries the M09 ResolvedPlan and bounded source readers for the M10 Prepare stage.
// M10 NEVER re-parses the raw command text; it strictly consumes the M09 ResolvedPlan.
type PrepareInput struct {
	Plan                *ResolvedPlan
	Actor               access.VerifiedTelegramIdentity
	Reader              SourceReader
	Subconverter        importer.SubconverterPolicy
	DocumentContent     []byte    // bounded in-memory bytes for reply_document (Filename is NEVER opened as a disk path)
	DocumentReader      io.Reader // optional bounded stream for reply_document (capped at MaxBodyBytes+1)
	SubscriptionDNSBody []byte    // optional raw Clash YAML bytes for safe subscription DNS extraction (M11 DNS injection)
	Now                 time.Time // MUST be zero in production so M07/store reads live UTC time inside SQLite transactions
}

// PrepareLocalInput prepares an M09 ResolvedPlan using already-parsed local synthetic nodes
// (validated strictly through unified T07 NodePolicy, input hard cap, RE2 filters, and post-filter caps).
type PrepareLocalInput struct {
	Plan                *ResolvedPlan
	Actor               access.VerifiedTelegramIdentity
	Reader              SourceReader
	LocalNodes          []miaospeed.RequestNode
	SubscriptionDNSBody []byte // optional raw Clash YAML bytes for safe subscription DNS extraction (M11)
	Now                 time.Time
}

type preparedPrivateData struct {
	actor            access.VerifiedTelegramIdentity
	ownerIdentityID  string
	ownerNamespaceID string
	authRevision     int64
	snapshotID       string
	preparedAt       time.Time
	sourceCategory   string
	privateRuleID    string
	privateRuleName  string
	privateRuleURL   string
	rawCommand       string
	nodes            []miaospeed.RequestNode
	indexMap         []NodeIndexMapping
	subDNSServers    []string
	subDNSStatus     string
	subDNSReason     string
	selectedBackends []migrate.StaticBackend
	resolvedChecks   []migrate.ResolvedCheckItem
	resolvedSort     SortMode
	template         *migrate.StaticTemplate
	ownedRule        *store.OwnedPrivateRule
	principal        *access.Principal
	dispatchMode     string
	disableSubCvt    bool
	dnsInject        bool
	cleared          bool
}

// PreparedPlan is the immutable output of M10 Prepare containing one validated, filtered,
// index-mapped node snapshot shared across all backends, strictly separated from the public PlanPreview.
// Direct JSON marshaling is prohibited to prevent leaking raw nodes, URLs, or credentials.
type PreparedPlan struct {
	preview PlanPreview
	private preparedPrivateData
}

// MarshalJSON always returns an error so private execution state can never be accidentally serialized.
func (p *PreparedPlan) MarshalJSON() ([]byte, error) {
	return nil, errors.New("command: PreparedPlan holds private node payloads and cannot be JSON-serialized directly; call Preview()")
}

// Preview returns a deep-copied, strictly sanitized public summary reusing the single immutable snapshot.
// Calling Preview() NEVER re-fetches, re-converts, or re-filters sources.
func (p *PreparedPlan) Preview() PlanPreview {
	if p == nil {
		return PlanPreview{
			SchemaVersion: PreviewSchemaVersion,
			Status:        StatusBlocked,
			MissingItems:  []string{},
			Diagnostics:   []Diagnostic{},
		}
	}
	return clonePlanPreview(p.preview)
}

// Status returns the top-level ResolveStatus (`ready` on success, `blocked`/`unsupported` on rejection).
func (p *PreparedPlan) Status() ResolveStatus {
	if p == nil {
		return StatusBlocked
	}
	return p.preview.Status
}

// SnapshotID returns the opaque internal snapshot identifier ("snap_...").
// Never treat SnapshotID as an access credential.
func (p *PreparedPlan) SnapshotID() string {
	if p == nil {
		return ""
	}
	return p.preview.SnapshotRef
}

// IndexMap returns a safe copy of the original_index -> input_index mapping (integers only).
func (p *PreparedPlan) IndexMap() []NodeIndexMapping {
	if p == nil || len(p.private.indexMap) == 0 {
		return nil
	}
	out := make([]NodeIndexMapping, len(p.private.indexMap))
	copy(out, p.private.indexMap)
	return out
}

// IsCleared reports whether sensitive execution state has been wiped via ClearSensitive().
func (p *PreparedPlan) IsCleared() bool {
	return p == nil || p.private.cleared
}

// ClearSensitive wipes all raw node payloads, private rules, URLs, and principal handles,
// and marks the plan invalidated so it can never be admitted after cancellation, expiry, or completion.
func (p *PreparedPlan) ClearSensitive() {
	if p == nil {
		return
	}
	p.private = preparedPrivateData{cleared: true}
}

// Prepare executes M10 Stage 2 strictly after M09 Resolve:
//   - Reuses the M09 ResolvedPlan directly without re-parsing the command.
//   - Runs pre-network live M07 authorization, ownership, revision, and private-rule re-checks BEFORE any I/O.
//   - Acquires the source snapshot AT MOST ONCE (reply document, Sub-Store alias, or controlled HTTPS/converted HTTPS).
//   - Re-checks live M07 revocation right after external I/O so mid-read revocation aborts cleanly.
//   - Applies Go RE2 include -> exclude filtering preserving exact order & duplicate node names.
//   - Enforces BOTH pre-filter input hard cap AND post-filter principal/`speedNodes`/backend limits (zero or excess rejected).
//   - Produces an immutable PreparedPlan with accurate per-backend quota preview and zero sensitive plaintext leakage.
func (r *Resolver) Prepare(ctx context.Context, in PrepareInput) *PreparedPlan {
	if ctx == nil {
		ctx = context.Background()
	}
	subj, liveRule, rej := r.validatePrepareGate(ctx, in.Plan, in.Actor, in.Reader, in.Now)
	if rej != nil {
		return rej
	}

	inputHardCap := in.Reader.InputHardMaxNodes()
	if inputHardCap <= 0 {
		inputHardCap = importer.DefaultMaxNodes
	}

	var (
		rawNodes     []miaospeed.RequestNode
		fetchErr     error
		convView     = PreviewConversion{Action: "not_applicable"}
		srcCat       = in.Plan.private.sourceCategory
		ruleURL      = in.Plan.private.sourceURL
		isPrivRule   = srcCat == "private_rule"
		subDNSBody   = in.SubscriptionDNSBody
		subDNS       []string
		subDNSStatus = "absent"
		subDNSReason = "subscription_dns_missing"
	)
	if liveRule != nil {
		ruleURL = liveRule.Payload.URL
	}

	switch srcCat {
	case "reply_document":
		convView = PreviewConversion{Action: "not_applicable"}
		body, readErr := readBoundedDocumentInput(in.DocumentContent, in.DocumentReader, in.Reader.MaxBodyBytes())
		if readErr != nil {
			code, msg := importer.FormatSafeImportError(readErr)
			return r.rejectPrepared(in.Plan, StatusBlocked, code, "blocker", "source", msg)
		}
		if len(subDNSBody) == 0 {
			subDNSBody = body
		}
		rawNodes, fetchErr = in.Reader.ValidateDocument(body, inputHardCap)

	case "substore_alias":
		convView = PreviewConversion{Action: "not_applicable"}
		alias := in.Plan.private.subStoreAlias
		if subj.Principal == nil || !subj.Principal.CanUseSubStoreResource(alias) {
			return r.rejectPrepared(in.Plan, StatusBlocked, "substore_resource_unauthorized", "blocker", "source",
				"实时复核确认当前身份无权访问所选 Sub-Store 资源别名，未发起外部读取")
		}
		rawNodes, fetchErr = in.Reader.FetchSubStore(ctx, subj.Principal, alias, inputHardCap)

	case "https_url", "reply_https_url", "private_rule":
		noCvt := in.Plan.preview.Parameters.DisableSubCvt.Effective != nil && *in.Plan.preview.Parameters.DisableSubCvt.Effective
		hasTarget := importer.HasTargetQueryParam(ruleURL)

		switch {
		case noCvt:
			convView = PreviewConversion{
				Action:     "skipped_nocvt",
				ReasonCode: "conversion_skipped_by_nocvt",
			}
			rawNodes, fetchErr = in.Reader.FetchHTTPS(ctx, subj.Principal, ruleURL, inputHardCap)

		case hasTarget:
			convView = PreviewConversion{
				Action:     "skipped_has_target",
				ReasonCode: "conversion_skipped_already_has_target",
			}
			rawNodes, fetchErr = in.Reader.FetchHTTPS(ctx, subj.Principal, ruleURL, inputHardCap)

		case in.Subconverter.BuiltinMode:
			return r.rejectPrepared(in.Plan, StatusUnsupported, "subconverter_builtin_unsupported", "unsupported", "source",
				"已识别内置转换器配置，当前未具备安全内置实现，已拒绝且未发起外部转换")

		case in.Subconverter.Enabled:
			// Enforce subscription import eligibility & 4-way conversion authorization BEFORE any external request!
			if subj.Principal == nil || !subj.Principal.AllowSubscriptionImport {
				return r.rejectPrepared(in.Plan, StatusBlocked, "subscription_import_forbidden", "blocker", "auth",
					"当前主体未获准执行受控订阅导入，未发起外部转换或读取")
			}
			renderedURL, authErr := importer.AuthorizeConversion(in.Subconverter, subj.OwnerID, isPrivRule, ruleURL)
			if authErr != nil {
				code, msg := importer.FormatSafeImportError(authErr)
				st := StatusBlocked
				sev := "blocker"
				if code == "subconverter_builtin_unsupported" {
					st = StatusUnsupported
					sev = "unsupported"
				}
				return r.rejectPrepared(in.Plan, st, code, sev, "source", msg)
			}
			convView = PreviewConversion{
				Action:     "converted",
				ReasonCode: "converted_via_approved_external_template",
			}
			rawNodes, fetchErr = in.Reader.FetchConvertedHTTPS(ctx, subj.Principal, in.Subconverter, subj.OwnerID, isPrivRule, ruleURL, renderedURL, inputHardCap)

		default:
			// External conversion disabled by default (even if user passed nocvt=false): direct controlled HTTPS fetch ONLY.
			convView = PreviewConversion{Action: "none"}
			rawNodes, fetchErr = in.Reader.FetchHTTPS(ctx, subj.Principal, ruleURL, inputHardCap)
		}

	default:
		return r.rejectPrepared(in.Plan, StatusBlocked, "source_category_not_preparable", "blocker", "source",
			"当前来源类型不可进入 Prepare 阶段，未发起任何外部读取")
	}

	if fetchErr != nil {
		code, msg := importer.FormatSafeImportError(fetchErr)
		st := StatusBlocked
		sev := "blocker"
		switch code {
		case "source_age_encrypted_unsupported", "source_plaintext_http_unsupported", "source_direct_uri_unsupported", "subconverter_builtin_unsupported":
			st = StatusUnsupported
			sev = "unsupported"
		case "node_count_exceeded":
			code = "input_node_limit_exceeded"
			msg = "原始输入节点数超过输入硬上限（硬上限不因事后筛选而放宽），已整单拒绝"
		}
		return r.rejectPrepared(in.Plan, st, code, sev, "source", msg)
	}

	// Mid-read cancellation & live revocation check (Spec §4.5):
	// If the caller cancelled or lost authorization/rule access DURING the read, reject and discard raw nodes!
	if ctx.Err() != nil {
		code, msg := importer.FormatSafeImportError(ctx.Err())
		return r.rejectPrepared(in.Plan, StatusBlocked, code, "blocker", "source", msg)
	}
	if midRej := r.recheckLiveAuthAfterRead(ctx, in.Plan, in.Actor, liveRule, in.Now); midRej != nil {
		return midRej
	}

	if len(subDNSBody) > 0 {
		subDNS, subDNSStatus, subDNSReason = importer.ExtractSafeSubscriptionDNS(subDNSBody)
	}
	return r.finalizePreparedNodes(in.Plan, subj, liveRule, rawNodes, inputHardCap, convView, subDNS, subDNSStatus, subDNSReason, in.Now)
}

// PrepareWithLocalNodes prepares an M09 ResolvedPlan using already-parsed local synthetic nodes
// strictly for offline local-input workflows (enforcing unified NodePolicy, input hard cap,
// live M07 auth, RE2 filters, index mapping, and post-filter caps).
func (r *Resolver) PrepareWithLocalNodes(ctx context.Context, in PrepareLocalInput) *PreparedPlan {
	if ctx == nil {
		ctx = context.Background()
	}
	subj, liveRule, rej := r.validatePrepareGate(ctx, in.Plan, in.Actor, in.Reader, in.Now)
	if rej != nil {
		return rej
	}
	inputHardCap := in.Reader.InputHardMaxNodes()
	if inputHardCap <= 0 {
		inputHardCap = importer.DefaultMaxNodes
	}
	rawNodes, err := in.Reader.ValidateLocalNodes(in.LocalNodes, inputHardCap)
	if err != nil {
		code, msg := importer.FormatSafeImportError(err)
		if code == "node_count_exceeded" {
			code = "input_node_limit_exceeded"
			msg = "本地输入节点数超过输入硬上限（硬上限不因事后筛选而放宽），已整单拒绝"
		}
		return r.rejectPrepared(in.Plan, StatusBlocked, code, "blocker", "source", msg)
	}
	var subDNS []string
	subDNSStatus, subDNSReason := "absent", "subscription_dns_missing"
	if len(in.SubscriptionDNSBody) > 0 {
		subDNS, subDNSStatus, subDNSReason = importer.ExtractSafeSubscriptionDNS(in.SubscriptionDNSBody)
	}
	return r.finalizePreparedNodes(in.Plan, subj, liveRule, rawNodes, inputHardCap, PreviewConversion{Action: "not_applicable"}, subDNS, subDNSStatus, subDNSReason, in.Now)
}

func (r *Resolver) validatePrepareGate(
	ctx context.Context,
	plan *ResolvedPlan,
	actor access.VerifiedTelegramIdentity,
	reader SourceReader,
	now time.Time,
) (access.ResolvedTelegramSubject, *store.OwnedPrivateRule, *PreparedPlan) {
	if plan == nil || plan.private.cleared {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "plan_invalid_or_cleared", "blocker", "command",
			"候选计划无效或已释放，无法进入 Prepare 阶段，未发起任何外部读取")
	}
	if plan.Status() != StatusCandidateReady || !plan.preview.Capabilities.Executable || len(plan.preview.MissingItems) > 0 {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "plan_not_ready_for_prepare", "blocker", "command",
			"候选计划尚未就绪（存在缺项、阻断或未支持能力），禁止发起任何外部读取")
	}
	if !actor.IsVerifiedPersonal() || actor.UserID != plan.private.actor.UserID {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "plan_owner_mismatch", "blocker", "auth",
			"调用主体与计划归属主体不一致，严禁跨用户复用计划或读取来源")
	}
	if reader == nil {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "source_reader_unconfigured", "blocker", "source",
			"未配置受控输入读取器，已拒绝进入 Prepare 阶段")
	}
	if ctx.Err() != nil {
		code, msg := importer.FormatSafeImportError(ctx.Err())
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, code, "blocker", "source", msg)
	}

	// Live M07 check BEFORE any external I/O (zero `now` -> live in-tx UTC clock inside store!).
	subj, err := r.tgAuth.ResolveSubject(ctx, actor, now)
	if err != nil {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "auth_storage_error", "blocker", "auth",
			"Prepare 前实时授权校验存储异常，未发起任何外部读取")
	}
	if !subj.Exists {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "actor_not_authorized", "blocker", "auth",
			"主体未获授权，拒绝进入 Prepare 阶段，未发起外部读取")
	}
	if !subj.EffectiveUse {
		code := "actor_use_not_authorized"
		msg := "主体一般使用权限已撤销，拒绝进入 Prepare 阶段，未发起外部读取"
		if subj.UseGrantEnabled && subj.UseExpiresAt != nil {
			code = "actor_use_expired"
			msg = "主体一般使用权限已自然到期，拒绝进入 Prepare 阶段，未发起外部读取"
		}
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, code, "blocker", "auth", msg)
	}
	if !subj.ExecutionPolicyReady || subj.Principal == nil {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "execution_policy_unconfigured", "blocker", "auth",
			"主体执行策略未就绪，未发起外部读取")
	}
	if subj.OwnerID != plan.private.ownerNamespaceID {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "plan_owner_mismatch", "blocker", "auth",
			"主体命名空间与计划不一致，拒绝跨主体复用")
	}
	if subj.Revision != plan.private.authRevision {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "plan_stale_auth_revision", "blocker", "auth",
			"主体授权版本已发生变化，旧计划已失效，请重新 Resolve 预览")
	}

	// Re-verify all selected backends and execution mode against live principal policy.
	mode := plan.preview.Checks.Mode
	if (mode == "ping" || mode == "speed") && !subj.Principal.CanUseMode(mode) {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, fmt.Sprintf("actor_mode_%s_unauthorized", mode), "blocker", "auth",
			"实时复核确认当前主体无权执行该测速模式，未发起外部读取")
	}
	for _, b := range plan.private.selectedBackends {
		if !subj.Principal.CanAccessBackend(b.ID) {
			return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "backend_unauthorized", "blocker", "auth",
				"实时复核确认当前主体无权访问所选后端，未发起外部读取")
		}
	}

	// Re-verify owned private rule live from encrypted SQLite BEFORE any external fetch!
	var liveRule *store.OwnedPrivateRule
	if plan.private.sourceCategory == "private_rule" {
		if plan.private.privateRule == nil {
			return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "source_private_rule_not_found", "blocker", "source",
				"计划缺少私人规则引用，未发起外部读取")
		}
		lr, rErr := r.tgAuth.GetOwnedPrivateRule(ctx, actor, plan.private.privateRule.Payload.Name, now)
		if rErr != nil {
			if errors.Is(rErr, store.ErrNotFound) {
				return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "source_private_rule_not_found", "blocker", "source",
					"实时复核确认本人私人规则已不可用或已隔离，拒绝重放旧预览且未发起外部读取")
			}
			if errors.Is(rErr, access.ErrForbidden) {
				return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "actor_use_not_authorized", "blocker", "auth",
					"实时复核权限已失效，拒绝读取私人规则")
			}
			return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "auth_storage_error", "blocker", "auth",
				"实时读取私人规则存储异常，未发起外部读取")
		}
		if lr.ID != plan.private.privateRule.ID || lr.Payload.URL != plan.private.privateRule.Payload.URL {
			return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "plan_stale_rule_changed", "blocker", "source",
				"私人规则内容已变更，旧计划失效，请重新预览")
		}
		liveRule = lr
	}

	return subj, liveRule, nil
}

func (r *Resolver) recheckLiveAuthAfterRead(
	ctx context.Context,
	plan *ResolvedPlan,
	actor access.VerifiedTelegramIdentity,
	prevRule *store.OwnedPrivateRule,
	now time.Time,
) *PreparedPlan {
	subj, err := r.tgAuth.ResolveSubject(ctx, actor, now)
	if err != nil {
		return r.rejectPrepared(plan, StatusBlocked, "auth_storage_error", "blocker", "auth",
			"读取后实时授权复核存储异常，已丢弃输入快照")
	}
	if !subj.Exists || !subj.EffectiveUse {
		code := "actor_use_revoked_mid_read"
		msg := "输入读取期间主体权限已撤销或到期，已立即拒绝并丢弃快照"
		if subj.UseGrantEnabled && subj.UseExpiresAt != nil && !subj.EffectiveUse {
			code = "actor_use_expired"
		}
		return r.rejectPrepared(plan, StatusBlocked, code, "blocker", "auth", msg)
	}
	if subj.OwnerID != plan.private.ownerNamespaceID || subj.Revision != plan.private.authRevision {
		return r.rejectPrepared(plan, StatusBlocked, "plan_stale_auth_revision", "blocker", "auth",
			"输入读取期间主体授权版本发生变化，已拒绝并丢弃快照")
	}
	if prevRule != nil {
		lr, rErr := r.tgAuth.GetOwnedPrivateRule(ctx, actor, prevRule.Payload.Name, now)
		if rErr != nil || lr.ID != prevRule.ID || lr.Payload.URL != prevRule.Payload.URL {
			return r.rejectPrepared(plan, StatusBlocked, "source_private_rule_unavailable_mid_read", "blocker", "source",
				"输入读取期间本人私人规则已隔离、删除或变更，已拒绝并丢弃快照")
		}
	}
	return nil
}

func (r *Resolver) finalizePreparedNodes(
	plan *ResolvedPlan,
	subj access.ResolvedTelegramSubject,
	liveRule *store.OwnedPrivateRule,
	rawNodes []miaospeed.RequestNode,
	inputHardCap int,
	convView PreviewConversion,
	subDNS []string,
	subDNSStatus string,
	subDNSReason string,
	now time.Time,
) *PreparedPlan {
	// Pre-filter input hard cap check (NEVER relaxed by post-filter include/exclude!).
	if len(rawNodes) == 0 {
		return r.rejectPrepared(plan, StatusBlocked, "empty_node_list", "blocker", "source", "输入来源包含 0 个有效节点")
	}
	if inputHardCap > 0 && len(rawNodes) > inputHardCap {
		return r.rejectPrepared(plan, StatusBlocked, "input_node_limit_exceeded", "blocker", "source",
			fmt.Sprintf("原始输入节点数 %d 超过输入硬上限 %d（硬上限不因事后筛选而放宽），已整单拒绝", len(rawNodes), inputHardCap))
	}

	// Filter raw nodes in exact original order using compiled Go RE2 filters:
	// include all if includeRegex==nil; then exclude matching items from included set.
	// Preserve duplicate node names verbatim!
	filtered, indexMap := filterNodesPreserveOrder(rawNodes, plan.private.includeRegex, plan.private.excludeRegex)

	if len(filtered) == 0 {
		return r.rejectPrepared(plan, StatusBlocked, "filter_zero_matches", "blocker", "filter",
			"包含/排除过滤后匹配节点数为 0，拒绝创建空任务且不扣费")
	}

	postFilterCap, postCapConstraints := computePostFilterNodeCap(
		subj.Principal,
		plan.private.template,
		liveRule,
		r.catalog.GlobalRuntime,
		plan.private.selectedBackends,
	)
	if postFilterCap > 0 && len(filtered) > postFilterCap {
		return r.rejectPrepared(plan, StatusBlocked, "filtered_node_limit_exceeded", "blocker", "filter",
			fmt.Sprintf("过滤后节点数 %d 超过允许上限 %d，拒绝静默截断且不扣费", len(filtered), postFilterCap))
	}

	snapID, err := store.NewRandomID("snap")
	if err != nil {
		return r.rejectPrepared(plan, StatusBlocked, "internal_snapshot_id_error", "blocker", "source", "生成快照标识失败")
	}

	origIndices := make([]int, len(indexMap))
	aliases := make([]string, len(filtered))
	for i, n := range filtered {
		origIndices[i] = indexMap[i].OriginalIndex
		aliases[i] = store.SanitizeDisplayAlias(n.Name, i)
	}

	// Build sanitized preview upgraded to StatusReady with accurate per-backend quota computation!
	pv := clonePlanPreview(plan.preview)
	pv.Status = StatusReady
	pv.SnapshotRef = snapID
	pv.PreparedNodes = &PreviewPreparedNodes{
		RawCount:        len(rawNodes),
		FilteredCount:   len(filtered),
		InputHardLimit:  inputHardCap,
		PostFilterLimit: postFilterCap,
		OriginalIndices: origIndices,
		DisplayAliases:  aliases,
		Conversion:      convView,
	}

	nodeCount := len(filtered)
	totalNodeUnits := 0
	var totalWorkUnits int64
	for _, pb := range pv.Backends.Selected {
		totalNodeUnits += nodeCount
		if pb.Mode == "speed" && pb.Duration != nil && pb.Duration.Effective != nil && pb.Threads != nil && pb.Threads.Effective != nil {
			totalWorkUnits += int64(nodeCount) * (*pb.Duration.Effective) * (*pb.Threads.Effective)
		}
	}
	pv.Quota = PreviewQuota{
		Status:     "estimated_ready",
		NodeCount:  &nodeCount,
		NodeUnits:  &totalNodeUnits,
		WorkUnits:  &totalWorkUnits,
		Conditions: append([]string{"cost_summed_per_backend_unit", "live_auth_recheck_required_at_admit_and_claim"}, postCapConstraints...),
	}

	prepAt := now.UTC()
	if prepAt.IsZero() {
		prepAt = time.Now().UTC()
	}

	var privRuleID, privRuleName, privRuleURL string
	if liveRule != nil {
		privRuleID = liveRule.ID
		privRuleName = liveRule.Payload.Name
		privRuleURL = liveRule.Payload.URL
	}
	disableSubCvt := pv.Parameters.DisableSubCvt.Effective != nil && *pv.Parameters.DisableSubCvt.Effective
	dnsInject := pv.Parameters.DNSInject.Effective != nil && *pv.Parameters.DNSInject.Effective

	return &PreparedPlan{
		preview: pv,
		private: preparedPrivateData{
			actor:            plan.private.actor,
			ownerIdentityID:  subj.IdentityID,
			ownerNamespaceID: subj.OwnerID,
			authRevision:     subj.Revision,
			snapshotID:       snapID,
			preparedAt:       prepAt,
			sourceCategory:   plan.private.sourceCategory,
			privateRuleID:    privRuleID,
			privateRuleName:  privRuleName,
			privateRuleURL:   privRuleURL,
			rawCommand:       plan.private.rawCommand,
			nodes:            filtered,
			indexMap:         indexMap,
			subDNSServers:    append([]string(nil), subDNS...),
			subDNSStatus:     subDNSStatus,
			subDNSReason:     subDNSReason,
			selectedBackends: append([]migrate.StaticBackend(nil), plan.private.selectedBackends...),
			resolvedChecks:   append([]migrate.ResolvedCheckItem(nil), plan.private.resolvedChecks...),
			resolvedSort:     plan.private.resolvedSort,
			template:         plan.private.template,
			ownedRule:        liveRule,
			principal:        subj.Principal,
			dispatchMode:     pv.Backends.DispatchMode,
			disableSubCvt:    disableSubCvt,
			dnsInject:        dnsInject,
		},
	}
}

func (r *Resolver) rejectPrepared(plan *ResolvedPlan, status ResolveStatus, code, severity, scope, msg string) *PreparedPlan {
	var pv PlanPreview
	if plan != nil {
		pv = clonePlanPreview(plan.preview)
	} else {
		pv = PlanPreview{
			SchemaVersion: PreviewSchemaVersion,
			MissingItems:  []string{},
			CommandKind:   CommandKindUnknown,
			Source:        PreviewSource{Category: "none", Status: "blocked"},
			Backends:      PreviewBackends{Status: "not_applicable", Source: "none", Selected: []PreviewBackend{}},
			Checks:        PreviewChecks{Status: "not_applicable", Source: "none", Mode: "not_applicable", Items: []PreviewCheck{}},
			Sort:          PreviewSort{Status: "not_applicable"},
			Quota:         PreviewQuota{Status: "not_applicable"},
			Diagnostics:   []Diagnostic{},
		}
	}
	pv.Status = status
	pv.Capabilities.Executable = false
	pv.Quota = PreviewQuota{
		Status:    "not_applicable",
		NodeCount: nil,
		NodeUnits: nil,
		WorkUnits: nil,
	}
	foundReason := false
	for _, r := range pv.Capabilities.ExecuteReasons {
		if r == code {
			foundReason = true
			break
		}
	}
	if !foundReason {
		pv.Capabilities.ExecuteReasons = append(pv.Capabilities.ExecuteReasons, code)
	}
	pv.Diagnostics = append(pv.Diagnostics, Diagnostic{
		Code:     code,
		Severity: severity,
		Scope:    scope,
		Message:  msg,
	})
	return &PreparedPlan{
		preview: pv,
		private: preparedPrivateData{cleared: true},
	}
}

func readBoundedDocumentInput(content []byte, reader io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = importer.DefaultMaxBodyBytes
	}
	if len(content) > 0 {
		if int64(len(content)) > maxBytes {
			return nil, &api.ImportError{
				HTTPStatus: http.StatusUnprocessableEntity,
				Code:       "import_payload_too_large",
				Message:    "reply document payload exceeds size limit",
			}
		}
		cp := make([]byte, len(content))
		copy(cp, content)
		return cp, nil
	}
	if reader == nil {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "reply_document_missing",
			Message:    "reply document content is missing",
		}
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "import_payload_too_large",
			Message:    "reply document payload exceeds size limit",
		}
	}
	if len(data) == 0 {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "reply_document_empty",
			Message:    "reply document content is empty",
		}
	}
	return data, nil
}

func filterNodesPreserveOrder(raw []miaospeed.RequestNode, inc, exc *regexp.Regexp) ([]miaospeed.RequestNode, []NodeIndexMapping) {
	filtered := make([]miaospeed.RequestNode, 0, len(raw))
	mapping := make([]NodeIndexMapping, 0, len(raw))
	for origIdx, n := range raw {
		if inc != nil && !inc.MatchString(n.Name) {
			continue
		}
		if exc != nil && exc.MatchString(n.Name) {
			continue
		}
		inputIdx := len(filtered)
		filtered = append(filtered, n)
		mapping = append(mapping, NodeIndexMapping{
			OriginalIndex: origIdx,
			InputIndex:    inputIdx,
		})
	}
	return filtered, mapping
}

func computePostFilterNodeCap(
	principal *access.Principal,
	tpl *migrate.StaticTemplate,
	owned *store.OwnedPrivateRule,
	globalRT *store.PrivateRuleRuntime,
	backends []migrate.StaticBackend,
) (int, []string) {
	capVal := 0
	var constraints []string
	apply := func(v int, label string) {
		if v <= 0 {
			return
		}
		if capVal == 0 || v < capVal {
			capVal = v
			constraints = append(constraints, fmt.Sprintf("%s=%d", label, v))
		}
	}
	if principal != nil {
		apply(principal.MaxNodesPerTask, "principal_max_nodes")
	}
	if tpl != nil && tpl.Runtime != nil && tpl.Runtime.SpeedNodes != nil {
		apply(int(*tpl.Runtime.SpeedNodes), "template_speed_nodes")
	}
	if owned != nil && owned.Payload.Runtime != nil && owned.Payload.Runtime.SpeedNodes != nil {
		apply(int(*owned.Payload.Runtime.SpeedNodes), "personal_rule_speed_nodes")
	}
	if globalRT != nil && globalRT.SpeedNodes != nil {
		apply(int(*globalRT.SpeedNodes), "global_speed_nodes")
	}
	for _, b := range backends {
		if b.Option != nil && b.Option.SpeedNodes != nil {
			apply(int(*b.Option.SpeedNodes), fmt.Sprintf("%s_speed_nodes", b.Ref))
		}
	}
	return capVal, constraints
}
