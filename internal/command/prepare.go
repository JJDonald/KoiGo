package command

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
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

// SnapshotSourceReader extends SourceReader so nodes AND validated subscription DNS metadata are
// extracted synchronously from ONE single bounded response body without a second fetch (R04).
// ImporterSourceReader implements SnapshotSourceReader automatically.
type SnapshotSourceReader interface {
	FetchHTTPSSnapshot(ctx context.Context, principal *access.Principal, rawURL string, hardMaxNodes int) (importer.ImportedSnapshot, error)
	FetchConvertedHTTPSSnapshot(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, renderedConverterURL string, hardMaxNodes int) (importer.ImportedSnapshot, error)
	FetchSubStoreSnapshot(ctx context.Context, principal *access.Principal, resourceID string, hardMaxNodes int) (importer.ImportedSnapshot, error)
	ValidateDocumentSnapshot(body []byte, hardMaxNodes int) (importer.ImportedSnapshot, error)
}

// ImporterSourceReader is the production SourceReader & SnapshotSourceReader backed directly by *importer.Service.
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

func (r *ImporterSourceReader) FetchHTTPSSnapshot(ctx context.Context, principal *access.Principal, rawURL string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	return r.svc.ImportSubscriptionSnapshot(ctx, principal, rawURL, hardMaxNodes)
}

func (r *ImporterSourceReader) FetchConvertedHTTPS(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, _ string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ImportConvertedSubscription(ctx, principal, policy, ownerID, isPrivateRule, rawSourceURL, hardMaxNodes)
}

func (r *ImporterSourceReader) FetchConvertedHTTPSSnapshot(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, _ string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	return r.svc.ImportConvertedSubscriptionSnapshot(ctx, principal, policy, ownerID, isPrivateRule, rawSourceURL, hardMaxNodes)
}

func (r *ImporterSourceReader) FetchSubStore(ctx context.Context, principal *access.Principal, resourceID string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ImportSubStore(ctx, principal, resourceID, hardMaxNodes)
}

func (r *ImporterSourceReader) FetchSubStoreSnapshot(ctx context.Context, principal *access.Principal, resourceID string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	return r.svc.ImportSubStoreSnapshot(ctx, principal, resourceID, hardMaxNodes)
}

func (r *ImporterSourceReader) ValidateDocument(body []byte, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ParseAndValidateDocument(body, hardMaxNodes)
}

func (r *ImporterSourceReader) ValidateDocumentSnapshot(body []byte, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	return r.svc.ParseAndValidateDocumentSnapshot(body, hardMaxNodes)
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
	Plan            *ResolvedPlan
	Actor           access.VerifiedTelegramIdentity
	Reader          SourceReader
	Subconverter    importer.SubconverterPolicy
	DocumentContent []byte          // bounded in-memory bytes for reply_document (Filename is NEVER opened as a disk path)
	DocumentReader  io.Reader       // optional bounded stream for reply_document (capped at MaxBodyBytes+1)
	IdempotencyKey  string          // optional: enables pre-fetch idempotent replay & conflict detection before external I/O (R03)
	Backends        BackendRegistry // optional override (defaults to Resolver.BindExecutionRuntime) for pre-ready UnitPlan compilation (R02)
	AdmitPolicy     *AdmitPolicy    // optional override (defaults to Resolver.BindExecutionRuntime)
	Store           *store.Store    // optional override (defaults to Resolver.BindExecutionRuntime) for pre-fetch replay check (R03)
	IdemSecret      []byte          // optional override (defaults to Resolver.BindExecutionRuntime)
	Now             time.Time       // MUST be zero in production so M07/store reads live UTC time inside SQLite transactions
}

// PrepareLocalInput prepares an M09 ResolvedPlan using already-parsed local synthetic nodes
// (validated strictly through unified T07 NodePolicy, input hard cap, RE2 filters, and post-filter caps).
type PrepareLocalInput struct {
	Plan                *ResolvedPlan
	Actor               access.VerifiedTelegramIdentity
	Reader              SourceReader
	LocalNodes          []miaospeed.RequestNode
	SubscriptionDNSBody []byte          // optional raw Clash YAML bytes for offline local-node workflows only
	IdempotencyKey      string          // optional pre-check idempotency key (R03)
	Backends            BackendRegistry // optional override (defaults to Resolver.BindExecutionRuntime)
	AdmitPolicy         *AdmitPolicy    // optional override (defaults to Resolver.BindExecutionRuntime)
	Store               *store.Store    // optional override (defaults to Resolver.BindExecutionRuntime)
	IdemSecret          []byte          // optional override (defaults to Resolver.BindExecutionRuntime)
	Now                 time.Time
}

type planIntentBackend struct {
	ID         string `json:"id"`
	APIVersion int    `json:"api_version"`
	DurationS  int64  `json:"duration_s"`
	Threads    int64  `json:"threads"`
}

// planIntentSpec captures the complete semantic request identity known BEFORE external network I/O.
// Sensitive fields (URLs, filter patterns, subconverter template) exist strictly in memory inside
// unexported PreparedPlan.private and are NEVER persisted; only keyed HMAC digests leave memory.
type planIntentSpec struct {
	CommandKind       CommandKind
	CommandRef        string
	TemplateRef       string
	SourceCategory    string
	SourceIdentityRaw string // raw URL / ruleID\x00ruleURL / substoreAlias / replyRef\x00docSHA256 / localNodesSHA256
	IncludeConfigured bool
	IncludeRaw        string
	ExcludeConfigured bool
	ExcludeRaw        string
	Backends          []planIntentBackend
	Checks            []string
	Mode              string
	SortMode          string
	DispatchMode      string
	Output            string
	Realtime          bool
	DisableSubCvt     bool
	DNSInject         bool
	SubconverterKey   string
}

type preparedPrivateData struct {
	actor               access.VerifiedTelegramIdentity
	ownerIdentityID     string
	ownerNamespaceID    string
	authRevision        int64
	policyFingerprint   string
	snapshotID          string
	preparedAt          time.Time
	sourceCategory      string
	sourceURL           string
	subStoreAlias       string
	privateRuleID       string
	privateRuleName     string
	privateRuleURL      string
	rawCommand          string
	nodes               []miaospeed.RequestNode
	indexMap            []NodeIndexMapping
	subDNSServers       []string
	subDNSStatus        string
	subDNSReason        string
	selectedBackends    []migrate.StaticBackend
	resolvedChecks      []migrate.ResolvedCheckItem
	loadedScripts       []migrate.LoadedScript
	resolvedSort        SortMode
	template            *migrate.StaticTemplate
	ownedRule           *store.OwnedPrivateRule
	principal           *access.Principal
	dispatchMode        string
	disableSubCvt       bool
	dnsInject           bool
	intentSpec          planIntentSpec
	compiled            bool
	compiledSummaries   []UnitPlanSummary
	compiledSpecs       []scheduler.UnitExecutionSpec
	compiledBackendFPs  []string
	replayedTask        *store.TaskBrief
	replayedIdemHash    string
	replayedRequestHash string
	conflictErr         error
	cleared             bool
}

// PreparedPlan is the immutable output of M10 Prepare containing one validated, filtered,
// index-mapped node snapshot (and pre-compiled final UnitPlans when runtime backends are bound)
// shared across all backends, strictly separated from the public PlanPreview.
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

// IsReplayed reports whether Prepare matched an already-committed idempotent request BEFORE external I/O (R03).
func (p *PreparedPlan) IsReplayed() bool {
	return p != nil && !p.private.cleared && p.private.replayedTask != nil
}

// ReplayedTask returns the already-committed TaskBrief when IsReplayed() is true.
func (p *PreparedPlan) ReplayedTask() (store.TaskBrief, bool) {
	if !p.IsReplayed() {
		return store.TaskBrief{}, false
	}
	return *p.private.replayedTask, true
}

// IsCleared reports whether sensitive execution state has been wiped via ClearSensitive().
func (p *PreparedPlan) IsCleared() bool {
	return p == nil || p.private.cleared
}

// ClearSensitive wipes all raw node payloads, private rules, URLs, compiled specs, and principal handles,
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
//   - Checks already-committed owner-isolated idempotent replays/conflicts BEFORE external network I/O (R03).
//   - Acquires the source snapshot AT MOST ONCE and synchronously extracts validated DNS from the same body (R04).
//   - Re-checks live M07 revocation right after external I/O so mid-read revocation aborts cleanly.
//   - Applies Go RE2 include -> exclude filtering preserving exact order & duplicate node names.
//   - Enforces BOTH pre-filter input hard cap AND post-filter principal/`speedNodes`/backend limits.
//   - Compiles the final per-backend UnitPlans against live BackendRegistry & AdmitPolicy BEFORE returning StatusReady (R02).
func (r *Resolver) Prepare(ctx context.Context, in PrepareInput) *PreparedPlan {
	if ctx == nil {
		ctx = context.Background()
	}
	subj, liveRule, rej := r.validatePrepareGate(ctx, in.Plan, in.Actor, in.Reader, in.Now)
	if rej != nil {
		return rej
	}

	backends, replayStore, idemSecret, admitPolicy := r.resolvePrepareRuntime(in.Backends, in.Store, in.IdemSecret, in.AdmitPolicy)

	// M15 Fail-Closed controlled script validation STRICTLY BEFORE any external network fetch!
	loadedScripts, scriptErr := r.loadPlanScripts(in.Plan.private.resolvedChecks, admitPolicy)
	if scriptErr != nil {
		return r.rejectPrepared(in.Plan, StatusBlocked, scriptErr.Code, "blocker", "checks", scriptErr.Message)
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
		docBody      []byte
		docDigest    string
		subDNS       []string
		subDNSStatus = "absent"
		subDNSReason = "subscription_dns_missing"
	)
	if liveRule != nil {
		ruleURL = liveRule.Payload.URL
	}

	// For reply_document, bound-read local in-memory bytes first (zero external network I/O)
	// so both source-identity idempotency hashing and synchronous DNS extraction see the exact same bytes.
	if srcCat == "reply_document" {
		body, readErr := readBoundedDocumentInput(in.DocumentContent, in.DocumentReader, in.Reader.MaxBodyBytes())
		if readErr != nil {
			code, msg := importer.FormatSafeImportError(readErr)
			return r.rejectPrepared(in.Plan, StatusBlocked, code, "blocker", "source", msg)
		}
		docBody = body
		sum := sha256.Sum256(docBody)
		docDigest = hex.EncodeToString(sum[:])
	}

	intentSpec := buildPlanIntentSpec(in.Plan, liveRule, in.Subconverter, docDigest, loadedScripts)

	// R03: Pre-fetch idempotency check AFTER verifying identity & live result visibility,
	// strictly BEFORE any external network fetch (HTTPS, Subconverter, or Sub-Store)!
	if idemKey := strings.TrimSpace(in.IdempotencyKey); idemKey != "" && replayStore != nil && len(idemSecret) >= 16 {
		if preRes := r.checkPreFetchIdempotency(ctx, in.Plan, subj, liveRule, intentSpec, idemKey, replayStore, idemSecret); preRes != nil {
			return preRes
		}
	}

	snapReader, hasSnapReader := in.Reader.(SnapshotSourceReader)

	switch srcCat {
	case "reply_document":
		convView = PreviewConversion{Action: "not_applicable"}
		if hasSnapReader {
			snap, err := snapReader.ValidateDocumentSnapshot(docBody, inputHardCap)
			rawNodes, fetchErr = snap.Nodes, err
			if err == nil {
				subDNS, subDNSStatus, subDNSReason = normalizeSnapshotDNS(snap.DNS)
			}
		} else {
			rawNodes, fetchErr = in.Reader.ValidateDocument(docBody, inputHardCap)
			if fetchErr == nil {
				subDNS, subDNSStatus, subDNSReason = importer.ExtractSafeSubscriptionDNS(docBody)
			}
		}

	case "substore_alias":
		convView = PreviewConversion{Action: "not_applicable"}
		alias := in.Plan.private.subStoreAlias
		if subj.Principal == nil || !subj.Principal.CanUseSubStoreResource(alias) {
			return r.rejectPrepared(in.Plan, StatusBlocked, "substore_resource_unauthorized", "blocker", "source",
				"实时复核确认当前身份无权访问所选 Sub-Store 资源别名，未发起外部读取")
		}
		if hasSnapReader {
			snap, err := snapReader.FetchSubStoreSnapshot(ctx, subj.Principal, alias, inputHardCap)
			rawNodes, fetchErr = snap.Nodes, err
			if err == nil {
				subDNS, subDNSStatus, subDNSReason = normalizeSnapshotDNS(snap.DNS)
			}
		} else {
			rawNodes, fetchErr = in.Reader.FetchSubStore(ctx, subj.Principal, alias, inputHardCap)
		}

	case "https_url", "reply_https_url", "private_rule":
		noCvt := in.Plan.preview.Parameters.DisableSubCvt.Effective != nil && *in.Plan.preview.Parameters.DisableSubCvt.Effective
		hasTarget := importer.HasTargetQueryParam(ruleURL)

		fetchDirect := func() {
			if hasSnapReader {
				snap, err := snapReader.FetchHTTPSSnapshot(ctx, subj.Principal, ruleURL, inputHardCap)
				rawNodes, fetchErr = snap.Nodes, err
				if err == nil {
					subDNS, subDNSStatus, subDNSReason = normalizeSnapshotDNS(snap.DNS)
				}
			} else {
				rawNodes, fetchErr = in.Reader.FetchHTTPS(ctx, subj.Principal, ruleURL, inputHardCap)
			}
		}

		switch {
		case noCvt:
			convView = PreviewConversion{
				Action:     "skipped_nocvt",
				ReasonCode: "conversion_skipped_by_nocvt",
			}
			fetchDirect()

		case hasTarget:
			convView = PreviewConversion{
				Action:     "skipped_has_target",
				ReasonCode: "conversion_skipped_already_has_target",
			}
			fetchDirect()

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
			if hasSnapReader {
				snap, err := snapReader.FetchConvertedHTTPSSnapshot(ctx, subj.Principal, in.Subconverter, subj.OwnerID, isPrivRule, ruleURL, renderedURL, inputHardCap)
				rawNodes, fetchErr = snap.Nodes, err
				if err == nil {
					subDNS, subDNSStatus, subDNSReason = normalizeSnapshotDNS(snap.DNS)
				}
			} else {
				rawNodes, fetchErr = in.Reader.FetchConvertedHTTPS(ctx, subj.Principal, in.Subconverter, subj.OwnerID, isPrivRule, ruleURL, renderedURL, inputHardCap)
			}

		default:
			// External conversion disabled by default (even if user passed nocvt=false): direct controlled HTTPS fetch ONLY.
			convView = PreviewConversion{Action: "none"}
			fetchDirect()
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

	return r.finalizePreparedNodes(in.Plan, subj, liveRule, rawNodes, inputHardCap, convView, subDNS, subDNSStatus, subDNSReason, intentSpec, loadedScripts, backends, admitPolicy, in.Now)
}

// PrepareWithLocalNodes prepares an M09 ResolvedPlan using already-parsed local synthetic nodes
// strictly for offline local-input workflows (enforcing unified NodePolicy, input hard cap,
// live M07 auth, RE2 filters, index mapping, post-filter caps, and pre-ready compilation).
func (r *Resolver) PrepareWithLocalNodes(ctx context.Context, in PrepareLocalInput) *PreparedPlan {
	if ctx == nil {
		ctx = context.Background()
	}
	subj, liveRule, rej := r.validatePrepareGate(ctx, in.Plan, in.Actor, in.Reader, in.Now)
	if rej != nil {
		return rej
	}
	backends, replayStore, idemSecret, admitPolicy := r.resolvePrepareRuntime(in.Backends, in.Store, in.IdemSecret, in.AdmitPolicy)

	// M15 Fail-Closed controlled script validation STRICTLY BEFORE node processing!
	loadedScripts, scriptErr := r.loadPlanScripts(in.Plan.private.resolvedChecks, admitPolicy)
	if scriptErr != nil {
		return r.rejectPrepared(in.Plan, StatusBlocked, scriptErr.Code, "blocker", "checks", scriptErr.Message)
	}

	localDigest := hashLocalNodes(in.LocalNodes)
	intentSpec := buildPlanIntentSpec(in.Plan, liveRule, importer.SubconverterPolicy{}, localDigest, loadedScripts)

	if idemKey := strings.TrimSpace(in.IdempotencyKey); idemKey != "" && replayStore != nil && len(idemSecret) >= 16 {
		if preRes := r.checkPreFetchIdempotency(ctx, in.Plan, subj, liveRule, intentSpec, idemKey, replayStore, idemSecret); preRes != nil {
			return preRes
		}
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
	return r.finalizePreparedNodes(in.Plan, subj, liveRule, rawNodes, inputHardCap, PreviewConversion{Action: "not_applicable"}, subDNS, subDNSStatus, subDNSReason, intentSpec, loadedScripts, backends, admitPolicy, in.Now)
}

func (r *Resolver) loadPlanScripts(checks []migrate.ResolvedCheckItem, admitPolicy *AdmitPolicy) ([]migrate.LoadedScript, *migrate.ScriptLoadError) {
	pol := r.ScriptLoadPolicy()
	if admitPolicy != nil {
		ap := scriptLoadPolicyFromAdmit(r.catalog, *admitPolicy)
		if ap.ResourcesRoot != "" {
			pol.ResourcesRoot = ap.ResourcesRoot
		}
		if admitPolicy.MaxSingleScriptBytes > 0 {
			pol.MaxSingleScriptBytes = admitPolicy.MaxSingleScriptBytes
		}
		if admitPolicy.MaxTotalScriptBytes > 0 {
			pol.MaxTotalScriptBytes = admitPolicy.MaxTotalScriptBytes
		}
		if admitPolicy.DefaultScriptTimeoutMs > 0 {
			pol.DefaultTimeoutMs = admitPolicy.DefaultScriptTimeoutMs
		}
	}
	return migrate.LoadTaskScripts(r.catalog, checks, pol)
}

func (r *Resolver) resolvePrepareRuntime(
	inBackends BackendRegistry,
	inStore *store.Store,
	inSecret []byte,
	inPolicy *AdmitPolicy,
) (BackendRegistry, *store.Store, []byte, *AdmitPolicy) {
	b, st, sec, pol := r.runtimeBindings()
	if inBackends != nil {
		b = inBackends
	}
	if inStore != nil {
		st = inStore
	}
	if len(inSecret) > 0 {
		sec = append([]byte(nil), inSecret...)
	}
	if inPolicy != nil {
		cp := cloneAdmitPolicy(*inPolicy)
		pol = &cp
	}
	return b, st, sec, pol
}

func (r *Resolver) checkPreFetchIdempotency(
	ctx context.Context,
	plan *ResolvedPlan,
	subj access.ResolvedTelegramSubject,
	liveRule *store.OwnedPrivateRule,
	intentSpec planIntentSpec,
	idemKey string,
	st *store.Store,
	idemSecret []byte,
) *PreparedPlan {
	ownerID := subj.OwnerID
	idemHash := store.HMACHash(idemSecret, "v033-m11-idem", ownerID, idemKey)
	requestHash := computePlanIntentHash(idemSecret, ownerID, intentSpec)

	brief, found, err := st.LookupIdempotency(ctx, ownerID, idemHash, requestHash, nil)
	if err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) {
			pp := r.rejectPrepared(plan, StatusBlocked, "idempotency_conflict", "blocker", "idempotency",
				"相同幂等键对应不同请求语义或来源身份，已拒绝且未发起外部读取")
			pp.private.conflictErr = store.ErrIdempotencyConflict
			pp.private.actor = plan.private.actor
			pp.private.ownerNamespaceID = ownerID
			pp.private.intentSpec = intentSpec
			return pp
		}
		return r.rejectPrepared(plan, StatusBlocked, "idempotency_lookup_error", "blocker", "idempotency",
			"外部读取前幂等状态核查失败，已拒绝且未发起外部读取")
	}
	if !found {
		return nil
	}

	// Already committed! Recover verifiable historical planned & settled costs from SQLite
	// (ZERO external I/O, ZERO re-dispatch, NEVER masquerading current candidate params as historical!).
	costSum, cErr := st.GetTaskCostSummary(ctx, ownerID, brief.ID)
	if cErr != nil {
		return r.rejectPrepared(plan, StatusBlocked, "idempotency_lookup_error", "blocker", "idempotency",
			"已命中历史幂等记录但无法读取持久化成本摘要，已拒绝且未发起外部读取")
	}

	pv := buildHistoricalReplayPreview(plan.preview, r.catalog, costSum, true)
	var privRuleID, privRuleName, privRuleURL string
	if liveRule != nil {
		privRuleID = liveRule.ID
		privRuleName = liveRule.Payload.Name
		privRuleURL = liveRule.Payload.URL
	}
	briefCopy := brief
	return &PreparedPlan{
		preview: pv,
		private: preparedPrivateData{
			actor:               plan.private.actor,
			ownerIdentityID:     subj.IdentityID,
			ownerNamespaceID:    ownerID,
			authRevision:        subj.Revision,
			policyFingerprint:   r.tgAuth.PolicyFingerprint(),
			sourceCategory:      plan.private.sourceCategory,
			sourceURL:           plan.private.sourceURL,
			subStoreAlias:       plan.private.subStoreAlias,
			privateRuleID:       privRuleID,
			privateRuleName:     privRuleName,
			privateRuleURL:      privRuleURL,
			rawCommand:          plan.private.rawCommand,
			selectedBackends:    append([]migrate.StaticBackend(nil), plan.private.selectedBackends...),
			resolvedChecks:      append([]migrate.ResolvedCheckItem(nil), plan.private.resolvedChecks...),
			resolvedSort:        plan.private.resolvedSort,
			template:            plan.private.template,
			ownedRule:           liveRule,
			principal:           subj.Principal,
			dispatchMode:        HistoricalUnavailable,
			intentSpec:          intentSpec,
			replayedTask:        &briefCopy,
			replayedIdemHash:    idemHash,
			replayedRequestHash: requestHash,
		},
	}
}

func normalizeSnapshotDNS(dns importer.SubscriptionDNS) ([]string, string, string) {
	status := strings.TrimSpace(dns.Status)
	if status == "" {
		return nil, "absent", "subscription_dns_missing"
	}
	return append([]string(nil), dns.Servers...), status, dns.Reason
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
	if plan.private.policyFingerprint != "" && r.tgAuth.PolicyFingerprint() != plan.private.policyFingerprint {
		return access.ResolvedTelegramSubject{}, nil, r.rejectPrepared(plan, StatusBlocked, "policy_changed_plan_stale", "blocker", "auth",
			"当前执行策略已发生变化，旧候选计划已失效，请重新 Resolve 预览")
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
	intentSpec planIntentSpec,
	loadedScripts []migrate.LoadedScript,
	backends BackendRegistry,
	admitPolicy *AdmitPolicy,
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

	pv := clonePlanPreview(plan.preview)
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

	priv := preparedPrivateData{
		actor:             plan.private.actor,
		ownerIdentityID:   subj.IdentityID,
		ownerNamespaceID:  subj.OwnerID,
		authRevision:      subj.Revision,
		policyFingerprint: r.tgAuth.PolicyFingerprint(),
		snapshotID:        snapID,
		preparedAt:        prepAt,
		sourceCategory:    plan.private.sourceCategory,
		sourceURL:         plan.private.sourceURL,
		subStoreAlias:     plan.private.subStoreAlias,
		privateRuleID:     privRuleID,
		privateRuleName:   privRuleName,
		privateRuleURL:    privRuleURL,
		rawCommand:        plan.private.rawCommand,
		nodes:             filtered,
		indexMap:          indexMap,
		subDNSServers:     append([]string(nil), subDNS...),
		subDNSStatus:      subDNSStatus,
		subDNSReason:      subDNSReason,
		selectedBackends:  append([]migrate.StaticBackend(nil), plan.private.selectedBackends...),
		resolvedChecks:    append([]migrate.ResolvedCheckItem(nil), plan.private.resolvedChecks...),
		loadedScripts:     append([]migrate.LoadedScript(nil), loadedScripts...),
		resolvedSort:      plan.private.resolvedSort,
		template:          plan.private.template,
		ownedRule:         liveRule,
		principal:         subj.Principal,
		dispatchMode:      pv.Backends.DispatchMode,
		disableSubCvt:     disableSubCvt,
		dnsInject:         dnsInject,
		intentSpec:        intentSpec,
	}

	nodeCount := len(filtered)

	// R02: Compile the FINAL per-backend execution plan BEFORE reporting StatusReady whenever
	// live runtime backends are bound so Preview, Quota, UnitPlans, and Wire Requests are ALL
	// derived from ONE single compiled plan (never re-interpreted inconsistently at Admit!).
	if backends != nil {
		pol := AdmitPolicy{}
		if admitPolicy != nil {
			pol = *admitPolicy
		}
		summaries, execSpecs, backendFPs, compDiags, compErr := compilePlanUnits(
			r.catalog, backends, pol, subj.Principal, &priv, &pv,
		)
		if compErr != nil {
			rejPlan := r.rejectPrepared(plan, StatusBlocked, "unit_plan_compile_failed", "blocker", "runtime",
				"就绪前编译最终执行计划失败，未进入可确认状态")
			if len(compDiags) > 0 {
				// Promote the specific blocker diagnostic(s) so callers see exact cause codes.
				rejPlan.preview.Diagnostics = append(clonePlanPreview(plan.preview).Diagnostics, compDiags...)
				rejPlan.preview.Capabilities.ExecuteReasons = append(rejPlan.preview.Capabilities.ExecuteReasons, compDiags[0].Code)
			}
			return rejPlan
		}

		// Project Preview.Backends.Selected, Preview.UnitPlans, and Preview.Quota directly from compiled units!
		pv.UnitPlans = summaries
		pv.Diagnostics = append(pv.Diagnostics, compDiags...)
		for i, sum := range summaries {
			if i < len(pv.Backends.Selected) {
				pv.Backends.Selected[i].Mode = sum.Mode
				pv.Backends.Selected[i].DownloadTargetKind = sum.DownloadTargetKind
				pv.Backends.Selected[i].ConfiguredDNSCount = sum.ConfiguredDNSCount
				pv.Backends.Selected[i].DNSCount = sum.DNSCount
				pv.Backends.Selected[i].DNSSource = sum.DNSSource
				pv.Backends.Selected[i].DNSExplicitEmpty = sum.DNSExplicitEmpty
				pv.Backends.Selected[i].DNSInjectionApplied = sum.DNSInjectionApplied
				if sum.Mode == "speed" {
					d := sum.DurationS
					t := int64(sum.Threads)
					if pv.Backends.Selected[i].Duration != nil {
						pv.Backends.Selected[i].Duration.Effective = &d
						pv.Backends.Selected[i].Duration.Source = sum.DurationSource
					}
					if pv.Backends.Selected[i].Threads != nil {
						pv.Backends.Selected[i].Threads.Effective = &t
						pv.Backends.Selected[i].Threads.Source = sum.ThreadsSource
					}
				}
			}
		}
		totalNodes, totalWork := sumUnitCosts(summaries)
		totalWork64 := int64(totalWork)
		pv.Quota = PreviewQuota{
			Status:     "estimated_ready",
			NodeCount:  &nodeCount,
			NodeUnits:  &totalNodes,
			WorkUnits:  &totalWork64,
			Conditions: append([]string{"compiled_per_backend_unit_plan", "cost_summed_per_backend_unit", "live_auth_recheck_required_at_admit_and_claim"}, postCapConstraints...),
		}
		priv.compiled = true
		priv.compiledSummaries = summaries
		priv.compiledSpecs = execSpecs
		priv.compiledBackendFPs = backendFPs
	} else {
		// Standalone offline M10 Prepare (no scheduler attached): still compute effective DNS injection
		// and distinguish ConfiguredDNSCount vs effective DNSCount accurately in Preview!
		var tplRT, ruleRT *store.PrivateRuleRuntime
		if priv.template != nil {
			tplRT = priv.template.Runtime
		}
		if priv.ownedRule != nil {
			ruleRT = priv.ownedRule.Payload.Runtime
		}
		var dnsDiags []Diagnostic
		addDiag := func(code, sev, scope, msg string) {
			dnsDiags = append(dnsDiags, Diagnostic{Code: code, Severity: sev, Scope: scope, Message: msg})
		}
		for i, sb := range priv.selectedBackends {
			if i >= len(pv.Backends.Selected) {
				break
			}
			servers, cfgCount, dnsSrc, dnsExplicitEmpty, dnsInjected := resolveUnitDNS(
				sb, scheduler.BackendSpec{}, tplRT, ruleRT, r.catalog.GlobalRuntime,
				priv.dnsInject, priv.subDNSServers, priv.subDNSStatus, priv.subDNSReason,
				addDiag,
			)
			pv.Backends.Selected[i].ConfiguredDNSCount = cfgCount
			pv.Backends.Selected[i].DNSCount = len(servers)
			pv.Backends.Selected[i].DNSSource = dnsSrc
			pv.Backends.Selected[i].DNSExplicitEmpty = dnsExplicitEmpty
			pv.Backends.Selected[i].DNSInjectionApplied = dnsInjected
		}
		pv.Diagnostics = append(pv.Diagnostics, dnsDiags...)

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
	}

	pv.Status = StatusReady
	return &PreparedPlan{
		preview: pv,
		private: priv,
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
	pv.UnitPlans = nil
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

func buildPlanIntentSpec(plan *ResolvedPlan, liveRule *store.OwnedPrivateRule, subcvt importer.SubconverterPolicy, localDigest string, loadedScripts []migrate.LoadedScript) planIntentSpec {
	pv := plan.preview
	srcCat := plan.private.sourceCategory
	var srcIdent string
	switch srcCat {
	case "https_url", "reply_https_url":
		srcIdent = plan.private.sourceURL
	case "private_rule":
		if liveRule != nil {
			srcIdent = liveRule.ID + "\x00" + liveRule.Payload.URL
		} else if plan.private.privateRule != nil {
			srcIdent = plan.private.privateRule.ID + "\x00" + plan.private.privateRule.Payload.URL
		}
	case "substore_alias":
		srcIdent = plan.private.subStoreAlias
	case "reply_document":
		ref := ""
		if plan.private.replyAttachment != nil {
			ref = plan.private.replyAttachment.ID
		}
		srcIdent = ref + "\x00" + localDigest
	default:
		srcIdent = localDigest
	}

	backends := make([]planIntentBackend, 0, len(plan.private.selectedBackends))
	for i, sb := range plan.private.selectedBackends {
		var dur, thr int64
		if i < len(pv.Backends.Selected) {
			if pv.Backends.Selected[i].Duration != nil && pv.Backends.Selected[i].Duration.Effective != nil {
				dur = *pv.Backends.Selected[i].Duration.Effective
			}
			if pv.Backends.Selected[i].Threads != nil && pv.Backends.Selected[i].Threads.Effective != nil {
				thr = *pv.Backends.Selected[i].Threads.Effective
			}
		}
		backends = append(backends, planIntentBackend{
			ID:         sb.ID,
			APIVersion: sb.APIVersion,
			DurationS:  dur,
			Threads:    thr,
		})
	}

	loadedDigestByID := make(map[string]string, len(loadedScripts))
	for _, ls := range loadedScripts {
		loadedDigestByID[ls.ScriptID] = ls.ContentSHA256
	}
	checks := make([]string, 0, len(plan.private.resolvedChecks))
	for _, c := range plan.private.resolvedChecks {
		if c.Engine == "gojajs" {
			id := c.Identifier
			if c.Category == "geo" && c.CanonicalName != "" {
				id = c.CanonicalName
			}
			if dig, ok := loadedDigestByID[id]; ok {
				checks = append(checks, id+":"+dig)
			} else {
				checks = append(checks, id)
			}
		} else if c.CanonicalName != "" {
			checks = append(checks, c.CanonicalName)
		} else {
			checks = append(checks, c.Identifier)
		}
	}

	realtime := pv.Parameters.Realtime.Effective != nil && *pv.Parameters.Realtime.Effective
	noCvt := pv.Parameters.DisableSubCvt.Effective != nil && *pv.Parameters.DisableSubCvt.Effective
	dnsInj := pv.Parameters.DNSInject.Effective != nil && *pv.Parameters.DNSInject.Effective

	subcvtKey := ""
	if subcvt.Enabled && !noCvt && (srcCat == "https_url" || srcCat == "reply_https_url" || srcCat == "private_rule") {
		subcvtKey = fmt.Sprintf("enabled=%v|host=%s|port=%d|target=%s|tpl=%s",
			subcvt.Enabled, subcvt.Host, subcvt.Port, subcvt.Target, subcvt.Template)
	}

	return planIntentSpec{
		CommandKind:       pv.CommandKind,
		CommandRef:        pv.CommandRef,
		TemplateRef:       pv.TemplateRef,
		SourceCategory:    srcCat,
		SourceIdentityRaw: srcIdent,
		IncludeConfigured: pv.Filters.IncludeConfigured,
		IncludeRaw:        plan.private.includePattern,
		ExcludeConfigured: pv.Filters.ExcludeConfigured,
		ExcludeRaw:        plan.private.excludePattern,
		Backends:          backends,
		Checks:            checks,
		Mode:              pv.Checks.Mode,
		SortMode:          string(plan.private.resolvedSort),
		DispatchMode:      pv.Backends.DispatchMode,
		Output:            pv.Parameters.Output.Effective,
		Realtime:          realtime,
		DisableSubCvt:     noCvt,
		DNSInject:         dnsInj,
		SubconverterKey:   subcvtKey,
	}
}

// computePlanIntentHash derives a keyed, non-reversible request_hash binding the owner namespace,
// exact source identity (e.g. distinct HTTPS URLs even if returning identical nodes), filter intent,
// backends, checks, sort, and runtime parameters WITHOUT ever storing plaintext URLs or regexes (R03).
func computePlanIntentHash(secret []byte, ownerID string, spec planIntentSpec) string {
	srcHMAC := store.HMACHash(secret, "v033-src-id", ownerID, spec.SourceCategory, spec.SourceIdentityRaw)
	fltHMAC := store.HMACHash(secret, "v033-filter", ownerID,
		fmt.Sprintf("%v", spec.IncludeConfigured), spec.IncludeRaw,
		fmt.Sprintf("%v", spec.ExcludeConfigured), spec.ExcludeRaw)
	cvtHMAC := ""
	if spec.SubconverterKey != "" {
		cvtHMAC = store.HMACHash(secret, "v033-subcvt", ownerID, spec.SubconverterKey)
	}
	canonical := struct {
		OwnerID         string              `json:"owner_id"`
		CommandKind     CommandKind         `json:"command_kind"`
		CommandRef      string              `json:"command_ref"`
		TemplateRef     string              `json:"template_ref"`
		SourceCategory  string              `json:"source_category"`
		SourceIdentHMAC string              `json:"source_ident_hmac"`
		FilterHMAC      string              `json:"filter_hmac"`
		Backends        []planIntentBackend `json:"backends"`
		Checks          []string            `json:"checks"`
		Mode            string              `json:"mode"`
		SortMode        string              `json:"sort_mode"`
		DispatchMode    string              `json:"dispatch_mode"`
		Output          string              `json:"output"`
		Realtime        bool                `json:"realtime"`
		DisableSubCvt   bool                `json:"disable_sub_cvt"`
		DNSInject       bool                `json:"dns_inject"`
		SubcvtHMAC      string              `json:"subcvt_hmac,omitempty"`
	}{
		OwnerID:         ownerID,
		CommandKind:     spec.CommandKind,
		CommandRef:      spec.CommandRef,
		TemplateRef:     spec.TemplateRef,
		SourceCategory:  spec.SourceCategory,
		SourceIdentHMAC: srcHMAC,
		FilterHMAC:      fltHMAC,
		Backends:        spec.Backends,
		Checks:          spec.Checks,
		Mode:            spec.Mode,
		SortMode:        spec.SortMode,
		DispatchMode:    spec.DispatchMode,
		Output:          spec.Output,
		Realtime:        spec.Realtime,
		DisableSubCvt:   spec.DisableSubCvt,
		DNSInject:       spec.DNSInject,
		SubcvtHMAC:      cvtHMAC,
	}
	b, _ := json.Marshal(canonical)
	return store.HMACHash(secret, "v033-intent", ownerID, string(b))
}

func hashLocalNodes(nodes []miaospeed.RequestNode) string {
	h := sha256.New()
	for _, n := range nodes {
		_, _ = h.Write([]byte(fmt.Sprintf("%d:%s\n%d:%s\n", len(n.Name), n.Name, len(n.Payload), n.Payload)))
	}
	return hex.EncodeToString(h.Sum(nil))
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
