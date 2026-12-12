package command

import (
	"errors"
	"regexp"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	// PreviewSchemaVersion is the schema version of sanitized PlanPreview JSON payloads.
	PreviewSchemaVersion = 1

	// Service & protocol upper bounds enforced on M09 parameter validation (Spec §5.1).
	ProtocolMaxDurationS int64 = 30
	ProtocolMaxThreads   int64 = 32
	LegacyMaxDurationS   int64 = 60

	// DefaultServiceDurationS and DefaultServiceThreads are explicit service fallback defaults
	// when no higher-priority source specifies duration/threads for a speed-capable plan.
	DefaultServiceDurationS int64 = 10
	DefaultServiceThreads   int64 = 1
)

// ResolveStatus is the non-overlapping top-level outcome of M09 Resolve.
type ResolveStatus string

const (
	StatusIgnored        ResolveStatus = "ignored"
	StatusTextOnly       ResolveStatus = "text_only"
	StatusBlocked        ResolveStatus = "blocked"
	StatusUnsupported    ResolveStatus = "unsupported"
	StatusNeedsSelection ResolveStatus = "needs_selection"
	StatusCandidateReady ResolveStatus = "candidate_ready"
	StatusReady          ResolveStatus = "ready"
)

// MissingItem constants in deterministic resolution order (Spec §2).
const (
	MissingSource  = "needs_source"
	MissingBackend = "needs_backend"
	MissingChecks  = "needs_checks"
	MissingSort    = "needs_sort"
)

// CommandKind classifies the resolved command entry family.
type CommandKind string

const (
	CommandKindTest            CommandKind = "test"
	CommandKindSpeed           CommandKind = "speed"
	CommandKindTopo            CommandKind = "topo"
	CommandKindCustomTest      CommandKind = "custom_test"
	CommandKindTextOnly        CommandKind = "text_only"
	CommandKindDeferredBuiltin CommandKind = "deferred_builtin"
	CommandKindUnknown         CommandKind = "unknown"
)

// Diagnostic records a sanitized machine-readable code and explanation (never echoing secrets/URLs/UIDs/regex).
type Diagnostic struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // info | warning | blocker | unsupported
	Scope    string `json:"scope"`    // command | auth | source | backend | checks | sort | filter | runtime | privacy
	Message  string `json:"message"`
}

// CapabilitySummary separates the 4 distinct capabilities mandated by v0.3.3 Spec §1:
// parseable, previewable (candidate plan), executable, and renderable.
type CapabilitySummary struct {
	Parseable      bool     `json:"parseable"`
	Previewable    bool     `json:"previewable"`
	Executable     bool     `json:"executable"`
	Renderable     bool     `json:"renderable"`
	ParseReasons   []string `json:"parse_reasons,omitempty"`
	PreviewReasons []string `json:"preview_reasons,omitempty"`
	ExecuteReasons []string `json:"execute_reasons,omitempty"`
	RenderReasons  []string `json:"render_reasons,omitempty"`
}

// ReplyAttachment describes metadata of one candidate content attached to or quoted in a reply message.
// M09 Resolve inspects ONLY metadata (never reads disk paths or fetches URLs); M10 Prepare handles bounded reads.
type ReplyAttachment struct {
	ID           string // opaque adapter-supplied candidate ID (e.g. "att#0")
	Kind         string // document | text_url | text_nodes | other
	Filename     string // kept strictly in memory, NEVER interpreted as a host filesystem path
	SizeBytes    int64
	HasContent   bool
	URLCount     int
	RawURL       string // private in-memory only; NEVER echoed in Preview
	HasAgeArmor  bool
	HasPlainHTTP bool
	HasDirectURI bool
}

// ReplyContext carries optional reply/quoted message candidates provided by a trusted adapter.
type ReplyContext struct {
	Present     bool
	UseAsSource bool // true when the adapter explicitly marks the reply as the selected source
	Candidates  []ReplyAttachment
}

// SelectionOverrides carries explicit interactive selections confirmed by the user ONLY to fill missing
// items (`needs_source`, `needs_backend`, `needs_checks`, `needs_sort`). Modifying already-decided fields
// must be submitted as a new command input instead.
type SelectionOverrides struct {
	SourceKind string   // private_rule | reply_candidate | substore_alias | https_url
	SourceRef  string   // private in-memory: exact private rule name, candidate ID, substore alias, or https URL
	BackendIDs []string // ordered backend IDs
	Checks     []string // check/script names
	Sort       string   // sort alias or Chinese name
}

// ResolveInput is the trusted in-process input to M09 Resolver.Resolve.
type ResolveInput struct {
	Actor       access.VerifiedTelegramIdentity
	RawText     string
	Reply       ReplyContext
	Selection   SelectionOverrides
	BotUsername string    // optional override; falls back to catalog BotUsername
	Now         time.Time // MUST be zero in production so M07/store reads live UTC time inside SQLite transactions
}

// PreviewSource describes the sanitized source state in PlanPreview (never echoing URLs, rule names, or filenames).
type PreviewSource struct {
	Category        string `json:"category"` // none | private_rule | https_url | reply_document | reply_https_url | substore_alias | plaintext_http_url | direct_proxy_uri | age_encrypted | ambiguous
	Resolved        bool   `json:"resolved"`
	PlaceholderUsed bool   `json:"placeholder_used"`
	CandidateCount  int    `json:"candidate_count"`
	PrivateRuleRef  string `json:"private_rule_ref,omitempty"` // opaque internal ID ref ONLY (e.g. "private_rule:pr_...")
	ReplyRef        string `json:"reply_ref,omitempty"`        // opaque adapter candidate ID ONLY (e.g. "att#0")
	SubStoreAlias   string `json:"substore_alias,omitempty"`   // admin-approved alias ID ONLY
	Status          string `json:"status"`                     // resolved | needs_source | unsupported | blocked
}

// PreviewBackend describes one authorized backend visible in PlanPreview (never exposing address/token/proxy).
type PreviewBackend struct {
	Alias               string        `json:"alias"` // authorized backend ID/alias
	Ref                 string        `json:"ref"`   // e.g. "backend#0"
	APIVersion          int           `json:"api_version"`
	Mode                string        `json:"mode,omitempty"` // ping | speed | preview_only | undetermined
	Hidden              bool          `json:"hidden,omitempty"`
	Duration            *IntParamView `json:"duration,omitempty"`
	Threads             *IntParamView `json:"threads,omitempty"`
	DownloadTargetKind  string        `json:"download_target_kind,omitempty"`
	ConfiguredDNSCount  int           `json:"configured_dns_count,omitempty"` // baseline backend/config DNS count before injection
	DNSCount            int           `json:"dns_count,omitempty"`            // effective wire DNS count (equals compiled UnitPlan & wire packet when ready)
	DNSSource           string        `json:"dns_source,omitempty"`
	DNSExplicitEmpty    bool          `json:"dns_explicit_empty,omitempty"`
	DNSInjectionApplied bool          `json:"dns_injection_applied,omitempty"`
	Constraints         []string      `json:"constraints,omitempty"`
}

// PreviewBackends summarizes backend resolution and candidate options.
type PreviewBackends struct {
	Status       string           `json:"status"` // resolved | needs_backend | blocked | not_applicable
	Source       string           `json:"source"` // query | template | personal_rule | selection | none
	DispatchMode string           `json:"dispatch_mode"`
	Selected     []PreviewBackend `json:"selected"`
	Candidates   []PreviewBackend `json:"candidates,omitempty"`
}

// PreviewCheck describes one rank-sorted check entry using ONLY official reserved names or anonymous script#<index>.
type PreviewCheck struct {
	Identifier      string `json:"identifier"` // builtin:<NAME> or script#<index>
	Category        string `json:"category"`
	Rank            int64  `json:"rank"`
	Executable      bool   `json:"executable"`
	ExecutionStatus string `json:"execution_status"`
}

// PreviewChecks summarizes resolved checks and inferred execution mode.
type PreviewChecks struct {
	Status string         `json:"status"` // resolved | needs_checks | unsupported | blocked | not_applicable
	Source string         `json:"source"` // query | template | personal_rule | entry_default | selection | none
	Mode   string         `json:"mode"`   // ping | speed | preview_only | undetermined | not_applicable
	Items  []PreviewCheck `json:"items"`
}

// PreviewSort summarizes sort resolution and metric compatibility.
type PreviewSort struct {
	Status            string   `json:"status"` // resolved | needs_sort | not_applicable
	Effective         string   `json:"effective,omitempty"`
	Source            string   `json:"source,omitempty"` // query | template | personal_rule | selection | topo_internal | none
	Compatible        bool     `json:"compatible"`
	CompatibleOptions []string `json:"compatible_options,omitempty"`
	GlobalHint        string   `json:"global_hint,omitempty"` // informational only; global runtime.sort never auto-confirms
}

// PreviewFilters reports filter presence, precedence source, and RE2 validity WITHOUT echoing raw regex patterns.
type PreviewFilters struct {
	IncludeConfigured bool   `json:"include_configured"`
	IncludeSource     string `json:"include_source,omitempty"` // positional | query | template | personal_rule
	IncludeValid      bool   `json:"include_valid"`
	ExcludeConfigured bool   `json:"exclude_configured"`
	ExcludeSource     string `json:"exclude_source,omitempty"` // positional | query | template | personal_rule
	ExcludeValid      bool   `json:"exclude_valid"`
}

// IntParamView represents a numeric parameter with requested/effective/source/constraints provenance.
type IntParamView struct {
	Requested   *int64   `json:"requested,omitempty"`
	Effective   *int64   `json:"effective,omitempty"`
	Source      string   `json:"source"`
	Applicable  bool     `json:"applicable"`
	Constraints []string `json:"constraints,omitempty"`
	Diagnostic  string   `json:"diagnostic,omitempty"`
}

// StringParamView represents a non-sensitive enum/string preference with provenance.
type StringParamView struct {
	Requested  string `json:"requested,omitempty"`
	Effective  string `json:"effective,omitempty"`
	Source     string `json:"source"`
	Applicable bool   `json:"applicable"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

// BoolParamView represents a boolean option with provenance.
type BoolParamView struct {
	Requested  *bool  `json:"requested,omitempty"`
	Effective  *bool  `json:"effective,omitempty"`
	Source     string `json:"source"`
	Applicable bool   `json:"applicable"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

// PreviewParameters summarizes resolved non-sensitive parameter provenance and constraints.
type PreviewParameters struct {
	Duration      IntParamView    `json:"duration"`
	Threads       IntParamView    `json:"threads"`
	Output        StringParamView `json:"output"`
	Realtime      BoolParamView   `json:"realtime"`
	DisableSubCvt BoolParamView   `json:"disable_subconverter"`
	DNSInject     BoolParamView   `json:"dns_inject"`
}

// PreviewFullIP carries the live M07 full-IP decision diagnostic (never printing real IPs).
type PreviewFullIP struct {
	Evaluated  bool   `json:"evaluated"`
	Eligible   bool   `json:"eligible"`
	ReasonCode string `json:"reason_code,omitempty"`
}

// PreviewQuota reports quota status; before M10 Prepare fetches nodes, counts/costs are explicitly unknown (nil), NEVER 0.
// On historical replay, NodeUnits/WorkUnits carry original planned cost, Settled* carry settled cost from SQLite quota_units,
// and ReplayAdded* explicitly report 0/0.
type PreviewQuota struct {
	Status               string   `json:"status"` // unknown_before_prepare | estimated_ready | replayed_committed | not_applicable
	NodeCount            *int     `json:"node_count"`
	NodeUnits            *int     `json:"node_units"`
	WorkUnits            *int64   `json:"work_units"`
	SettledNodeUnits     *int     `json:"settled_node_units,omitempty"`
	SettledWorkUnits     *int64   `json:"settled_work_units,omitempty"`
	ReplayAddedNodeUnits *int     `json:"replay_added_node_units,omitempty"`
	ReplayAddedWorkUnits *int64   `json:"replay_added_work_units,omitempty"`
	Conditions           []string `json:"conditions,omitempty"`
}

// PreviewConversion summarizes the controlled external subconverter decision without echoing URLs.
type PreviewConversion struct {
	Action     string `json:"action"` // none | skipped_nocvt | skipped_has_target | converted | not_applicable
	ReasonCode string `json:"reason_code,omitempty"`
}

// PreviewPreparedNodes summarizes the immutable M10 node snapshot after input-cap validation,
// RE2 include/exclude filtering, and post-filter limit enforcement.
// Raw node names containing unsafe markers/IPs/domains/URLs are replaced by store.SanitizeDisplayAlias.
type PreviewPreparedNodes struct {
	RawCount        int               `json:"raw_count"`
	FilteredCount   int               `json:"filtered_count"`
	InputHardLimit  int               `json:"input_hard_limit"`
	PostFilterLimit int               `json:"post_filter_limit,omitempty"`
	OriginalIndices []int             `json:"original_indices"`
	DisplayAliases  []string          `json:"display_aliases"`
	Conversion      PreviewConversion `json:"conversion"`
}

// PreviewTextReply summarizes a `text_only` command's static reply without echoing raw config text
// (which might contain URLs or sensitive strings) into loggable sanitized PlanPreview JSON.
// Business adapters retrieve the actual reply text via ResolvedPlan.TextReplyContent().
type PreviewTextReply struct {
	Configured bool `json:"configured"`
	ByteLength int  `json:"byte_length"`
}

// PlanPreview is the strictly sanitized public projection returned by ResolvedPlan.Preview().
// It NEVER contains raw Telegram UIDs, private rule names, raw user commands, subscription URLs,
// raw static text bodies, unknown config values, regex patterns, node plaintexts, IPs, DNS server
// addresses, credentials, or JS script source code.
type PlanPreview struct {
	SchemaVersion int                   `json:"schema_version"`
	Status        ResolveStatus         `json:"status"`
	MissingItems  []string              `json:"missing_items"`
	OwnerID       string                `json:"owner_id,omitempty"` // opaque internal "tg:<id>" ONLY
	AuthRevision  int64                 `json:"auth_revision,omitempty"`
	CommandKind   CommandKind           `json:"command_kind"`
	CommandRef    string                `json:"command_ref,omitempty"`
	TemplateRef   string                `json:"template_ref,omitempty"`
	SnapshotRef   string                `json:"snapshot_ref,omitempty"` // opaque internal "snap_..." ONLY (never a credential)
	Source        PreviewSource         `json:"source"`
	PreparedNodes *PreviewPreparedNodes `json:"prepared_nodes,omitempty"`
	Backends      PreviewBackends       `json:"backends"`
	UnitPlans     []UnitPlanSummary     `json:"unit_plans,omitempty"` // compiled final per-backend plans before ready (R02)
	Checks        PreviewChecks         `json:"checks"`
	Sort          PreviewSort           `json:"sort"`
	Filters       PreviewFilters        `json:"filters"`
	Parameters    PreviewParameters     `json:"parameters"`
	FullIP        PreviewFullIP         `json:"full_ip"`
	Quota         PreviewQuota          `json:"quota"`
	Capabilities  CapabilitySummary     `json:"capabilities"`
	Diagnostics   []Diagnostic          `json:"diagnostics"`
	TextReply     *PreviewTextReply     `json:"text_reply,omitempty"`
}

// resolvedPrivateData holds sensitive execution-only fields strictly inside ResolvedPlan.
// It is unexported and never reachable by JSON serialization.
type resolvedPrivateData struct {
	actor             access.VerifiedTelegramIdentity
	rawText           string
	rawCommand        string
	hasTextReply      bool
	textReplyBody     string
	sourceCategory    string
	sourceURL         string
	privateRule       *store.OwnedPrivateRule
	replyAttachment   *ReplyAttachment
	subStoreAlias     string
	includePattern    string
	excludePattern    string
	includeRegex      *regexp.Regexp
	excludeRegex      *regexp.Regexp
	selectedBackends  []migrate.StaticBackend
	resolvedChecks    []migrate.ResolvedCheckItem
	resolvedSort      SortMode
	template          *migrate.StaticTemplate
	principal         *access.Principal
	ownerIdentityID   string
	ownerNamespaceID  string
	authRevision      int64
	policyFingerprint string
	cleared           bool
}

// ResolvedPlan is the in-process output of M09 Resolve combining a sanitized public projection
// with unexported private execution state for M10 Prepare.
// Direct JSON marshaling is explicitly prohibited to prevent accidental secret leakage (Spec §2).
type ResolvedPlan struct {
	preview PlanPreview
	private resolvedPrivateData
}

// MarshalJSON always returns an error so callers can never accidentally serialize private execution fields.
func (p *ResolvedPlan) MarshalJSON() ([]byte, error) {
	return nil, errors.New("command: ResolvedPlan holds private execution data and cannot be JSON-serialized directly; call Preview()")
}

func clonePlanPreview(src PlanPreview) PlanPreview {
	cp := src
	cp.MissingItems = append([]string{}, src.MissingItems...)
	if src.PreparedNodes != nil {
		pn := *src.PreparedNodes
		pn.OriginalIndices = append([]int{}, src.PreparedNodes.OriginalIndices...)
		pn.DisplayAliases = append([]string{}, src.PreparedNodes.DisplayAliases...)
		cp.PreparedNodes = &pn
	}
	cp.Backends.Selected = clonePreviewBackends(src.Backends.Selected)
	cp.Backends.Candidates = clonePreviewBackends(src.Backends.Candidates)
	if src.UnitPlans != nil {
		cp.UnitPlans = make([]UnitPlanSummary, len(src.UnitPlans))
		for i, up := range src.UnitPlans {
			uCopy := up
			if up.Matrices != nil {
				uCopy.Matrices = append([]string{}, up.Matrices...)
			}
			cp.UnitPlans[i] = uCopy
		}
	}
	cp.Checks.Items = append([]PreviewCheck{}, src.Checks.Items...)
	cp.Sort.CompatibleOptions = append([]string{}, src.Sort.CompatibleOptions...)
	cp.Parameters.Duration = cloneIntParamView(src.Parameters.Duration)
	cp.Parameters.Threads = cloneIntParamView(src.Parameters.Threads)
	cp.Parameters.Realtime = cloneBoolParamView(src.Parameters.Realtime)
	cp.Parameters.DisableSubCvt = cloneBoolParamView(src.Parameters.DisableSubCvt)
	cp.Parameters.DNSInject = cloneBoolParamView(src.Parameters.DNSInject)
	cp.Quota.NodeCount = cloneIntPtr(src.Quota.NodeCount)
	cp.Quota.NodeUnits = cloneIntPtr(src.Quota.NodeUnits)
	cp.Quota.WorkUnits = cloneInt64Ptr(src.Quota.WorkUnits)
	cp.Quota.SettledNodeUnits = cloneIntPtr(src.Quota.SettledNodeUnits)
	cp.Quota.SettledWorkUnits = cloneInt64Ptr(src.Quota.SettledWorkUnits)
	cp.Quota.ReplayAddedNodeUnits = cloneIntPtr(src.Quota.ReplayAddedNodeUnits)
	cp.Quota.ReplayAddedWorkUnits = cloneInt64Ptr(src.Quota.ReplayAddedWorkUnits)
	cp.Quota.Conditions = append([]string{}, src.Quota.Conditions...)
	cp.Capabilities.ParseReasons = append([]string{}, src.Capabilities.ParseReasons...)
	cp.Capabilities.PreviewReasons = append([]string{}, src.Capabilities.PreviewReasons...)
	cp.Capabilities.ExecuteReasons = append([]string{}, src.Capabilities.ExecuteReasons...)
	cp.Capabilities.RenderReasons = append([]string{}, src.Capabilities.RenderReasons...)
	cp.Diagnostics = append([]Diagnostic{}, src.Diagnostics...)
	if src.TextReply != nil {
		tr := *src.TextReply
		cp.TextReply = &tr
	}
	if cp.MissingItems == nil {
		cp.MissingItems = []string{}
	}
	if cp.Backends.Selected == nil {
		cp.Backends.Selected = []PreviewBackend{}
	}
	if cp.Checks.Items == nil {
		cp.Checks.Items = []PreviewCheck{}
	}
	if cp.Diagnostics == nil {
		cp.Diagnostics = []Diagnostic{}
	}
	return cp
}

// Preview returns a deep-copied, strictly sanitized public summary safe for JSON serialization and display.
func (p *ResolvedPlan) Preview() PlanPreview {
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

func clonePreviewBackends(in []PreviewBackend) []PreviewBackend {
	if in == nil {
		return nil
	}
	out := make([]PreviewBackend, len(in))
	for i, b := range in {
		cp := b
		if b.Duration != nil {
			v := cloneIntParamView(*b.Duration)
			cp.Duration = &v
		}
		if b.Threads != nil {
			v := cloneIntParamView(*b.Threads)
			cp.Threads = &v
		}
		if b.Constraints != nil {
			cp.Constraints = append([]string{}, b.Constraints...)
		}
		out[i] = cp
	}
	return out
}

func cloneIntParamView(v IntParamView) IntParamView {
	cp := v
	cp.Requested = cloneInt64Ptr(v.Requested)
	cp.Effective = cloneInt64Ptr(v.Effective)
	if v.Constraints != nil {
		cp.Constraints = append([]string{}, v.Constraints...)
	}
	return cp
}

func cloneBoolParamView(v BoolParamView) BoolParamView {
	cp := v
	if v.Requested != nil {
		b := *v.Requested
		cp.Requested = &b
	}
	if v.Effective != nil {
		b := *v.Effective
		cp.Effective = &b
	}
	return cp
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// Status returns the top-level ResolveStatus of the plan.
func (p *ResolvedPlan) Status() ResolveStatus {
	if p == nil {
		return StatusBlocked
	}
	return p.preview.Status
}

// TextReplyContent returns the configured static reply text for a `text_only` command
// for direct chat delivery, strictly separated from the loggable sanitized PlanPreview.
// Returns ("", false) for all non-text_only plans or after ClearSensitive().
func (p *ResolvedPlan) TextReplyContent() (string, bool) {
	if p == nil || p.preview.Status != StatusTextOnly || !p.private.hasTextReply {
		return "", false
	}
	return p.private.textReplyBody, true
}

// ClearSensitive wipes private execution references when a plan is cancelled, expired, or finalized (Spec §2).
func (p *ResolvedPlan) ClearSensitive() {
	if p == nil {
		return
	}
	p.private = resolvedPrivateData{cleared: true}
}
