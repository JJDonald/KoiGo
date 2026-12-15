package command

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/task"
)

var (
	ErrPlanNotReady      = errors.New("command: prepared plan is not ready or has been cleared")
	ErrPlanOwnerMismatch = errors.New("command: caller identity does not match plan owner")
	ErrPlanStale         = errors.New("command: plan is stale; re-resolve and re-preview required")
	ErrIdempotencyEmpty  = errors.New("command: idempotency key is required for Admit")
	ErrUnitPlanRejected  = errors.New("command: one or more target backends cannot host the plan")
)

// BackendRegistry provides read-only lookup of live registered scheduler backends so Prepare
// can compile the final execution plan before returning StatusReady (R02).
// *scheduler.Scheduler implements BackendRegistry directly.
type BackendRegistry interface {
	Backend(id string) (*scheduler.BackendRuntime, bool)
}

// AdmitPolicy holds server-approved candidate allowlists for Ping URLs, STUN URLs, Download
// targets, and controlled gojajs script loading boundaries (Spec §5.1, v0.3.5 §2.1).
type AdmitPolicy struct {
	ApprovedPingURLs       []string
	ApprovedSTUNURLs       []string
	ApprovedDownloadURLs   []string
	AllowDynamicAll        bool // only permitted on API v1 when candidates exist; ALWAYS forbidden on API v2
	DefaultPingURL         string
	DefaultDownloadURL     string
	ResourcesRoot          string // explicit local read-only root for verified gojajs file scripts
	MaxSingleScriptBytes   int64  // default 256 KiB when <= 0
	MaxTotalScriptBytes    int64  // default 1 MiB when <= 0
	DefaultScriptTimeoutMs uint64 // default 10000ms when 0
}

func scriptLoadPolicyFromAdmit(catalog *migrate.StaticCatalog, policy AdmitPolicy) migrate.ScriptLoadPolicy {
	root := strings.TrimSpace(policy.ResourcesRoot)
	if root == "" && catalog != nil {
		root = strings.TrimSpace(catalog.ResourcesRoot)
	}
	return migrate.ScriptLoadPolicy{
		ResourcesRoot:        root,
		MaxSingleScriptBytes: policy.MaxSingleScriptBytes,
		MaxTotalScriptBytes:  policy.MaxTotalScriptBytes,
		DefaultTimeoutMs:     policy.DefaultScriptTimeoutMs,
	}
}

func cloneAdmitPolicy(p AdmitPolicy) AdmitPolicy {
	cp := p
	cp.ApprovedPingURLs = append([]string(nil), p.ApprovedPingURLs...)
	cp.ApprovedSTUNURLs = append([]string(nil), p.ApprovedSTUNURLs...)
	cp.ApprovedDownloadURLs = append([]string(nil), p.ApprovedDownloadURLs...)
	return cp
}

// HistoricalUnavailable explicitly labels unpersisted runtime execution details on a cross-snapshot
// historical replay so current candidate config values NEVER masquerade as historical execution values (R03).
const HistoricalUnavailable = "unavailable_historical_replay"

// UnitPlanSummary is the strictly sanitized per-backend execution plan summary safe for Preview/audit.
// It NEVER exposes raw DNS IP addresses, raw download/ping/STUN URLs, credentials, or raw nodes.
type UnitPlanSummary struct {
	BackendAlias          string   `json:"backend_alias"`
	BackendRef            string   `json:"backend_ref"`
	APIVersion            int      `json:"api_version,omitempty"`
	Mode                  string   `json:"mode"`
	Matrices              []string `json:"matrices,omitempty"`
	DurationS             int64    `json:"duration_s,omitempty"`
	DurationSource        string   `json:"duration_source"`
	Threads               uint     `json:"threads,omitempty"`
	ThreadsSource         string   `json:"threads_source"`
	DownloadTargetKind    string   `json:"download_target_kind"`
	DownloadSource        string   `json:"download_source"`
	PingTargetSource      string   `json:"ping_target_source"`
	PingAverageOver       uint16   `json:"ping_average_over,omitempty"`
	PingAverageSource     string   `json:"ping_average_source"`
	STUNSource            string   `json:"stun_source"`
	STUNConfigured        bool     `json:"stun_configured"`
	TaskRetry             uint     `json:"task_retry,omitempty"`
	TaskRetrySource       string   `json:"task_retry_source"`
	TaskTimeoutMs         uint     `json:"task_timeout_ms,omitempty"`
	TaskTimeoutSource     string   `json:"task_timeout_source"`
	ConfiguredDNSCount    int      `json:"configured_dns_count,omitempty"` // baseline backend/config DNS count before injection
	DNSCount              int      `json:"dns_count,omitempty"`            // effective wire DNS count
	DNSSource             string   `json:"dns_source"`
	DNSExplicitEmpty      bool     `json:"dns_explicit_empty,omitempty"`
	DNSInjectionApplied   bool     `json:"dns_injection_applied,omitempty"`
	NodeCost              int      `json:"node_cost"`
	WorkCost              int      `json:"work_cost"`
	QuotaState            string   `json:"quota_state,omitempty"` // reserved | used | released (populated on historical replay)
	SortMode              string   `json:"sort_mode,omitempty"`
	SortSource            string   `json:"sort_source"`
	DispatchMode          string   `json:"dispatch_mode"`
	HistoricalSummaryOnly bool     `json:"historical_summary_only,omitempty"` // true when recovered from SQLite after snapshot clear
}

// AdmitPlanInput submits an internally constructed M10 PreparedPlan to the shared Scheduler/Store.
type AdmitPlanInput struct {
	Prepared       *PreparedPlan
	Actor          access.VerifiedTelegramIdentity
	IdempotencyKey string
	Now            time.Time        // MUST be zero in production -> live UTC inside SQLite write tx!
	NowFunc        func() time.Time // optional clock callback for deterministic lock-wait tests
}

// AdmitPlanResult is the sanitized admission response linking Preview, UnitPlans, and SQLite Task/Units.
// TotalNodeUnits/TotalWorkUnits always report the task's original planned cost; on replay,
// Settled* report persisted used cost and ReplayAdded* explicitly report 0/0.
type AdmitPlanResult struct {
	Replayed             bool              `json:"replayed"`
	Task                 store.TaskBrief   `json:"task"`
	UnitIDs              []string          `json:"unit_ids,omitempty"`
	DispatchMode         string            `json:"dispatch_mode"`
	TotalNodeUnits       int               `json:"total_node_units"`
	TotalWorkUnits       int               `json:"total_work_units"`
	SettledNodeUnits     *int              `json:"settled_node_units,omitempty"`
	SettledWorkUnits     *int              `json:"settled_work_units,omitempty"`
	ReplayAddedNodeUnits *int              `json:"replay_added_node_units,omitempty"`
	ReplayAddedWorkUnits *int              `json:"replay_added_work_units,omitempty"`
	UnitPlans            []UnitPlanSummary `json:"unit_plans"`
	Diagnostics          []Diagnostic      `json:"diagnostics,omitempty"`
	Preview              PlanPreview       `json:"preview"`
}

// Admitter verifies compiled M10 PreparedPlans against live M07 policy/auth and live backend configs,
// enforces owner-isolated idempotency, and atomically admits them into the shared v0.2 Scheduler & Store (M11).
type Admitter struct {
	catalog    *migrate.StaticCatalog
	tgAuth     *access.TelegramAuthorizer
	keys       *store.CryptoKeyRing
	sched      *scheduler.Scheduler
	store      *store.Store
	idemSecret []byte
	policy     AdmitPolicy
}

// NewAdmitter creates an M11 Admitter bound to the existing shared Scheduler and Store (no duplicate queue/writer).
func NewAdmitter(
	catalog *migrate.StaticCatalog,
	tgAuth *access.TelegramAuthorizer,
	keys *store.CryptoKeyRing,
	sched *scheduler.Scheduler,
	st *store.Store,
	idemSecret []byte,
	policy AdmitPolicy,
) (*Admitter, error) {
	if catalog == nil {
		return nil, errors.New("command: static catalog is required for Admitter")
	}
	if tgAuth == nil || keys == nil {
		return nil, errors.New("command: M07 TelegramAuthorizer and CryptoKeyRing are required for Admitter")
	}
	if sched == nil || st == nil {
		return nil, errors.New("command: shared Scheduler and Store are required for Admitter")
	}
	if len(idemSecret) < 16 {
		return nil, errors.New("command: idemSecret must be at least 16 bytes")
	}
	secCopy := make([]byte, len(idemSecret))
	copy(secCopy, idemSecret)
	return &Admitter{
		catalog:    catalog,
		tgAuth:     tgAuth,
		keys:       keys,
		sched:      sched,
		store:      st,
		idemSecret: secCopy,
		policy:     cloneAdmitPolicy(policy),
	}, nil
}

// LookupCommittedByKey looks up an already-committed owner-scoped task strictly by logical
// idempotency key using the Admitter's exact HMAC domain for commit-unknown reconciliation (§3.2).
func (a *Admitter) LookupCommittedByKey(ctx context.Context, ownerID, idemKey string) (store.TaskBrief, bool, error) {
	if a == nil || a.store == nil || len(a.idemSecret) < 16 {
		return store.TaskBrief{}, false, nil
	}
	ownerID = strings.TrimSpace(ownerID)
	idemKey = strings.TrimSpace(idemKey)
	if ownerID == "" || idemKey == "" {
		return store.TaskBrief{}, false, nil
	}
	idemHash := store.HMACHash(a.idemSecret, "v033-m11-idem", ownerID, idemKey)
	return a.store.FindTaskByIdemHash(ctx, ownerID, idemHash)
}

// Prepare executes M10 Prepare with this Admitter's live Scheduler BackendRegistry, AdmitPolicy,
// SQLite Store, and HMAC secret automatically wired in so:
//   - Already-committed idempotent requests replay BEFORE external network I/O (R03), and
//   - Final per-backend UnitPlans are compiled BEFORE StatusReady so Preview == Execution (R02).
func (a *Admitter) Prepare(ctx context.Context, resolver *Resolver, in PrepareInput) *PreparedPlan {
	if resolver == nil {
		return (&Resolver{}).rejectPrepared(in.Plan, StatusBlocked, "resolver_missing", "blocker", "command", "缺少 Resolver 实例")
	}
	if in.Backends == nil {
		in.Backends = a.sched
	}
	if in.AdmitPolicy == nil {
		p := cloneAdmitPolicy(a.policy)
		in.AdmitPolicy = &p
	}
	if in.Store == nil {
		in.Store = a.store
	}
	if len(in.IdemSecret) == 0 {
		in.IdemSecret = a.idemSecret
	}
	return resolver.Prepare(ctx, in)
}

// PrepareWithLocalNodes executes local-node Prepare with this Admitter's runtime context automatically wired in.
func (a *Admitter) PrepareWithLocalNodes(ctx context.Context, resolver *Resolver, in PrepareLocalInput) *PreparedPlan {
	if resolver == nil {
		return (&Resolver{}).rejectPrepared(in.Plan, StatusBlocked, "resolver_missing", "blocker", "command", "缺少 Resolver 实例")
	}
	if in.Backends == nil {
		in.Backends = a.sched
	}
	if in.AdmitPolicy == nil {
		p := cloneAdmitPolicy(a.policy)
		in.AdmitPolicy = &p
	}
	if in.Store == nil {
		in.Store = a.store
	}
	if len(in.IdemSecret) == 0 {
		in.IdemSecret = a.idemSecret
	}
	return resolver.PrepareWithLocalNodes(ctx, in)
}

// BuildUnitPlans returns the compiled per-backend UnitPlans for a ready PreparedPlan.
// When prepared was already compiled before StatusReady (R02), BuildUnitPlans verifies that live
// backend & AdmitPolicy configuration has not drifted and returns the exact compiled units without
// silent re-interpretation.
func (a *Admitter) BuildUnitPlans(prepared *PreparedPlan) ([]UnitPlanSummary, []scheduler.UnitExecutionSpec, []Diagnostic, error) {
	if prepared == nil || prepared.IsCleared() || prepared.Status() != StatusReady {
		return nil, nil, nil, ErrPlanNotReady
	}
	priv := &prepared.private
	if priv.compiled {
		if diags, err := a.verifyCompiledPlanFreshness(priv); err != nil {
			return nil, nil, diags, err
		}
		return cloneUnitSummaries(priv.compiledSummaries), cloneUnitExecSpecs(priv.compiledSpecs), nil, nil
	}
	pv := prepared.preview
	summaries, specs, _, diags, err := compilePlanUnits(a.catalog, a.sched, a.policy, priv.principal, priv, &pv)
	return summaries, specs, diags, err
}

func (a *Admitter) verifyCompiledPlanFreshness(priv *preparedPrivateData) ([]Diagnostic, error) {
	if len(priv.compiledSpecs) != len(priv.selectedBackends) || len(priv.compiledBackendFPs) != len(priv.selectedBackends) {
		return nil, ErrPlanStale
	}
	for idx, sb := range priv.selectedBackends {
		br, ok := a.sched.Backend(sb.ID)
		if !ok {
			return []Diagnostic{{
				Code:     "plan_stale_backend_removed",
				Severity: "blocker",
				Scope:    "backend",
				Message:  fmt.Sprintf("后端 %s 已从调度器注销，旧计划失效，请重新预览", sb.Ref),
			}}, ErrPlanStale
		}
		if backendConfigFingerprint(br.Spec, a.policy) != priv.compiledBackendFPs[idx] {
			return []Diagnostic{{
				Code:     "plan_stale_backend_config_changed",
				Severity: "blocker",
				Scope:    "backend",
				Message:  fmt.Sprintf("后端 %s 运行配置或服务端许可清单在准备后已变更，旧计划失效，拒绝静默改写", sb.Ref),
			}}, ErrPlanStale
		}
	}
	return nil, nil
}

// compilePlanUnits is the SINGLE source of truth compiling per-backend UnitExecutionSpec and
// UnitPlanSummary from a resolved+filtered snapshot against live BackendRegistry & AdmitPolicy (R02).
func compilePlanUnits(
	catalog *migrate.StaticCatalog,
	backends BackendRegistry,
	policy AdmitPolicy,
	principal *access.Principal,
	priv *preparedPrivateData,
	preview *PlanPreview,
) ([]UnitPlanSummary, []scheduler.UnitExecutionSpec, []string, []Diagnostic, error) {
	if priv == nil || len(priv.nodes) == 0 || len(priv.selectedBackends) == 0 || len(priv.resolvedChecks) == 0 {
		return nil, nil, nil, nil, ErrPlanNotReady
	}

	var diags []Diagnostic
	addDiag := func(code, sev, scope, msg string) {
		diags = append(diags, Diagnostic{Code: code, Severity: sev, Scope: scope, Message: msg})
	}

	// Compile ordered executable Miaospeed matrices and verified gojajs scripts once
	// (identical across all backends, preserving unified rank order!).
	matrices, wireScripts, scriptManifests, hasDownload, hasUDP, scriptErr, err := compileExecutableMatrices(
		catalog, priv.resolvedChecks, priv.loadedScripts, policy,
	)
	if scriptErr != nil {
		addDiag(scriptErr.Code, "blocker", "checks", scriptErr.Message)
		return nil, nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, scriptErr)
	}
	if err != nil {
		addDiag("unit_matrix_not_executable", "blocker", "checks", "计划包含当前阶段不可执行的检测项，拒绝删项冒充成功")
		return nil, nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, err)
	}
	unitMode := task.ModePing
	if hasDownload {
		unitMode = task.ModeSpeed
	}
	matrixNames := make([]string, len(matrices))
	for i, m := range matrices {
		if m.Type == miaospeed.MatrixScriptTest && m.Params != "" {
			matrixNames[i] = string(m.Type) + ":" + m.Params
		} else {
			matrixNames[i] = string(m.Type)
		}
	}

	var tplRT, ruleRT, globalRT *store.PrivateRuleRuntime
	if priv.template != nil {
		tplRT = priv.template.Runtime
	}
	if priv.ownedRule != nil {
		ruleRT = priv.ownedRule.Payload.Runtime
	}
	globalRT = catalog.GlobalRuntime

	summaries := make([]UnitPlanSummary, 0, len(priv.selectedBackends))
	execSpecs := make([]scheduler.UnitExecutionSpec, 0, len(priv.selectedBackends))
	backendFPs := make([]string, 0, len(priv.selectedBackends))
	nodeCount := len(priv.nodes)
	isAdmin := principal != nil && principal.Role == "admin"

	for idx, sb := range priv.selectedBackends {
		br, ok := backends.Backend(sb.ID)
		if !ok {
			addDiag("backend_not_registered", "blocker", "backend", fmt.Sprintf("后端 %s 未在调度器注册表中启用，不静默执行子集", sb.Ref))
			return nil, nil, nil, diags, fmt.Errorf("%w: backend %s not registered", ErrUnitPlanRejected, sb.Ref)
		}
		if int(br.Spec.APIVersion) != sb.APIVersion {
			addDiag("plan_stale_backend_config", "blocker", "backend", fmt.Sprintf("后端 %s 协议版本配置已变更，旧计划失效", sb.Ref))
			return nil, nil, nil, diags, ErrPlanStale
		}
		if _, modeOK := br.Modes[unitMode]; !modeOK {
			addDiag("backend_mode_unsupported", "blocker", "backend", fmt.Sprintf("后端 %s 未授权或不支持 %s 模式，不静默改投", sb.Ref, unitMode))
			return nil, nil, nil, diags, fmt.Errorf("%w: backend %s does not support mode %s", ErrUnitPlanRejected, sb.Ref, unitMode)
		}
		if hasUDP && !br.Spec.SupportsUDP {
			addDiag("backend_udp_unsupported", "blocker", "backend", fmt.Sprintf("后端 %s 未声明 UDP_TYPE 能力，拒绝悄悄移除 UDP 项或运行子集", sb.Ref))
			return nil, nil, nil, diags, fmt.Errorf("%w: backend %s lacks UDP support", ErrUnitPlanRejected, sb.Ref)
		}

		// 1. Duration & Threads (per-backend + tightest upper bound verification against current principal & backend Spec!).
		var effDur int64
		var durSrc string
		var effThr uint
		var thrSrc string
		if unitMode == task.ModeSpeed {
			if idx >= len(preview.Backends.Selected) ||
				preview.Backends.Selected[idx].Duration == nil ||
				preview.Backends.Selected[idx].Duration.Effective == nil ||
				preview.Backends.Selected[idx].Threads == nil ||
				preview.Backends.Selected[idx].Threads.Effective == nil {
				return nil, nil, nil, diags, ErrPlanNotReady
			}
			effDur = *preview.Backends.Selected[idx].Duration.Effective
			durSrc = preview.Backends.Selected[idx].Duration.Source
			effThr = uint(*preview.Backends.Selected[idx].Threads.Effective)
			thrSrc = preview.Backends.Selected[idx].Threads.Source

			maxDur := ProtocolMaxDurationS
			if principal != nil && principal.MaxDownloadDurationS > 0 && principal.MaxDownloadDurationS < maxDur {
				maxDur = principal.MaxDownloadDurationS
			}
			if br.Spec.MaxDownloadDurationS > 0 && br.Spec.MaxDownloadDurationS < maxDur {
				maxDur = br.Spec.MaxDownloadDurationS
			}
			maxDur, _ = tightenDurationCap(maxDur, nil, isAdmin, tplRT, "template")
			maxDur, _ = tightenDurationCap(maxDur, nil, isAdmin, ruleRT, "personal_rule")
			maxDur, _ = tightenDurationCap(maxDur, nil, isAdmin, sb.Option, "backend_option")
			maxDur, _ = tightenDurationCap(maxDur, nil, isAdmin, globalRT, "global")
			if effDur <= 0 || effDur > maxDur {
				addDiag("duration_exceeds_policy_limit", "blocker", "runtime", fmt.Sprintf("后端 %s 时长 %ds 超出允许上限 %ds，拒绝静默截断", sb.Ref, effDur, maxDur))
				return nil, nil, nil, diags, fmt.Errorf("%w: duration exceeds limit", ErrUnitPlanRejected)
			}

			maxThr := ProtocolMaxThreads
			if principal != nil && principal.MaxDownloadThreads > 0 && int64(principal.MaxDownloadThreads) < maxThr {
				maxThr = int64(principal.MaxDownloadThreads)
			}
			if br.Spec.MaxDownloadThreads > 0 && int64(br.Spec.MaxDownloadThreads) < maxThr {
				maxThr = int64(br.Spec.MaxDownloadThreads)
			}
			maxThr, _ = tightenThreadsCap(maxThr, nil, isAdmin, tplRT, "template")
			maxThr, _ = tightenThreadsCap(maxThr, nil, isAdmin, ruleRT, "personal_rule")
			maxThr, _ = tightenThreadsCap(maxThr, nil, isAdmin, sb.Option, "backend_option")
			maxThr, _ = tightenThreadsCap(maxThr, nil, isAdmin, globalRT, "global")
			if effThr == 0 || int64(effThr) > maxThr {
				addDiag("threads_exceeds_policy_limit", "blocker", "runtime", fmt.Sprintf("后端 %s 线程 %d 超出允许上限 %d，拒绝静默截断", sb.Ref, effThr, maxThr))
				return nil, nil, nil, diags, fmt.Errorf("%w: threads exceeds limit", ErrUnitPlanRejected)
			}
		} else {
			durSrc = "not_applicable"
			thrSrc = "not_applicable"
		}

		// 2. Ping URL / PingAverageOver / STUN URL / TaskRetry / TaskTimeout.
		pingURL, pingSrc, err := resolveApprovedURLWithPolicy(
			"ping",
			strVal(tplRT, func(rt *store.PrivateRuleRuntime) *string { return rt.PingURL }),
			strVal(ruleRT, func(rt *store.PrivateRuleRuntime) *string { return rt.PingURL }),
			strVal(sb.Option, func(rt *store.PrivateRuleRuntime) *string { return rt.PingURL }),
			strVal(globalRT, func(rt *store.PrivateRuleRuntime) *string { return rt.PingURL }),
			br.Spec.PingAddress,
			policy.DefaultPingURL,
			policy.ApprovedPingURLs,
		)
		if err != nil {
			addDiag("ping_url_unapproved", "blocker", "runtime", fmt.Sprintf("后端 %s 解析得到的 Ping 目标未在服务端许可清单中", sb.Ref))
			return nil, nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, err)
		}

		stunURL, stunSrc, err := resolveApprovedURLWithPolicy(
			"stun",
			strVal(tplRT, func(rt *store.PrivateRuleRuntime) *string { return rt.STUNURL }),
			strVal(ruleRT, func(rt *store.PrivateRuleRuntime) *string { return rt.STUNURL }),
			strVal(sb.Option, func(rt *store.PrivateRuleRuntime) *string { return rt.STUNURL }),
			strVal(globalRT, func(rt *store.PrivateRuleRuntime) *string { return rt.STUNURL }),
			br.Spec.STUNURL,
			"",
			policy.ApprovedSTUNURLs,
		)
		if err != nil {
			addDiag("stun_url_unapproved", "blocker", "runtime", fmt.Sprintf("后端 %s 解析得到的 STUN 目标未在服务端许可清单中", sb.Ref))
			return nil, nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, err)
		}

		pingAvg, pingAvgSrc := resolveUint16Chain(
			intVal(tplRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.PingAverageOver }),
			intVal(ruleRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.PingAverageOver }),
			intVal(sb.Option, func(rt *store.PrivateRuleRuntime) *int64 { return rt.PingAverageOver }),
			intVal(globalRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.PingAverageOver }),
			br.Spec.PingAverageOver,
			1,
		)
		if pingAvg < miaospeed.MinPingAverageOver || pingAvg > miaospeed.MaxPingAverageOver {
			addDiag("ping_average_over_out_of_bounds", "blocker", "runtime", fmt.Sprintf("后端 %s 采样次数 %d 超出协议允许范围 1–16", sb.Ref, pingAvg))
			return nil, nil, nil, diags, fmt.Errorf("%w: pingAverageOver out of range", ErrUnitPlanRejected)
		}

		taskRetry, retrySrc := resolveUintChain(
			intVal(tplRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.TaskRetry }),
			intVal(ruleRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.TaskRetry }),
			intVal(sb.Option, func(rt *store.PrivateRuleRuntime) *int64 { return rt.TaskRetry }),
			intVal(globalRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.TaskRetry }),
			br.Spec.TaskRetry,
			1,
		)
		if taskRetry < miaospeed.MinTaskRetry || taskRetry > miaospeed.MaxTaskRetry {
			addDiag("task_retry_out_of_bounds", "blocker", "runtime", fmt.Sprintf("后端 %s taskRetry=%d 超出范围 1–10", sb.Ref, taskRetry))
			return nil, nil, nil, diags, fmt.Errorf("%w: taskRetry out of range", ErrUnitPlanRejected)
		}

		taskTimeout, timeoutSrc := resolveUintChain(
			intVal(tplRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.TaskTimeout }),
			intVal(ruleRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.TaskTimeout }),
			intVal(sb.Option, func(rt *store.PrivateRuleRuntime) *int64 { return rt.TaskTimeout }),
			intVal(globalRT, func(rt *store.PrivateRuleRuntime) *int64 { return rt.TaskTimeout }),
			br.Spec.TaskTimeoutMs,
			miaospeed.DefaultTaskTimeoutMs,
		)
		if taskTimeout < miaospeed.MinTaskTimeoutMs || taskTimeout > miaospeed.MaxTaskTimeoutMs {
			addDiag("task_timeout_out_of_bounds", "blocker", "runtime", fmt.Sprintf("后端 %s taskTimeout=%dms 超出范围 10–10000ms", sb.Ref, taskTimeout))
			return nil, nil, nil, diags, fmt.Errorf("%w: taskTimeout out of range", ErrUnitPlanRejected)
		}

		// 3. Download Target (for speed mode ONLY; backend fixed URL ALWAYS wins over speedFiles!).
		var dlURL, dlKind, dlSrc string
		if unitMode == task.ModeSpeed {
			dlURL, dlKind, dlSrc, err = resolveDownloadTargetWithPolicy(catalog, policy, sb, br.Spec, tplRT, ruleRT, globalRT, addDiag)
			if err != nil {
				return nil, nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, err)
			}
		} else {
			dlKind = "not_applicable"
			dlSrc = "not_applicable"
		}

		// 4. DNS (independent per backend; explicit empty [] != absent nil; optional validated subscription DNS injection).
		dnsServers, cfgDNSCount, dnsSrc, dnsExplicitEmpty, dnsInjected := resolveUnitDNS(
			sb, br.Spec, tplRT, ruleRT, globalRT,
			priv.dnsInject, priv.subDNSServers, priv.subDNSStatus, priv.subDNSReason,
			addDiag,
		)

		// 5. Exact Per-Unit Quota Cost.
		nodeCost := nodeCount
		workCost := 0
		if unitMode == task.ModeSpeed {
			workCost = nodeCount * int(effDur) * int(effThr)
		}

		execSpecs = append(execSpecs, scheduler.UnitExecutionSpec{
			BackendID:        sb.ID,
			Mode:             unitMode,
			Matrices:         append([]miaospeed.MatrixEntry(nil), matrices...),
			Scripts:          append([]miaospeed.Script(nil), wireScripts...),
			ScriptManifests:  append([]store.TaskScriptManifest(nil), scriptManifests...),
			DownloadURL:      dlURL,
			DownloadDuration: effDur,
			DownloadThreads:  effThr,
			PingAddress:      pingURL,
			PingAverageOver:  pingAvg,
			STUNURL:          stunURL,
			TaskRetry:        taskRetry,
			TaskTimeoutMs:    taskTimeout,
			DNSServers:       append([]string(nil), dnsServers...),
			NodeCost:         nodeCost,
			WorkCost:         workCost,
		})

		summaries = append(summaries, UnitPlanSummary{
			BackendAlias:        sb.ID,
			BackendRef:          sb.Ref,
			APIVersion:          sb.APIVersion,
			Mode:                unitMode,
			Matrices:            append([]string(nil), matrixNames...),
			DurationS:           effDur,
			DurationSource:      durSrc,
			Threads:             effThr,
			ThreadsSource:       thrSrc,
			DownloadTargetKind:  dlKind,
			DownloadSource:      dlSrc,
			PingTargetSource:    pingSrc,
			PingAverageOver:     pingAvg,
			PingAverageSource:   pingAvgSrc,
			STUNSource:          stunSrc,
			STUNConfigured:      stunURL != "",
			TaskRetry:           taskRetry,
			TaskRetrySource:     retrySrc,
			TaskTimeoutMs:       taskTimeout,
			TaskTimeoutSource:   timeoutSrc,
			ConfiguredDNSCount:  cfgDNSCount,
			DNSCount:            len(dnsServers),
			DNSSource:           dnsSrc,
			DNSExplicitEmpty:    dnsExplicitEmpty,
			DNSInjectionApplied: dnsInjected,
			NodeCost:            nodeCost,
			WorkCost:            workCost,
			SortMode:            preview.Sort.Effective,
			SortSource:          preview.Sort.Source,
			DispatchMode:        priv.dispatchMode,
		})
		backendFPs = append(backendFPs, backendConfigFingerprint(br.Spec, policy))
	}

	return summaries, execSpecs, backendFPs, diags, nil
}

// Admit enforces owner-isolated idempotency (replaying already-committed requests BEFORE backend
// health or mutable-rule checks, R03), re-verifies FULL current authorization policy across all
// backends/modes/limits (R01), verifies compiled plan freshness with zero silent re-interpretation
// (R02), and submits atomically into the shared Scheduler & Store.
func (a *Admitter) Admit(ctx context.Context, in AdmitPlanInput) (AdmitPlanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if in.Prepared == nil {
		return AdmitPlanResult{}, ErrPlanNotReady
	}
	// If Prepare already detected an idempotency conflict before fetching, surface ErrIdempotencyConflict directly.
	if in.Prepared.private.conflictErr != nil {
		if !in.Actor.IsVerifiedPersonal() || in.Actor.UserID != in.Prepared.private.actor.UserID {
			return AdmitPlanResult{}, ErrPlanOwnerMismatch
		}
		return AdmitPlanResult{Preview: in.Prepared.Preview()}, in.Prepared.private.conflictErr
	}
	if in.Prepared.IsCleared() || in.Prepared.Status() != StatusReady {
		return AdmitPlanResult{}, ErrPlanNotReady
	}
	if !in.Actor.IsVerifiedPersonal() || in.Actor.UserID != in.Prepared.private.actor.UserID {
		return AdmitPlanResult{}, ErrPlanOwnerMismatch
	}
	idemKey := strings.TrimSpace(in.IdempotencyKey)
	if idemKey == "" {
		return AdmitPlanResult{}, ErrIdempotencyEmpty
	}

	// Step 1: Verify live caller identity & active result visibility FIRST (zero `in.Now` -> live in-tx UTC!).
	subj, authErr := a.tgAuth.ResolveSubject(ctx, in.Actor, in.Now)
	if authErr != nil {
		return AdmitPlanResult{}, authErr
	}
	if !subj.Exists || subj.OwnerID != in.Prepared.private.ownerNamespaceID {
		return AdmitPlanResult{}, store.ErrAuthDenied
	}
	if !subj.EffectiveUse {
		if subj.UseGrantEnabled && subj.UseExpiresAt != nil {
			return AdmitPlanResult{}, store.ErrAuthExpired
		}
		return AdmitPlanResult{}, store.ErrAuthDenied
	}

	// Step 2 (R03): Check already-committed idempotent replay/conflict for ALL source categories
	// BEFORE checking backend health, mutable private rule state, or new-submission policy tightening!
	ownerID := subj.OwnerID
	idemHash := store.HMACHash(a.idemSecret, "v033-m11-idem", ownerID, idemKey)
	requestHash := computePlanIntentHash(a.idemSecret, ownerID, in.Prepared.private.intentSpec)

	if brief, found, lErr := a.store.LookupIdempotency(ctx, ownerID, idemHash, requestHash, nil); lErr != nil {
		return AdmitPlanResult{}, lErr
	} else if found {
		return a.buildReplayedAdmitResult(ctx, ownerID, brief, in.Prepared)
	}

	// If Prepare returned a pre-fetch replayed placeholder (zero fetched nodes) and the caller supplied
	// a different IdempotencyKey that missed LookupIdempotency, refuse to admit an unfetched plan.
	if in.Prepared.private.replayedTask != nil || len(in.Prepared.private.nodes) == 0 {
		return AdmitPlanResult{}, ErrPlanNotReady
	}

	// Step 3 (R01): For NEW task admission, verify live current policy across EVERY backend, mode,
	// remote source permission, numeric limits, and policy fingerprint (NEVER trusting stale Prepare principal!).
	if !subj.ExecutionPolicyReady || subj.Principal == nil {
		return AdmitPlanResult{}, store.ErrAuthDenied
	}

	var diags []Diagnostic
	addDiag := func(code, sev, scope, msg string) {
		diags = append(diags, Diagnostic{Code: code, Severity: sev, Scope: scope, Message: msg})
	}

	// Step 4 (R02): Verify compiled plan freshness OR strictly confirm consistency against preview.
	var (
		unitSummaries []UnitPlanSummary
		execSpecs     []scheduler.UnitExecutionSpec
	)
	if in.Prepared.private.compiled {
		freshDiags, fErr := a.verifyCompiledPlanFreshness(&in.Prepared.private)
		diags = append(diags, freshDiags...)
		if fErr != nil {
			return AdmitPlanResult{Diagnostics: diags, Preview: in.Prepared.Preview()}, fErr
		}
		unitSummaries = cloneUnitSummaries(in.Prepared.private.compiledSummaries)
		execSpecs = cloneUnitExecSpecs(in.Prepared.private.compiledSpecs)
	} else {
		// Uncompiled plan (Prepare ran without BindExecutionRuntime): compile against live principal & backend specs,
		// then strictly refuse if ANY effective value diverges from what PreparedPlan.Preview() promised (R02)!
		pv := in.Prepared.preview
		s, e, _, compDiags, cErr := compilePlanUnits(a.catalog, a.sched, a.policy, subj.Principal, &in.Prepared.private, &pv)
		diags = append(diags, compDiags...)
		if cErr != nil {
			return AdmitPlanResult{Diagnostics: diags, Preview: in.Prepared.Preview()}, cErr
		}
		if mismatchDiag, ok := checkPreviewMatchesCompiled(in.Prepared.preview, s); !ok {
			diags = append(diags, mismatchDiag)
			return AdmitPlanResult{Diagnostics: diags, Preview: in.Prepared.Preview()}, ErrPlanStale
		}
		unitSummaries = s
		execSpecs = e
	}

	// Enforce R01 live current policy checks against subj.Principal (not priv.principal!).
	if polErr := a.validateCurrentPolicyForAdmit(subj, in.Prepared, unitSummaries, execSpecs, addDiag); polErr != nil {
		return AdmitPlanResult{Diagnostics: diags, Preview: in.Prepared.Preview()}, polErr
	}

	// Step 5: Re-verify private rule live before creating a new task.
	if in.Prepared.private.sourceCategory == "private_rule" {
		lr, rErr := a.tgAuth.GetOwnedPrivateRule(ctx, in.Actor, in.Prepared.private.privateRuleName, in.Now)
		if rErr != nil {
			if errors.Is(rErr, store.ErrNotFound) {
				return AdmitPlanResult{Diagnostics: diags}, ErrPlanStale
			}
			return AdmitPlanResult{Diagnostics: diags}, rErr
		}
		if lr.ID != in.Prepared.private.privateRuleID || lr.Payload.URL != in.Prepared.private.privateRuleURL {
			return AdmitPlanResult{Diagnostics: diags}, ErrPlanStale
		}
	}

	backendIDs := make([]string, len(execSpecs))
	for i, us := range execSpecs {
		backendIDs[i] = us.BackendID
	}

	taskMode := execSpecs[0].Mode
	nowFn := in.NowFunc
	if nowFn == nil && !in.Now.IsZero() {
		fixed := in.Now.UTC()
		nowFn = func() time.Time { return fixed }
	}

	admitRes, err := a.sched.SubmitTask(ctx, scheduler.SubmitRequest{
		Principal:    subj.Principal,
		IdemHash:     idemHash,
		RequestHash:  requestHash,
		Mode:         taskMode,
		BackendIDs:   backendIDs,
		Units:        execSpecs,
		DispatchMode: in.Prepared.private.dispatchMode,
		TelegramAuth: &store.TelegramAuthCheck{
			Keys:             a.keys,
			TelegramUID:      in.Actor.UserID,
			ExpectedOwnerID:  ownerID,
			ExpectedRevision: in.Prepared.private.authRevision,
			RequireRevision:  true,
			NowFunc:          nowFn,
		},
		Nodes:            in.Prepared.private.nodes,
		SourceKind:       in.Prepared.private.sourceCategory,
		SnapshotRef:      in.Prepared.private.snapshotID,
		DownloadDuration: execSpecs[0].DownloadDuration,
		DownloadThreads:  execSpecs[0].DownloadThreads,
	})
	if err != nil {
		if errors.Is(err, store.ErrPlanStale) {
			return AdmitPlanResult{Diagnostics: diags}, ErrPlanStale
		}
		return AdmitPlanResult{Diagnostics: diags}, err
	}

	// R03: If SubmitTask resolved an idempotent replay inside the SQLite write transaction
	// (e.g. concurrent race between two prepared snapshots under the same key), unify through
	// buildReplayedAdmitResult so the response NEVER mixes the loser's snapshot preview with the winner's task.
	if admitRes.Replayed {
		return a.buildReplayedAdmitResult(ctx, ownerID, admitRes.Task, in.Prepared)
	}

	totalNodes, totalWork := sumUnitCosts(unitSummaries)
	return AdmitPlanResult{
		Replayed:       false,
		Task:           admitRes.Task,
		UnitIDs:        admitRes.UnitIDs,
		DispatchMode:   in.Prepared.private.dispatchMode,
		TotalNodeUnits: totalNodes,
		TotalWorkUnits: totalWork,
		UnitPlans:      unitSummaries,
		Diagnostics:    diags,
		Preview:        in.Prepared.Preview(),
	}, nil
}

func (a *Admitter) buildReplayedAdmitResult(ctx context.Context, ownerID string, brief store.TaskBrief, prepared *PreparedPlan) (AdmitPlanResult, error) {
	costSum, err := a.store.GetTaskCostSummary(ctx, ownerID, brief.ID)
	if err != nil {
		return AdmitPlanResult{}, err
	}

	unitIDs := make([]string, len(costSum.Units))
	for i, u := range costSum.Units {
		unitIDs[i] = u.UnitID
	}

	settledNodes := costSum.SettledNodeUnits
	settledWork := costSum.SettledWorkUnits
	zeroNodes := 0
	zeroWork := 0

	var (
		summaries    []UnitPlanSummary
		dispatchMode string
		preview      PlanPreview
	)

	// R03: Only reuse the in-memory compiled preview/UnitPlans when we can PROVE that `prepared`
	// is the EXACT executed snapshot persisted on the historical task (opaque SnapshotRef match).
	// Unit count, node count, or cost equality alone NEVER proves snapshot identity!
	sameExecutedSnapshot := prepared.private.compiled &&
		prepared.private.snapshotID != "" &&
		costSum.SnapshotRef != "" &&
		prepared.private.snapshotID == costSum.SnapshotRef &&
		len(prepared.private.compiledSummaries) == len(costSum.Units)

	if sameExecutedSnapshot {
		// Proven identical executed snapshot still in memory: retain full verified compiled UnitPlans & enrich with persisted settlement!
		summaries = cloneUnitSummaries(prepared.private.compiledSummaries)
		for i, u := range costSum.Units {
			summaries[i].NodeCost = u.NodeCost
			summaries[i].WorkCost = u.WorkCost
			summaries[i].QuotaState = u.QuotaState
		}
		dispatchMode = prepared.private.dispatchMode
		preview = prepared.Preview()
		sw64 := int64(settledWork)
		zw64 := int64(0)
		preview.Quota.SettledNodeUnits = &settledNodes
		preview.Quota.SettledWorkUnits = &sw64
		preview.Quota.ReplayAddedNodeUnits = &zeroNodes
		preview.Quota.ReplayAddedWorkUnits = &zw64
	} else {
		// Unproven/different/cleared snapshot: recover real planned/settled costs strictly from SQLite
		// quota_units and explicitly mark unpersisted historical execution details unavailable
		// (NEVER leaking an unexecuted snapshot's nodes, indices, DNS, or preview into the response!).
		summaries = buildHistoricalReplayUnitSummaries(a.catalog, costSum)
		dispatchMode = HistoricalUnavailable
		preview = buildHistoricalReplayPreview(prepared.Preview(), a.catalog, costSum, prepared.private.replayedTask != nil)
	}

	return AdmitPlanResult{
		Replayed:             true,
		Task:                 brief,
		UnitIDs:              unitIDs,
		DispatchMode:         dispatchMode,
		TotalNodeUnits:       costSum.PlannedNodeUnits,
		TotalWorkUnits:       costSum.PlannedWorkUnits,
		SettledNodeUnits:     &settledNodes,
		SettledWorkUnits:     &settledWork,
		ReplayAddedNodeUnits: &zeroNodes,
		ReplayAddedWorkUnits: &zeroWork,
		UnitPlans:            summaries,
		Preview:              preview,
	}, nil
}

func buildHistoricalReplayUnitSummaries(catalog *migrate.StaticCatalog, costSum *store.TaskCostSummary) []UnitPlanSummary {
	refByAlias := make(map[string]string)
	if catalog != nil {
		for _, b := range catalog.Backends {
			refByAlias[b.ID] = b.Ref
		}
	}
	out := make([]UnitPlanSummary, 0, len(costSum.Units))
	for _, u := range costSum.Units {
		ref := refByAlias[u.BackendID]
		if ref == "" {
			ref = fmt.Sprintf("backend#%d", u.Ordinal)
		}
		out = append(out, UnitPlanSummary{
			BackendAlias:          u.BackendID,
			BackendRef:            ref,
			Mode:                  costSum.Mode,
			DurationSource:        HistoricalUnavailable,
			ThreadsSource:         HistoricalUnavailable,
			DownloadTargetKind:    HistoricalUnavailable,
			DownloadSource:        HistoricalUnavailable,
			PingTargetSource:      HistoricalUnavailable,
			PingAverageSource:     HistoricalUnavailable,
			STUNSource:            HistoricalUnavailable,
			TaskRetrySource:       HistoricalUnavailable,
			TaskTimeoutSource:     HistoricalUnavailable,
			DNSSource:             HistoricalUnavailable,
			NodeCost:              u.NodeCost,
			WorkCost:              u.WorkCost,
			QuotaState:            u.QuotaState,
			SortSource:            HistoricalUnavailable,
			DispatchMode:          HistoricalUnavailable,
			HistoricalSummaryOnly: true,
		})
	}
	return out
}

func buildHistoricalReplayPreview(base PlanPreview, catalog *migrate.StaticCatalog, costSum *store.TaskCostSummary, beforeFetch bool) PlanPreview {
	unitSummaries := buildHistoricalReplayUnitSummaries(catalog, costSum)
	selected := make([]PreviewBackend, 0, len(unitSummaries))
	isSpeed := costSum.Mode == task.ModeSpeed
	for _, us := range unitSummaries {
		pb := PreviewBackend{
			Alias:              us.BackendAlias,
			Ref:                us.BackendRef,
			Mode:               costSum.Mode,
			DownloadTargetKind: HistoricalUnavailable,
			DNSSource:          HistoricalUnavailable,
			Duration: &IntParamView{
				Source:     HistoricalUnavailable,
				Applicable: isSpeed,
				Diagnostic: "historical_effective_config_unavailable",
			},
			Threads: &IntParamView{
				Source:     HistoricalUnavailable,
				Applicable: isSpeed,
				Diagnostic: "historical_effective_config_unavailable",
			},
			Constraints: []string{"historical_effective_config_unavailable_after_snapshot_clear"},
		}
		selected = append(selected, pb)
	}

	nodeCount := costSum.NodeCount
	plannedNodes := costSum.PlannedNodeUnits
	plannedWork64 := int64(costSum.PlannedWorkUnits)
	settledNodes := costSum.SettledNodeUnits
	settledWork64 := int64(costSum.SettledWorkUnits)
	zeroNodes := 0
	zeroWork64 := int64(0)

	src := base.Source
	if costSum.SourceKind != "" {
		src.Category = costSum.SourceKind
	}
	src.Status = "replayed_committed"
	src.Resolved = true

	replayDiag := Diagnostic{
		Code:     "idempotency_replay_historical_summary",
		Severity: "info",
		Scope:    "idempotency",
		Message:  "命中本人已提交的同语义幂等请求；当前快照并非原任务实际执行快照，已从持久化记录恢复原任务成本与摘要",
	}
	if beforeFetch {
		replayDiag = Diagnostic{
			Code:     "idempotency_replay_before_fetch",
			Severity: "info",
			Scope:    "idempotency",
			Message:  "命中本人已提交的同语义幂等请求，直接复用原任务且未发起外部读取",
		}
	}

	return PlanPreview{
		SchemaVersion: PreviewSchemaVersion,
		Status:        StatusReady,
		MissingItems:  []string{},
		OwnerID:       costSum.OwnerID,
		AuthRevision:  base.AuthRevision,
		CommandKind:   base.CommandKind,
		CommandRef:    base.CommandRef,
		TemplateRef:   base.TemplateRef,
		SnapshotRef:   costSum.SnapshotRef,
		Source:        src,
		PreparedNodes: nil, // NEVER carry an unexecuted snapshot's indices/aliases into a historical replay preview!
		Backends: PreviewBackends{
			Status:       "replayed_committed",
			Source:       "persisted_task",
			DispatchMode: HistoricalUnavailable,
			Selected:     selected,
		},
		UnitPlans: unitSummaries,
		Checks: PreviewChecks{
			Status: "replayed_committed",
			Source: HistoricalUnavailable,
			Mode:   costSum.Mode,
			Items:  []PreviewCheck{},
		},
		Sort: PreviewSort{
			Status: HistoricalUnavailable,
			Source: HistoricalUnavailable,
		},
		Filters: base.Filters,
		Parameters: PreviewParameters{
			Duration: IntParamView{
				Source:     HistoricalUnavailable,
				Applicable: isSpeed,
				Diagnostic: "historical_effective_config_unavailable",
			},
			Threads: IntParamView{
				Source:     HistoricalUnavailable,
				Applicable: isSpeed,
				Diagnostic: "historical_effective_config_unavailable",
			},
			Output:        StringParamView{Source: HistoricalUnavailable, Applicable: true, Diagnostic: "historical_effective_config_unavailable"},
			Realtime:      BoolParamView{Source: HistoricalUnavailable, Applicable: true, Diagnostic: "historical_effective_config_unavailable"},
			DisableSubCvt: BoolParamView{Source: HistoricalUnavailable, Applicable: true, Diagnostic: "historical_effective_config_unavailable"},
			DNSInject:     BoolParamView{Source: HistoricalUnavailable, Applicable: true, Diagnostic: "historical_effective_config_unavailable"},
		},
		FullIP: base.FullIP,
		Quota: PreviewQuota{
			Status:               "replayed_committed",
			NodeCount:            &nodeCount,
			NodeUnits:            &plannedNodes,
			WorkUnits:            &plannedWork64,
			SettledNodeUnits:     &settledNodes,
			SettledWorkUnits:     &settledWork64,
			ReplayAddedNodeUnits: &zeroNodes,
			ReplayAddedWorkUnits: &zeroWork64,
			Conditions: []string{
				"replayed_from_persisted_task",
				"planned_and_settled_cost_recovered_from_quota_units",
				"replay_adds_zero_quota",
				"historical_effective_config_unavailable_after_snapshot_clear",
			},
		},
		Capabilities: base.Capabilities,
		Diagnostics: []Diagnostic{
			replayDiag,
			{
				Code:     "historical_effective_config_unavailable",
				Severity: "info",
				Scope:    "idempotency",
				Message:  "已从持久化记录恢复原任务计划成本与结算摘要；未持久化的历史下载目标、DNS 与运行参数已标为不可用",
			},
		},
	}
}

func (a *Admitter) validateCurrentPolicyForAdmit(
	subj access.ResolvedTelegramSubject,
	prepared *PreparedPlan,
	summaries []UnitPlanSummary,
	execSpecs []scheduler.UnitExecutionSpec,
	addDiag func(code, sev, scope, msg string),
) error {
	p := subj.Principal
	priv := &prepared.private
	if p == nil {
		return store.ErrAuthDenied
	}

	// 1. Check EVERY backend and mode against CURRENT live principal policy (never allow subset execution!).
	for i, us := range execSpecs {
		ref := us.BackendID
		if i < len(summaries) {
			ref = summaries[i].BackendRef
		}
		if !p.CanAccessBackend(us.BackendID) {
			addDiag("backend_unauthorized_by_current_policy", "blocker", "auth",
				fmt.Sprintf("当前策略已收回后端 %s 的访问许可，已整单拒绝且未执行任何子集", ref))
			return store.ErrAuthDenied
		}
		if !p.CanUseMode(us.Mode) {
			addDiag("mode_unauthorized_by_current_policy", "blocker", "auth",
				fmt.Sprintf("当前策略不允许执行 %s 模式，已整单拒绝", us.Mode))
			return store.ErrAuthDenied
		}
	}

	// 2. Re-verify source access permissions against CURRENT live policy.
	switch priv.sourceCategory {
	case "https_url", "reply_https_url", "private_rule":
		if !p.AllowSubscriptionImport {
			addDiag("subscription_import_forbidden_by_current_policy", "blocker", "auth",
				"当前策略已禁止受控订阅导入，旧计划不可提交")
			return store.ErrAuthDenied
		}
	case "substore_alias":
		if !p.CanUseSubStoreResource(priv.subStoreAlias) {
			addDiag("substore_resource_unauthorized_by_current_policy", "blocker", "auth",
				"当前策略已收回该 Sub-Store 资源别名许可，旧计划不可提交")
			return store.ErrAuthDenied
		}
	}

	// 3. Re-verify node count, duration, and thread caps against CURRENT live principal limits (never silently truncate!).
	if p.MaxNodesPerTask > 0 && len(priv.nodes) > p.MaxNodesPerTask {
		addDiag("filtered_node_limit_exceeded", "blocker", "auth",
			fmt.Sprintf("节点数 %d 超出当前策略允许上限 %d，旧计划失效", len(priv.nodes), p.MaxNodesPerTask))
		return ErrPlanStale
	}
	for i, us := range execSpecs {
		if us.Mode != task.ModeSpeed {
			continue
		}
		ref := us.BackendID
		if i < len(summaries) {
			ref = summaries[i].BackendRef
		}
		if p.MaxDownloadDurationS > 0 && us.DownloadDuration > p.MaxDownloadDurationS {
			addDiag("duration_exceeds_current_policy_limit", "blocker", "auth",
				fmt.Sprintf("后端 %s 时长 %ds 超出当前策略上限 %ds，已整单拒绝", ref, us.DownloadDuration, p.MaxDownloadDurationS))
			return store.ErrAuthDenied
		}
		if p.MaxDownloadThreads > 0 && us.DownloadThreads > p.MaxDownloadThreads {
			addDiag("threads_exceeds_current_policy_limit", "blocker", "auth",
				fmt.Sprintf("后端 %s 线程 %d 超出当前策略上限 %d，已整单拒绝", ref, us.DownloadThreads, p.MaxDownloadThreads))
			return store.ErrAuthDenied
		}
	}

	// 4. Policy fingerprint binding: ANY policy mutation between Prepare and Admit invalidates the stale plan (R01).
	if priv.policyFingerprint != "" && a.tgAuth.PolicyFingerprint() != priv.policyFingerprint {
		addDiag("policy_changed_plan_stale", "blocker", "auth",
			"当前执行策略已变更，旧计划已失效，请按新策略重新准备与预览")
		return ErrPlanStale
	}
	return nil
}

func checkPreviewMatchesCompiled(preview PlanPreview, compiled []UnitPlanSummary) (Diagnostic, bool) {
	if len(preview.Backends.Selected) != len(compiled) {
		return Diagnostic{
			Code:     "plan_preview_execution_mismatch",
			Severity: "blocker",
			Scope:    "runtime",
			Message:  "预览后端数量与编译后的实际执行计划不一致，拒绝提交，请在绑定运行时后重新准备",
		}, false
	}
	totalNodes, totalWork := sumUnitCosts(compiled)
	if preview.Quota.NodeUnits == nil || *preview.Quota.NodeUnits != totalNodes ||
		preview.Quota.WorkUnits == nil || *preview.Quota.WorkUnits != int64(totalWork) {
		return Diagnostic{
			Code:     "plan_preview_quota_mismatch",
			Severity: "blocker",
			Scope:    "runtime",
			Message:  "预览配额与编译后的实际执行配额不一致，拒绝提交，请重新准备预览",
		}, false
	}
	for i, sum := range compiled {
		pb := preview.Backends.Selected[i]
		if pb.Alias != sum.BackendAlias || pb.Mode != sum.Mode ||
			pb.DownloadTargetKind != sum.DownloadTargetKind ||
			pb.DNSCount != sum.DNSCount {
			return Diagnostic{
				Code:     "plan_preview_execution_mismatch",
				Severity: "blocker",
				Scope:    "runtime",
				Message:  fmt.Sprintf("后端 %s 的预览参数与实际执行计划不一致（下载目标或有效 DNS 数量不同），请在 Prepare 前绑定运行时配置重新准备", sum.BackendRef),
			}, false
		}
		if sum.Mode == task.ModeSpeed {
			if pb.Duration == nil || pb.Duration.Effective == nil || *pb.Duration.Effective != sum.DurationS ||
				pb.Threads == nil || pb.Threads.Effective == nil || uint(*pb.Threads.Effective) != sum.Threads {
				return Diagnostic{
					Code:     "plan_preview_execution_mismatch",
					Severity: "blocker",
					Scope:    "runtime",
					Message:  fmt.Sprintf("后端 %s 的预览时长/线程与实际执行计划不一致，拒绝提交，请重新准备", sum.BackendRef),
				}, false
			}
		}
	}
	return Diagnostic{}, true
}

func sha256HexString(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hashEndpointHeaders(h map[string][]string) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	hasher := sha256.New()
	for _, k := range keys {
		vals := append([]string(nil), h[k]...)
		sort.Strings(vals)
		_, _ = hasher.Write([]byte(strings.ToLower(k) + ":"))
		for _, v := range vals {
			_, _ = hasher.Write([]byte(v + "\x00"))
		}
		_, _ = hasher.Write([]byte("\n"))
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

// backendConfigFingerprint computes an internal-only SHA-256 digest binding EVERY execution,
// destination, identity, TLS, proxy, credential, timeout, and AdmitPolicy setting for a backend.
// Raw addresses, proxy credentials, and signing tokens NEVER leave this internal hash (R02).
func backendConfigFingerprint(spec scheduler.BackendSpec, policy AdmitPolicy) string {
	modes := append([]string(nil), spec.AllowedModes...)
	sort.Strings(modes)
	pingList := append([]string(nil), policy.ApprovedPingURLs...)
	sort.Strings(pingList)
	stunList := append([]string(nil), policy.ApprovedSTUNURLs...)
	sort.Strings(stunList)
	dlList := append([]string(nil), policy.ApprovedDownloadURLs...)
	sort.Strings(dlList)

	resolvedWSURL := ""
	if u, err := miaospeed.BuildWSURL(spec.Endpoint); err == nil && u != nil {
		resolvedWSURL = u.String()
	}

	payload := struct {
		ID                     string                    `json:"id"`
		Name                   string                    `json:"name"`
		Invoker                string                    `json:"invoker"`
		APIVersion             int                       `json:"api_version"`
		Modes                  []string                  `json:"modes"`
		SupportsUDP            bool                      `json:"supports_udp"`
		EndpointURLDigest      string                    `json:"endpoint_url_digest"`
		EndpointAddrDigest     string                    `json:"endpoint_addr_digest"`
		EndpointPath           string                    `json:"endpoint_path"`
		EndpointTLS            bool                      `json:"endpoint_tls"`
		TLSServerName          string                    `json:"tls_server_name"`
		TLSCACertPath          string                    `json:"tls_ca_cert_path"`
		TLSClientCertPath      string                    `json:"tls_client_cert_path"`
		TLSClientKeyPath       string                    `json:"tls_client_key_path"`
		TLSInsecureSkip        bool                      `json:"tls_insecure_skip"`
		HTTPProxyDigest        string                    `json:"http_proxy_digest"`
		TokenDigest            string                    `json:"token_digest"`
		BuildTokenDigest       string                    `json:"build_token_digest"`
		HeadersDigest          string                    `json:"headers_digest"`
		MarshalOpts            miaospeed.MarshalOptions  `json:"marshal_opts"`
		Preflight              miaospeed.PreflightPolicy `json:"preflight"`
		DialTimeoutNs          int64                     `json:"dial_timeout_ns"`
		WriteTimeoutNs         int64                     `json:"write_timeout_ns"`
		IdleTimeoutNs          int64                     `json:"idle_timeout_ns"`
		TotalTimeoutNs         int64                     `json:"total_timeout_ns"`
		PingAddress            string                    `json:"ping_address"`
		PingAverageOver        uint16                    `json:"ping_average_over"`
		STUNURL                string                    `json:"stun_url"`
		DownloadURL            string                    `json:"download_url"`
		HasFixedDownloadURL    bool                      `json:"has_fixed_download_url"`
		DNSServers             []string                  `json:"dns_servers"`
		HasExplicitDNS         bool                      `json:"has_explicit_dns"`
		MaxDownloadDurationS   int64                     `json:"max_download_duration_s"`
		MaxDownloadThreads     uint                      `json:"max_download_threads"`
		TaskRetry              uint                      `json:"task_retry"`
		TaskTimeoutMs          uint                      `json:"task_timeout_ms"`
		ApprovedPing           []string                  `json:"approved_ping"`
		ApprovedSTUN           []string                  `json:"approved_stun"`
		ApprovedDL             []string                  `json:"approved_dl"`
		AllowDynamicAll        bool                      `json:"allow_dynamic_all"`
		DefaultPing            string                    `json:"default_ping"`
		DefaultDL              string                    `json:"default_dl"`
		ResourcesRootDigest    string                    `json:"resources_root_digest"`
		MaxSingleScriptBytes   int64                     `json:"max_single_script_bytes"`
		MaxTotalScriptBytes    int64                     `json:"max_total_script_bytes"`
		DefaultScriptTimeoutMs uint64                    `json:"default_script_timeout_ms"`
	}{
		ID:                     spec.ID,
		Name:                   strings.TrimSpace(spec.Name),
		Invoker:                strings.TrimSpace(spec.Invoker),
		APIVersion:             int(spec.APIVersion),
		Modes:                  modes,
		SupportsUDP:            spec.SupportsUDP,
		EndpointURLDigest:      sha256HexString(resolvedWSURL),
		EndpointAddrDigest:     sha256HexString(strings.TrimSpace(spec.Endpoint.Address)),
		EndpointPath:           strings.TrimSpace(spec.Endpoint.Path),
		EndpointTLS:            spec.Endpoint.TLS,
		TLSServerName:          strings.TrimSpace(spec.Endpoint.ServerName),
		TLSCACertPath:          strings.TrimSpace(spec.Endpoint.CACertPath),
		TLSClientCertPath:      strings.TrimSpace(spec.Endpoint.ClientCertPath),
		TLSClientKeyPath:       strings.TrimSpace(spec.Endpoint.ClientKeyPath),
		TLSInsecureSkip:        spec.Endpoint.InsecureSkipVerify,
		HTTPProxyDigest:        sha256HexString(strings.TrimSpace(spec.Endpoint.HTTPProxy)),
		TokenDigest:            sha256HexString(spec.Endpoint.Token),
		BuildTokenDigest:       sha256HexString(spec.Endpoint.BuildToken),
		HeadersDigest:          hashEndpointHeaders(spec.Endpoint.Headers),
		MarshalOpts:            spec.Endpoint.MarshalOptions,
		Preflight:              spec.Endpoint.Preflight,
		DialTimeoutNs:          int64(spec.Endpoint.DialTimeout),
		WriteTimeoutNs:         int64(spec.Endpoint.WriteTimeout),
		IdleTimeoutNs:          int64(spec.Endpoint.IdleTimeout),
		TotalTimeoutNs:         int64(spec.Endpoint.TotalTimeout),
		PingAddress:            strings.TrimSpace(spec.PingAddress),
		PingAverageOver:        spec.PingAverageOver,
		STUNURL:                strings.TrimSpace(spec.STUNURL),
		DownloadURL:            strings.TrimSpace(spec.DownloadURL),
		HasFixedDownloadURL:    spec.HasFixedDownloadURL,
		DNSServers:             cleanDNSList(spec.DNSServers),
		HasExplicitDNS:         spec.HasExplicitDNS,
		MaxDownloadDurationS:   spec.MaxDownloadDurationS,
		MaxDownloadThreads:     spec.MaxDownloadThreads,
		TaskRetry:              spec.TaskRetry,
		TaskTimeoutMs:          spec.TaskTimeoutMs,
		ApprovedPing:           pingList,
		ApprovedSTUN:           stunList,
		ApprovedDL:             dlList,
		AllowDynamicAll:        policy.AllowDynamicAll,
		DefaultPing:            strings.TrimSpace(policy.DefaultPingURL),
		DefaultDL:              strings.TrimSpace(policy.DefaultDownloadURL),
		ResourcesRootDigest:    sha256HexString(strings.TrimSpace(policy.ResourcesRoot)),
		MaxSingleScriptBytes:   policy.MaxSingleScriptBytes,
		MaxTotalScriptBytes:    policy.MaxTotalScriptBytes,
		DefaultScriptTimeoutMs: policy.DefaultScriptTimeoutMs,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func cloneUnitSummaries(in []UnitPlanSummary) []UnitPlanSummary {
	out := make([]UnitPlanSummary, len(in))
	for i, s := range in {
		cp := s
		if s.Matrices != nil {
			cp.Matrices = append([]string(nil), s.Matrices...)
		}
		out[i] = cp
	}
	return out
}

func cloneUnitExecSpecs(in []scheduler.UnitExecutionSpec) []scheduler.UnitExecutionSpec {
	out := make([]scheduler.UnitExecutionSpec, len(in))
	for i, s := range in {
		cp := s
		if s.Matrices != nil {
			cp.Matrices = append([]miaospeed.MatrixEntry(nil), s.Matrices...)
		}
		if s.Scripts != nil {
			cp.Scripts = append([]miaospeed.Script(nil), s.Scripts...)
		}
		if s.ScriptManifests != nil {
			cp.ScriptManifests = append([]store.TaskScriptManifest(nil), s.ScriptManifests...)
		}
		if s.DNSServers != nil {
			cp.DNSServers = append([]string(nil), s.DNSServers...)
		}
		out[i] = cp
	}
	return out
}

func compileExecutableMatrices(
	catalog *migrate.StaticCatalog,
	items []migrate.ResolvedCheckItem,
	preloaded []migrate.LoadedScript,
	policy AdmitPolicy,
) ([]miaospeed.MatrixEntry, []miaospeed.Script, []store.TaskScriptManifest, bool, bool, *migrate.ScriptLoadError, error) {
	if len(items) == 0 {
		return nil, nil, nil, false, false, nil, errors.New("empty check list")
	}

	loaded := preloaded
	needsGoja := false
	for _, it := range items {
		if it.Engine == "gojajs" {
			needsGoja = true
			break
		}
	}
	if needsGoja && len(loaded) == 0 {
		var sErr *migrate.ScriptLoadError
		loaded, sErr = migrate.LoadTaskScripts(catalog, items, scriptLoadPolicyFromAdmit(catalog, policy))
		if sErr != nil {
			return nil, nil, nil, false, false, sErr, nil
		}
	}

	loadedByID := make(map[string]migrate.LoadedScript, len(loaded))
	ipScriptCount := 0
	for _, ls := range loaded {
		loadedByID[ls.ScriptID] = ls
		if ls.ScriptType == string(miaospeed.ScriptTypeIP) {
			ipScriptCount++
		}
	}
	if ipScriptCount > 1 {
		return nil, nil, nil, false, false, &migrate.ScriptLoadError{
			Code:    "script_geo_override_conflict",
			Message: "后端对入口和出口共用同一个 GEO 脚本，同一请求最多下发 1 个 ip 类型脚本",
		}, nil
	}

	var geoReqIn, geoReqOut, geoOvrIn, geoOvrOut bool
	for _, it := range items {
		if it.Category != "geo" {
			continue
		}
		switch it.CanonicalName {
		case "GEOIP_INBOUND":
			geoReqIn = true
			if it.Engine == "gojajs" {
				geoOvrIn = true
			}
		case "GEOIP_OUTBOUND":
			geoReqOut = true
			if it.Engine == "gojajs" {
				geoOvrOut = true
			}
		}
	}
	if geoReqIn && geoReqOut && (geoOvrIn != geoOvrOut) {
		return nil, nil, nil, false, false, &migrate.ScriptLoadError{
			Code:    "script_geo_override_conflict",
			Message: "后端对入口和出口共用同一个 GEO 脚本，同时请求双方向但仅单侧配置了 GEO 覆写，已阻断",
		}, nil
	}

	out := make([]miaospeed.MatrixEntry, 0, len(items))
	hasDownload := false
	hasUDP := false
	for _, it := range items {
		if it.Blocked || it.ExecutionStatus != "supported" {
			return nil, nil, nil, false, false, nil, fmt.Errorf("check %s is not executable (%s)", it.Identifier, it.ExecutionStatus)
		}
		if it.Category == "script" && it.Engine == "gojajs" {
			ls, ok := loadedByID[it.Identifier]
			if !ok || ls.ScriptType != string(miaospeed.ScriptTypeMedia) {
				return nil, nil, nil, false, false, &migrate.ScriptLoadError{
					Code:      "script_not_loaded",
					Message:   "所选 gojajs 脚本未能完成受控装载，已阻断",
					ScriptRef: it.Identifier,
				}, nil
			}
			out = append(out, miaospeed.MatrixEntry{
				Type:   miaospeed.MatrixScriptTest,
				Params: ls.ScriptID,
			})
			continue
		}
		if it.CanonicalName == "" {
			return nil, nil, nil, false, false, nil, fmt.Errorf("check %s is not executable (%s)", it.Identifier, it.ExecutionStatus)
		}
		mt := miaospeed.MatrixType(it.CanonicalName)
		switch mt {
		case miaospeed.MatrixRTTPing, miaospeed.MatrixHTTPPing,
			miaospeed.MatrixMaxRTTPing, miaospeed.MatrixTotalRTTPing, miaospeed.MatrixTotalHTTPPing,
			miaospeed.MatrixSDRTT, miaospeed.MatrixSDHTTP, miaospeed.MatrixPacketLoss, miaospeed.MatrixHTTPCode:
			out = append(out, miaospeed.MatrixEntry{Type: mt})
		case miaospeed.MatrixAverageSpeed, miaospeed.MatrixMaxSpeed, miaospeed.MatrixPerSecondSpeed:
			hasDownload = true
			out = append(out, miaospeed.MatrixEntry{Type: mt})
		case miaospeed.MatrixUDPType:
			hasUDP = true
			out = append(out, miaospeed.MatrixEntry{Type: mt})
		case miaospeed.MatrixInboundGeoIP, miaospeed.MatrixOutboundGeoIP:
			if it.Engine == "gojajs" {
				if ipScriptCount != 1 {
					return nil, nil, nil, false, false, &migrate.ScriptLoadError{
						Code:      "script_geo_override_conflict",
						Message:   "后端对入口和出口共用同一个 GEO 脚本，所选 GEO 覆写脚本未能唯一受控装载，已阻断",
						ScriptRef: it.Identifier,
					}, nil
				}
			}
			out = append(out, miaospeed.MatrixEntry{Type: mt})
		default:
			return nil, nil, nil, false, false, nil, fmt.Errorf("matrix %s is preview-only", it.Identifier)
		}
	}

	wireScripts := make([]miaospeed.Script, 0, len(loaded))
	manifests := make([]store.TaskScriptManifest, 0, len(loaded))
	for ord, ls := range loaded {
		wireScripts = append(wireScripts, miaospeed.Script{
			ID:            ls.ScriptID,
			Type:          miaospeed.ScriptType(ls.ScriptType),
			Content:       ls.Content,
			TimeoutMillis: ls.TimeoutMillis,
		})
		manifests = append(manifests, store.TaskScriptManifest{
			ScriptID:      ls.ScriptID,
			ScriptType:    ls.ScriptType,
			DisplayName:   ls.DisplayName,
			SourceKind:    ls.SourceKind,
			ContentSHA256: ls.ContentSHA256,
			ContentBytes:  ls.ContentBytes,
			TimeoutMs:     ls.TimeoutMillis,
			Rank:          ls.Rank,
			Ordinal:       ord,
		})
	}
	return out, wireScripts, manifests, hasDownload, hasUDP, nil, nil
}

func resolveApprovedURLWithPolicy(
	kind string,
	tplVal, ruleVal, optVal, globalVal string,
	backendSpecVal, defaultVal string,
	allowlist []string,
) (string, string, error) {
	chosen := ""
	src := "none"
	fromBackendSpec := false

	switch {
	case tplVal != "":
		chosen, src = tplVal, "template"
	case ruleVal != "":
		chosen, src = ruleVal, "personal_rule"
	case optVal != "":
		chosen, src = optVal, "backend_option"
	case globalVal != "":
		chosen, src = globalVal, "global_runtime"
	case strings.TrimSpace(backendSpecVal) != "":
		chosen, src = strings.TrimSpace(backendSpecVal), "backend_spec"
		fromBackendSpec = true
	case strings.TrimSpace(defaultVal) != "":
		chosen, src = strings.TrimSpace(defaultVal), "service_default"
		fromBackendSpec = true
	default:
		return "", "none", nil
	}

	if fromBackendSpec {
		return chosen, src, nil
	}
	if strings.TrimSpace(backendSpecVal) != "" && chosen == strings.TrimSpace(backendSpecVal) {
		return chosen, src, nil
	}
	if len(allowlist) > 0 {
		for _, allowed := range allowlist {
			if strings.TrimSpace(allowed) == chosen {
				return chosen, src, nil
			}
		}
		return "", src, fmt.Errorf("%s target from %s is not on admin allowlist", kind, src)
	}
	if src == "backend_option" || src == "global_runtime" {
		return chosen, src, nil
	}
	if strings.TrimSpace(defaultVal) != "" && chosen == strings.TrimSpace(defaultVal) {
		return chosen, src, nil
	}
	return "", src, fmt.Errorf("%s target from %s requires explicit admin allowlist", kind, src)
}

func resolveDownloadTargetWithPolicy(
	catalog *migrate.StaticCatalog,
	policy AdmitPolicy,
	sb migrate.StaticBackend,
	spec scheduler.BackendSpec,
	tplRT, ruleRT, globalRT *store.PrivateRuleRuntime,
	addDiag func(code, sev, scope, msg string),
) (urlVal string, kind string, src string, err error) {
	// 1. Backend fixed approved URL ALWAYS takes priority and is NEVER overwritten by speedFiles (Spec §5.1)!
	if spec.HasFixedDownloadURL && strings.TrimSpace(spec.DownloadURL) != "" {
		if hasAnySpeedFiles(tplRT, ruleRT, sb.Option, globalRT) {
			addDiag("download_fixed_url_overrides_speed_files", "info", "runtime",
				fmt.Sprintf("后端 %s 已配置固定下载目标，不受 speedFiles 覆盖", sb.Ref))
		}
		return strings.TrimSpace(spec.DownloadURL), "backend_fixed_url", "backend_fixed", nil
	}

	checkLayer := func(rt *store.PrivateRuleRuntime, layer string) (cand string, candKind string, found bool) {
		if rt == nil {
			return "", "", false
		}
		dl := ""
		if rt.DownloadURL != nil {
			dl = strings.TrimSpace(*rt.DownloadURL)
		}
		sf := ""
		if rt.SpeedFiles != nil && len(*rt.SpeedFiles) > 0 {
			for _, f := range *rt.SpeedFiles {
				if f = strings.TrimSpace(f); f != "" {
					sf = f
					break
				}
			}
		}
		if dl != "" && sf != "" && dl != sf {
			addDiag("download_target_layer_conflict", "warning", "runtime",
				fmt.Sprintf("层 %s 同时配置了 downloadURL 与 speedFiles，已确定采用显式 downloadURL 并记录冲突", layer))
		}
		if dl != "" {
			if strings.EqualFold(dl, "DYNAMIC:ALL") {
				return "DYNAMIC:ALL", "dynamic_all", true
			}
			return dl, "explicit_url", true
		}
		if sf != "" {
			if strings.EqualFold(sf, "DYNAMIC:ALL") {
				return "DYNAMIC:ALL", "dynamic_all", true
			}
			return sf, "speed_files_pool", true
		}
		return "", "", false
	}

	layers := []struct {
		rt   *store.PrivateRuleRuntime
		name string
	}{
		{tplRT, "template"},
		{ruleRT, "personal_rule"},
		{sb.Option, "backend_option"},
		{globalRT, "global_runtime"},
	}
	for _, l := range layers {
		if c, k, ok := checkLayer(l.rt, l.name); ok {
			urlVal, kind, src = c, k, l.name
			break
		}
	}

	if urlVal == "" && strings.TrimSpace(spec.DownloadURL) != "" {
		urlVal = strings.TrimSpace(spec.DownloadURL)
		if strings.EqualFold(urlVal, "DYNAMIC:ALL") {
			kind = "dynamic_all"
		} else {
			kind = "backend_spec_url"
		}
		src = "backend_spec"
	}
	if urlVal == "" && strings.TrimSpace(policy.DefaultDownloadURL) != "" {
		urlVal = strings.TrimSpace(policy.DefaultDownloadURL)
		kind = "service_default"
		src = "service_default"
	}
	if urlVal == "" {
		addDiag("download_target_missing", "blocker", "runtime",
			fmt.Sprintf("后端 %s 缺少已批准的下载测速目标 URL", sb.Ref))
		return "", "", "", errors.New("download target missing")
	}

	if strings.EqualFold(urlVal, "DYNAMIC:ALL") {
		if spec.APIVersion == miaospeed.APIV2 {
			addDiag("download_dynamic_all_disallowed_api_v2", "blocker", "runtime",
				fmt.Sprintf("API v2 后端 %s 禁止使用 DYNAMIC:ALL 下载目标", sb.Ref))
			return "", "", "", errors.New("DYNAMIC:ALL disallowed on API v2")
		}
		if !policy.AllowDynamicAll || (len(policy.ApprovedDownloadURLs) == 0 && catalog.GlobalSpeedFileCount == 0) {
			addDiag("download_dynamic_all_requires_candidates", "blocker", "runtime",
				fmt.Sprintf("后端 %s 使用 DYNAMIC:ALL 需要启用开关且具备已批准候选", sb.Ref))
			return "", "", "", errors.New("DYNAMIC:ALL requires explicit approval and candidates")
		}
		return "DYNAMIC:ALL", "dynamic_all", src, nil
	}

	if src == "backend_spec" || src == "service_default" || (strings.TrimSpace(spec.DownloadURL) != "" && urlVal == strings.TrimSpace(spec.DownloadURL)) {
		return urlVal, kind, src, nil
	}
	for _, allowed := range policy.ApprovedDownloadURLs {
		if strings.TrimSpace(allowed) == urlVal {
			return urlVal, kind, src, nil
		}
	}
	addDiag("download_target_unapproved", "blocker", "runtime",
		fmt.Sprintf("后端 %s 解析得到的下载目标未在服务端许可清单中", sb.Ref))
	return "", "", "", errors.New("download target is not on admin allowlist")
}

func resolveUnitDNS(
	sb migrate.StaticBackend,
	spec scheduler.BackendSpec,
	tplRT, ruleRT, globalRT *store.PrivateRuleRuntime,
	dnsInject bool,
	subDNS []string,
	subDNSStatus string,
	subDNSReason string,
	addDiag func(code, sev, scope, msg string),
) (servers []string, configuredCount int, source string, explicitEmpty bool, injected bool) {
	// Resolve per-backend base DNS strictly distinguishing explicit empty []string{} from absent nil!
	switch {
	case tplRT != nil && tplRT.DNSServers != nil:
		servers = cleanDNSList(*tplRT.DNSServers)
		source = "template"
		explicitEmpty = len(servers) == 0
	case ruleRT != nil && ruleRT.DNSServers != nil:
		servers = cleanDNSList(*ruleRT.DNSServers)
		source = "personal_rule"
		explicitEmpty = len(servers) == 0
	case sb.Option != nil && sb.Option.DNSServers != nil:
		servers = cleanDNSList(*sb.Option.DNSServers)
		source = "backend_option"
		explicitEmpty = len(servers) == 0
	case spec.HasExplicitDNS || spec.DNSServers != nil:
		servers = cleanDNSList(spec.DNSServers)
		source = "backend_spec"
		explicitEmpty = len(servers) == 0
	case globalRT != nil && globalRT.DNSServers != nil:
		servers = cleanDNSList(*globalRT.DNSServers)
		source = "global_runtime"
		explicitEmpty = len(servers) == 0
	default:
		servers = []string{}
		source = "default_empty"
	}

	configuredCount = len(servers)
	if explicitEmpty {
		source += "_explicit_empty"
	}

	if !dnsInject {
		return servers, configuredCount, source, explicitEmpty, false
	}

	// Explicit DNS injection enabled: prepend validated subscription DNS while retaining backend DNS!
	switch subDNSStatus {
	case "valid":
		if len(subDNS) > 0 {
			merged := make([]string, 0, len(subDNS)+len(servers))
			seen := make(map[string]bool, len(subDNS)+len(servers))
			for _, s := range subDNS {
				if !seen[s] {
					seen[s] = true
					merged = append(merged, s)
				}
			}
			for _, s := range servers {
				if !seen[s] {
					seen[s] = true
					merged = append(merged, s)
				}
			}
			if subDNSReason != "" {
				addDiag(subDNSReason, "info", "runtime", fmt.Sprintf("后端 %s 已置前注入已验证的订阅 DNS，跳过不支持编码项", sb.Ref))
			}
			return merged, configuredCount, "injected_subscription_plus_" + source, false, true
		}
		addDiag("subscription_dns_missing_fallback_backend", "info", "runtime",
			fmt.Sprintf("后端 %s 已启用 DNS 注入但订阅缺少 DNS 配置，已回退到后端 DNS", sb.Ref))
		return servers, configuredCount, source + "_fallback_sub_dns_missing", explicitEmpty, false

	case "unsupported":
		addDiag("subscription_dns_encoding_unsupported", "warning", "runtime",
			fmt.Sprintf("后端 %s 订阅 DNS 含不支持的安全编码，不照搬任意字段，已回退到后端 DNS", sb.Ref))
		return servers, configuredCount, source + "_fallback_sub_dns_unsupported", explicitEmpty, false

	case "invalid":
		addDiag("subscription_dns_invalid_fallback_backend", "warning", "runtime",
			fmt.Sprintf("后端 %s 订阅 DNS 无效或指向非公网地址，已回退到后端 DNS", sb.Ref))
		return servers, configuredCount, source + "_fallback_sub_dns_invalid", explicitEmpty, false

	default:
		addDiag("subscription_dns_missing_fallback_backend", "info", "runtime",
			fmt.Sprintf("后端 %s 已启用 DNS 注入但订阅缺少 DNS 配置，已回退到后端 DNS", sb.Ref))
		return servers, configuredCount, source + "_fallback_sub_dns_missing", explicitEmpty, false
	}
}

func cleanDNSList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func hasAnySpeedFiles(rts ...*store.PrivateRuleRuntime) bool {
	for _, rt := range rts {
		if rt != nil && rt.SpeedFiles != nil && len(*rt.SpeedFiles) > 0 {
			return true
		}
	}
	return false
}

func strVal(rt *store.PrivateRuleRuntime, fn func(*store.PrivateRuleRuntime) *string) string {
	if rt == nil {
		return ""
	}
	p := fn(rt)
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func intVal(rt *store.PrivateRuleRuntime, fn func(*store.PrivateRuleRuntime) *int64) *int64 {
	if rt == nil {
		return nil
	}
	return fn(rt)
}

func resolveUint16Chain(tpl, rule, opt, glob *int64, specVal, defVal uint16) (uint16, string) {
	if tpl != nil {
		return uint16(*tpl), "template"
	}
	if rule != nil {
		return uint16(*rule), "personal_rule"
	}
	if opt != nil {
		return uint16(*opt), "backend_option"
	}
	if glob != nil {
		return uint16(*glob), "global_runtime"
	}
	if specVal > 0 {
		return specVal, "backend_spec"
	}
	return defVal, "service_default"
}

func resolveUintChain(tpl, rule, opt, glob *int64, specVal, defVal uint) (uint, string) {
	if tpl != nil {
		return uint(*tpl), "template"
	}
	if rule != nil {
		return uint(*rule), "personal_rule"
	}
	if opt != nil {
		return uint(*opt), "backend_option"
	}
	if glob != nil {
		return uint(*glob), "global_runtime"
	}
	if specVal > 0 {
		return specVal, "backend_spec"
	}
	return defVal, "service_default"
}

func sumUnitCosts(units []UnitPlanSummary) (int, int) {
	totalNodes := 0
	totalWork := 0
	for _, u := range units {
		totalNodes += u.NodeCost
		totalWork += u.WorkCost
	}
	return totalNodes, totalWork
}
