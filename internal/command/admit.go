package command

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

// AdmitPolicy holds server-approved candidate allowlists for Ping URLs, STUN URLs, and Download
// targets so rules/templates can only select from admin-approved endpoints (Spec §5.1).
type AdmitPolicy struct {
	ApprovedPingURLs     []string
	ApprovedSTUNURLs     []string
	ApprovedDownloadURLs []string
	AllowDynamicAll      bool // only permitted on API v1 when candidates exist; ALWAYS forbidden on API v2
	DefaultPingURL       string
	DefaultDownloadURL   string
}

// UnitPlanSummary is the strictly sanitized per-backend execution plan summary safe for Preview/audit.
// It NEVER exposes raw DNS IP addresses, raw download/ping/STUN URLs, credentials, or raw nodes.
type UnitPlanSummary struct {
	BackendAlias        string   `json:"backend_alias"`
	BackendRef          string   `json:"backend_ref"`
	APIVersion          int      `json:"api_version"`
	Mode                string   `json:"mode"`
	Matrices            []string `json:"matrices"`
	DurationS           int64    `json:"duration_s"`
	DurationSource      string   `json:"duration_source"`
	Threads             uint     `json:"threads"`
	ThreadsSource       string   `json:"threads_source"`
	DownloadTargetKind  string   `json:"download_target_kind"`
	DownloadSource      string   `json:"download_source"`
	PingTargetSource    string   `json:"ping_target_source"`
	PingAverageOver     uint16   `json:"ping_average_over"`
	PingAverageSource   string   `json:"ping_average_source"`
	STUNSource          string   `json:"stun_source"`
	STUNConfigured      bool     `json:"stun_configured"`
	TaskRetry           uint     `json:"task_retry"`
	TaskRetrySource     string   `json:"task_retry_source"`
	TaskTimeoutMs       uint     `json:"task_timeout_ms"`
	TaskTimeoutSource   string   `json:"task_timeout_source"`
	DNSCount            int      `json:"dns_count"`
	DNSSource           string   `json:"dns_source"`
	DNSExplicitEmpty    bool     `json:"dns_explicit_empty"`
	DNSInjectionApplied bool     `json:"dns_injection_applied"`
	NodeCost            int      `json:"node_cost"`
	WorkCost            int      `json:"work_cost"`
	SortMode            string   `json:"sort_mode"`
	SortSource          string   `json:"sort_source"`
	DispatchMode        string   `json:"dispatch_mode"`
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
type AdmitPlanResult struct {
	Replayed       bool              `json:"replayed"`
	Task           store.TaskBrief   `json:"task"`
	UnitIDs        []string          `json:"unit_ids,omitempty"`
	DispatchMode   string            `json:"dispatch_mode"`
	TotalNodeUnits int               `json:"total_node_units"`
	TotalWorkUnits int               `json:"total_work_units"`
	UnitPlans      []UnitPlanSummary `json:"unit_plans"`
	Diagnostics    []Diagnostic      `json:"diagnostics,omitempty"`
	Preview        PlanPreview       `json:"preview"`
}

// Admitter builds deterministic per-backend UnitPlans from an M10 PreparedPlan and atomically
// admits them into the shared v0.2 Scheduler & SQLite Store with live M07 auth, owner-scoped
// idempotency, exact per-unit quota reservation, and sequential/pipeline/concurrent dispatch (M11).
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
		policy:     policy,
	}, nil
}

// BuildUnitPlans resolves exact per-backend protocol execution specs and sanitized UnitPlan summaries
// strictly from an M10 PreparedPlan (never re-parsing the command or re-fetching the subscription).
func (a *Admitter) BuildUnitPlans(prepared *PreparedPlan) ([]UnitPlanSummary, []scheduler.UnitExecutionSpec, []Diagnostic, error) {
	if prepared == nil || prepared.IsCleared() || prepared.Status() != StatusReady {
		return nil, nil, nil, ErrPlanNotReady
	}
	priv := prepared.private
	if len(priv.nodes) == 0 || len(priv.selectedBackends) == 0 || len(priv.resolvedChecks) == 0 {
		return nil, nil, nil, ErrPlanNotReady
	}

	var diags []Diagnostic
	addDiag := func(code, sev, scope, msg string) {
		diags = append(diags, Diagnostic{Code: code, Severity: sev, Scope: scope, Message: msg})
	}

	// Compile ordered executable Miaospeed matrices once (identical across all backends, preserving rank order!).
	matrices, hasDownload, hasUDP, err := compileExecutableMatrices(priv.resolvedChecks)
	if err != nil {
		addDiag("unit_matrix_not_executable", "blocker", "checks", "计划包含当前阶段不可执行的检测项，拒绝删项冒充成功")
		return nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, err)
	}
	unitMode := task.ModePing
	if hasDownload {
		unitMode = task.ModeSpeed
	}
	matrixNames := make([]string, len(matrices))
	for i, m := range matrices {
		matrixNames[i] = string(m.Type)
	}

	var tplRT, ruleRT, globalRT *store.PrivateRuleRuntime
	if priv.template != nil {
		tplRT = priv.template.Runtime
	}
	if priv.ownedRule != nil {
		ruleRT = priv.ownedRule.Payload.Runtime
	}
	globalRT = a.catalog.GlobalRuntime

	summaries := make([]UnitPlanSummary, 0, len(priv.selectedBackends))
	execSpecs := make([]scheduler.UnitExecutionSpec, 0, len(priv.selectedBackends))
	nodeCount := len(priv.nodes)
	isAdmin := priv.principal != nil && priv.principal.Role == "admin"

	for idx, sb := range priv.selectedBackends {
		br, ok := a.sched.Backend(sb.ID)
		if !ok {
			addDiag("backend_not_registered", "blocker", "backend", fmt.Sprintf("后端 %s 未在调度器注册表中启用，不静默执行子集", sb.Ref))
			return nil, nil, diags, fmt.Errorf("%w: backend %s not registered", ErrUnitPlanRejected, sb.Ref)
		}
		if int(br.Spec.APIVersion) != sb.APIVersion {
			addDiag("plan_stale_backend_config", "blocker", "backend", fmt.Sprintf("后端 %s 协议版本配置已变更，旧计划失效", sb.Ref))
			return nil, nil, diags, ErrPlanStale
		}
		if _, modeOK := br.Modes[unitMode]; !modeOK {
			addDiag("backend_mode_unsupported", "blocker", "backend", fmt.Sprintf("后端 %s 未授权或不支持 %s 模式，不静默改投", sb.Ref, unitMode))
			return nil, nil, diags, fmt.Errorf("%w: backend %s does not support mode %s", ErrUnitPlanRejected, sb.Ref, unitMode)
		}
		if hasUDP && !br.Spec.SupportsUDP {
			addDiag("backend_udp_unsupported", "blocker", "backend", fmt.Sprintf("后端 %s 未声明 UDP_TYPE 能力，拒绝悄悄移除 UDP 项或运行子集", sb.Ref))
			return nil, nil, diags, fmt.Errorf("%w: backend %s lacks UDP support", ErrUnitPlanRejected, sb.Ref)
		}

		// 1. Duration & Threads (per-backend from Preview + tightest upper bound verification against backend Spec!).
		var effDur int64
		var durSrc string
		var effThr uint
		var thrSrc string
		if unitMode == task.ModeSpeed {
			if idx >= len(prepared.preview.Backends.Selected) ||
				prepared.preview.Backends.Selected[idx].Duration == nil ||
				prepared.preview.Backends.Selected[idx].Duration.Effective == nil ||
				prepared.preview.Backends.Selected[idx].Threads == nil ||
				prepared.preview.Backends.Selected[idx].Threads.Effective == nil {
				return nil, nil, diags, ErrPlanNotReady
			}
			effDur = *prepared.preview.Backends.Selected[idx].Duration.Effective
			durSrc = prepared.preview.Backends.Selected[idx].Duration.Source
			effThr = uint(*prepared.preview.Backends.Selected[idx].Threads.Effective)
			thrSrc = prepared.preview.Backends.Selected[idx].Threads.Source

			// Re-verify tightest caps including backend runtime spec caps (NEVER silently truncate!).
			maxDur := ProtocolMaxDurationS
			if priv.principal != nil && priv.principal.MaxDownloadDurationS > 0 && priv.principal.MaxDownloadDurationS < maxDur {
				maxDur = priv.principal.MaxDownloadDurationS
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
				return nil, nil, diags, fmt.Errorf("%w: duration exceeds limit", ErrUnitPlanRejected)
			}

			maxThr := ProtocolMaxThreads
			if priv.principal != nil && priv.principal.MaxDownloadThreads > 0 && int64(priv.principal.MaxDownloadThreads) < maxThr {
				maxThr = int64(priv.principal.MaxDownloadThreads)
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
				return nil, nil, diags, fmt.Errorf("%w: threads exceeds limit", ErrUnitPlanRejected)
			}
		} else {
			durSrc = "not_applicable"
			thrSrc = "not_applicable"
		}

		// 2. Ping URL / PingAverageOver / STUN URL / TaskRetry / TaskTimeout (template > personal_rule > backend.option > global > backend_spec > default).
		pingURL, pingSrc, err := a.resolveApprovedURL(
			"ping",
			strVal(tplRT, func(rt *store.PrivateRuleRuntime) *string { return rt.PingURL }),
			strVal(ruleRT, func(rt *store.PrivateRuleRuntime) *string { return rt.PingURL }),
			strVal(sb.Option, func(rt *store.PrivateRuleRuntime) *string { return rt.PingURL }),
			strVal(globalRT, func(rt *store.PrivateRuleRuntime) *string { return rt.PingURL }),
			br.Spec.PingAddress,
			a.policy.DefaultPingURL,
			a.policy.ApprovedPingURLs,
		)
		if err != nil {
			addDiag("ping_url_unapproved", "blocker", "runtime", fmt.Sprintf("后端 %s 解析得到的 Ping 目标未在服务端许可清单中", sb.Ref))
			return nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, err)
		}

		stunURL, stunSrc, err := a.resolveApprovedURL(
			"stun",
			strVal(tplRT, func(rt *store.PrivateRuleRuntime) *string { return rt.STUNURL }),
			strVal(ruleRT, func(rt *store.PrivateRuleRuntime) *string { return rt.STUNURL }),
			strVal(sb.Option, func(rt *store.PrivateRuleRuntime) *string { return rt.STUNURL }),
			strVal(globalRT, func(rt *store.PrivateRuleRuntime) *string { return rt.STUNURL }),
			br.Spec.STUNURL,
			"",
			a.policy.ApprovedSTUNURLs,
		)
		if err != nil {
			addDiag("stun_url_unapproved", "blocker", "runtime", fmt.Sprintf("后端 %s 解析得到的 STUN 目标未在服务端许可清单中", sb.Ref))
			return nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, err)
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
			return nil, nil, diags, fmt.Errorf("%w: pingAverageOver out of range", ErrUnitPlanRejected)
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
			return nil, nil, diags, fmt.Errorf("%w: taskRetry out of range", ErrUnitPlanRejected)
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
			return nil, nil, diags, fmt.Errorf("%w: taskTimeout out of range", ErrUnitPlanRejected)
		}

		// 3. Download Target (for speed mode ONLY; backend fixed URL ALWAYS wins over speedFiles!).
		var dlURL, dlKind, dlSrc string
		if unitMode == task.ModeSpeed {
			dlURL, dlKind, dlSrc, err = a.resolveDownloadTarget(sb, br.Spec, tplRT, ruleRT, globalRT, addDiag)
			if err != nil {
				return nil, nil, diags, fmt.Errorf("%w: %v", ErrUnitPlanRejected, err)
			}
		} else {
			dlKind = "not_applicable"
			dlSrc = "not_applicable"
		}

		// 4. DNS (independent per backend; explicit empty [] != absent nil; optional validated subscription DNS injection).
		dnsServers, dnsSrc, dnsExplicitEmpty, dnsInjected := resolveUnitDNS(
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
			Matrices:            matrixNames,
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
			DNSCount:            len(dnsServers),
			DNSSource:           dnsSrc,
			DNSExplicitEmpty:    dnsExplicitEmpty,
			DNSInjectionApplied: dnsInjected,
			NodeCost:            nodeCost,
			WorkCost:            workCost,
			SortMode:            prepared.preview.Sort.Effective,
			SortSource:          prepared.preview.Sort.Source,
			DispatchMode:        priv.dispatchMode,
		})
	}

	return summaries, execSpecs, diags, nil
}

// Admit verifies live M07 authorization & plan freshness, enforces owner-isolated idempotency,
// projects exact per-backend UnitPlans, and submits atomically into the shared Scheduler & Store.
func (a *Admitter) Admit(ctx context.Context, in AdmitPlanInput) (AdmitPlanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if in.Prepared == nil || in.Prepared.IsCleared() || in.Prepared.Status() != StatusReady {
		return AdmitPlanResult{}, ErrPlanNotReady
	}
	if !in.Actor.IsVerifiedPersonal() || in.Actor.UserID != in.Prepared.private.actor.UserID {
		return AdmitPlanResult{}, ErrPlanOwnerMismatch
	}
	idemKey := strings.TrimSpace(in.IdempotencyKey)
	if idemKey == "" {
		return AdmitPlanResult{}, ErrIdempotencyEmpty
	}

	// Build exact per-backend UnitPlans before admission (fails fast if any backend/cap/target is invalid).
	unitSummaries, execSpecs, diags, err := a.BuildUnitPlans(in.Prepared)
	if err != nil {
		return AdmitPlanResult{Diagnostics: diags}, err
	}

	// Live M07 pre-admit check (zero `in.Now` -> live in-tx UTC clock inside store!).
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
	if !subj.ExecutionPolicyReady || subj.Principal == nil {
		return AdmitPlanResult{}, store.ErrAuthDenied
	}

	// Compute owner-isolated idempotency digest and canonical semantic request hash.
	ownerID := subj.OwnerID
	idemHash := store.HMACHash(a.idemSecret, "v033-m11-idem", ownerID, idemKey)
	requestHash := computeAdmitRequestHash(ownerID, in.Prepared, execSpecs)

	// Re-verify private rule live before creating a new task (replay of already-committed identical key is handled inside AdmitTask).
	if in.Prepared.private.sourceCategory == "private_rule" {
		// Check if already committed first so an identical idempotent replay succeeds cleanly without re-checking mutable rule state.
		if brief, found, lErr := a.store.LookupIdempotency(ctx, ownerID, idemHash, requestHash, nil); lErr != nil {
			return AdmitPlanResult{}, lErr
		} else if found {
			totalNodes, totalWork := sumUnitCosts(unitSummaries)
			return AdmitPlanResult{
				Replayed:       true,
				Task:           brief,
				DispatchMode:   in.Prepared.private.dispatchMode,
				TotalNodeUnits: totalNodes,
				TotalWorkUnits: totalWork,
				UnitPlans:      unitSummaries,
				Diagnostics:    diags,
				Preview:        in.Prepared.Preview(),
			}, nil
		}

		lr, rErr := a.tgAuth.GetOwnedPrivateRule(ctx, in.Actor, in.Prepared.private.privateRuleName, in.Now)
		if rErr != nil {
			if errors.Is(rErr, store.ErrNotFound) {
				return AdmitPlanResult{}, ErrPlanStale
			}
			return AdmitPlanResult{}, rErr
		}
		if lr.ID != in.Prepared.private.privateRuleID || lr.Payload.URL != in.Prepared.private.privateRuleURL {
			return AdmitPlanResult{}, ErrPlanStale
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
		DownloadDuration: execSpecs[0].DownloadDuration,
		DownloadThreads:  execSpecs[0].DownloadThreads,
	})
	if err != nil {
		if errors.Is(err, store.ErrPlanStale) {
			return AdmitPlanResult{Diagnostics: diags}, ErrPlanStale
		}
		return AdmitPlanResult{Diagnostics: diags}, err
	}

	totalNodes, totalWork := sumUnitCosts(unitSummaries)
	return AdmitPlanResult{
		Replayed:       admitRes.Replayed,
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

func compileExecutableMatrices(items []migrate.ResolvedCheckItem) ([]miaospeed.MatrixEntry, bool, bool, error) {
	if len(items) == 0 {
		return nil, false, false, errors.New("empty check list")
	}
	out := make([]miaospeed.MatrixEntry, 0, len(items))
	hasDownload := false
	hasUDP := false
	for _, it := range items {
		if it.Blocked || it.ExecutionStatus != "supported" || it.CanonicalName == "" {
			return nil, false, false, fmt.Errorf("check %s is not executable (%s)", it.Identifier, it.ExecutionStatus)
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
		default:
			return nil, false, false, fmt.Errorf("matrix %s is preview-only in M11", it.Identifier)
		}
	}
	return out, hasDownload, hasUDP, nil
}

func (a *Admitter) resolveApprovedURL(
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
	// When no explicit allowlist is configured, allow only admin-owned static sources (backend_option/global)
	// and require template/rule overrides to match backendSpecVal or defaultVal.
	if src == "backend_option" || src == "global_runtime" {
		return chosen, src, nil
	}
	return "", src, fmt.Errorf("%s target override from %s requires explicit admin allowlist", kind, src)
}

func (a *Admitter) resolveDownloadTarget(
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

	// Check layer conflicts (both DownloadURL and SpeedFiles specified at the same layer).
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

	for _, layer := range []struct {
		rt   *store.PrivateRuleRuntime
		name string
	}{
		{tplRT, "template"},
		{ruleRT, "personal_rule"},
		{sb.Option, "backend_option"},
		{globalRT, "global_runtime"},
	} {
		if cand, ck, ok := checkLayer(layer.rt, layer.name); ok {
			urlVal, kind, src = cand, ck, layer.name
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
	} else if urlVal == "" && strings.TrimSpace(a.policy.DefaultDownloadURL) != "" {
		urlVal = strings.TrimSpace(a.policy.DefaultDownloadURL)
		kind = "service_default"
		src = "service_default"
	}

	if urlVal == "" {
		addDiag("download_target_missing", "blocker", "runtime", fmt.Sprintf("后端 %s 下行任务缺少已批准的下载目标", sb.Ref))
		return "", "", "", errors.New("missing approved download target")
	}

	if strings.EqualFold(urlVal, "DYNAMIC:ALL") {
		if spec.APIVersion == miaospeed.APIV2 {
			addDiag("download_dynamic_all_disallowed_api_v2", "blocker", "runtime",
				fmt.Sprintf("API v2 后端 %s 禁止使用 DYNAMIC:ALL 下载目标", sb.Ref))
			return "", "", "", errors.New("DYNAMIC:ALL disallowed on API v2")
		}
		if !a.policy.AllowDynamicAll || (len(a.policy.ApprovedDownloadURLs) == 0 && a.catalog.GlobalSpeedFileCount == 0) {
			addDiag("download_dynamic_all_requires_candidates", "blocker", "runtime",
				fmt.Sprintf("后端 %s 使用 DYNAMIC:ALL 需要启用开关且具备已批准候选", sb.Ref))
			return "", "", "", errors.New("DYNAMIC:ALL requires explicit approval and candidates")
		}
		return "DYNAMIC:ALL", "dynamic_all", src, nil
	}

	// Concrete download URL must be admin-approved (either backend_spec/service_default or on ApprovedDownloadURLs).
	if src == "backend_spec" || src == "service_default" || urlVal == strings.TrimSpace(spec.DownloadURL) {
		return urlVal, kind, src, nil
	}
	for _, allowed := range a.policy.ApprovedDownloadURLs {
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
) (servers []string, source string, explicitEmpty bool, injected bool) {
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

	if explicitEmpty {
		source += "_explicit_empty"
	}

	if !dnsInject {
		return servers, source, explicitEmpty, false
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
			return merged, "injected_subscription_plus_" + source, false, true
		}
		addDiag("subscription_dns_missing_fallback_backend", "info", "runtime",
			fmt.Sprintf("后端 %s 已启用 DNS 注入但订阅缺少 DNS 配置，已回退到后端 DNS", sb.Ref))
		return servers, source + "_fallback_sub_dns_missing", explicitEmpty, false

	case "unsupported":
		addDiag("subscription_dns_encoding_unsupported", "warning", "runtime",
			fmt.Sprintf("后端 %s 订阅 DNS 含不支持的安全编码，不照搬任意字段，已回退到后端 DNS", sb.Ref))
		return servers, source + "_fallback_sub_dns_unsupported", explicitEmpty, false

	case "invalid":
		addDiag("subscription_dns_invalid_fallback_backend", "warning", "runtime",
			fmt.Sprintf("后端 %s 订阅 DNS 无效或指向非公网地址，已回退到后端 DNS", sb.Ref))
		return servers, source + "_fallback_sub_dns_invalid", explicitEmpty, false

	default:
		addDiag("subscription_dns_missing_fallback_backend", "info", "runtime",
			fmt.Sprintf("后端 %s 已启用 DNS 注入但订阅缺少 DNS 配置，已回退到后端 DNS", sb.Ref))
		return servers, source + "_fallback_sub_dns_missing", explicitEmpty, false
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

func computeAdmitRequestHash(ownerID string, prepared *PreparedPlan, specs []scheduler.UnitExecutionSpec) string {
	nodeHash := sha256.New()
	for _, n := range prepared.private.nodes {
		_, _ = nodeHash.Write([]byte(fmt.Sprintf("%d:%s\n%d:%s\n", len(n.Name), n.Name, len(n.Payload), n.Payload)))
	}
	canonical := struct {
		OwnerID        string                        `json:"owner_id"`
		CommandKind    CommandKind                   `json:"command_kind"`
		SourceCategory string                        `json:"source_category"`
		DispatchMode   string                        `json:"dispatch_mode"`
		SortMode       string                        `json:"sort_mode"`
		NodesDigest    string                        `json:"nodes_digest"`
		Units          []scheduler.UnitExecutionSpec `json:"units"`
	}{
		OwnerID:        ownerID,
		CommandKind:    prepared.preview.CommandKind,
		SourceCategory: prepared.private.sourceCategory,
		DispatchMode:   prepared.private.dispatchMode,
		SortMode:       string(prepared.private.resolvedSort),
		NodesDigest:    hex.EncodeToString(nodeHash.Sum(nil)),
		Units:          specs,
	}
	b, _ := json.Marshal(canonical)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
