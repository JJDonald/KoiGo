package migrate

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	// PlanSchemaVersion is the output schema version for `koigo migrate plan`.
	PlanSchemaVersion = 1
	// ApplySchemaVersion is the output schema version for `koigo migrate apply`.
	ApplySchemaVersion = 1
	// MigrationPolicyVersion identifies the M06 dynamic-scope import policy ruleset.
	// Bumped to m06-v2 after completing lossless PrivateRuleRuntime extraction & LegacyRuleLimits
	// so old lossy m06-v1 plans/receipts can never be replayed as lossless success.
	MigrationPolicyVersion = "m06-v2"
	// PlanHMACPurpose isolates plan_id HMACs from all other HMAC domains.
	PlanHMACPurpose = "koigo:migrate:plan:v1"
)

// PlanDecisionAction classifies the explicit disposition of every source item in M06.
type PlanDecisionAction string

const (
	DecisionImport     PlanDecisionAction = "import"
	DecisionQuarantine PlanDecisionAction = "quarantine"
	DecisionStaticOnly PlanDecisionAction = "static_only"
	DecisionBlock      PlanDecisionAction = "block"
)

// PlanFindingImpact distinguishes dynamic-scope blockers/quarantines from static-only execution findings.
type PlanFindingImpact string

const (
	ImpactDynamicBlock      PlanFindingImpact = "dynamic_block"
	ImpactDynamicQuarantine PlanFindingImpact = "dynamic_quarantine"
	ImpactDynamicWarning    PlanFindingImpact = "dynamic_warning"
	ImpactDynamicInfo       PlanFindingImpact = "dynamic_info"
	ImpactStaticOnlyBlock   PlanFindingImpact = "static_only_block"
	ImpactStaticOnlyWarning PlanFindingImpact = "static_only_warning"
	ImpactStaticOnlyInfo    PlanFindingImpact = "static_only_info"
	ImpactError             PlanFindingImpact = "error"
)

// PlanFinding preserves every sanitized diagnostic from M01-M05 and M06 while clearly
// tagging whether it blocks the dynamic trial migration or only static execution readiness.
type PlanFinding struct {
	Code     string            `json:"code"`
	Severity Severity          `json:"severity"`
	Impact   PlanFindingImpact `json:"impact"`
	Scope    string            `json:"scope"`
	Path     string            `json:"path"`
	Ref      string            `json:"ref,omitempty"`
	Line     int               `json:"line,omitempty"`
	Column   int               `json:"column,omitempty"`
	Message  string            `json:"message"`
}

// PlanDecisionCounts provides closed accounting across all source items.
type PlanDecisionCounts struct {
	Total      int `json:"total"`
	Import     int `json:"import"`
	Quarantine int `json:"quarantine"`
	StaticOnly int `json:"static_only"`
	Block      int `json:"block"`
}

// PlanSourceSummary distinguishes global check status from dynamic trial migration readiness.
type PlanSourceSummary struct {
	GlobalCheckStatus       ReportStatus       `json:"global_check_status"`
	GlobalFindingsBlocker   int                `json:"global_findings_blocker"`
	GlobalFindingsWarning   int                `json:"global_findings_warning"`
	GlobalFindingsInfo      int                `json:"global_findings_info"`
	DynamicBlockers         int                `json:"dynamic_blockers"`
	StaticOnlyBlockers      int                `json:"static_only_blockers"`
	SourceCounts            Counts             `json:"source_counts"`
	DecisionCounts          PlanDecisionCounts `json:"decision_counts"`
	PlannedIdentities       int                `json:"planned_identities"`
	PlannedActiveGrants     int                `json:"planned_active_grants"`
	PlannedAdminGrants      int                `json:"planned_admin_grants"`
	PlannedUseGrants        int                `json:"planned_use_grants"`
	PlannedInviteGrants     int                `json:"planned_invite_grants"`
	PlannedRevokedGrants    int                `json:"planned_revoked_grants"`
	PlannedQuarantinedIDs   int                `json:"planned_quarantined_identities"`
	PlannedActiveRules      int                `json:"planned_active_rules"`
	PlannedQuarantinedRules int                `json:"planned_quarantined_rules"`
	PlannedStaticTemplates  int                `json:"planned_static_templates"`
}

// PlanDecision records the explicit, non-silent disposition of one source item.
type PlanDecision struct {
	ObjectKind   string             `json:"object_kind"`
	SourceIndex  int                `json:"source_index"`
	SourceRef    string             `json:"source_ref"`
	SourcePath   string             `json:"source_path"`
	Action       PlanDecisionAction `json:"action"`
	TargetTable  string             `json:"target_table,omitempty"`
	TargetStatus string             `json:"target_status,omitempty"`
	ReasonCode   string             `json:"reason_code"`
	Reason       string             `json:"reason"`
	Line         int                `json:"line,omitempty"`
	Column       int                `json:"column,omitempty"`
}

// PlanReport is the sanitized read-only output of `koigo migrate plan`.
type PlanReport struct {
	SchemaVersion int               `json:"schema_version"`
	Status        ReportStatus      `json:"status"`
	PlanID        string            `json:"plan_id,omitempty"`
	PolicyVersion string            `json:"policy_version"`
	TargetSchema  int               `json:"target_schema"`
	DataKeyID     string            `json:"data_key_id,omitempty"`
	IndexKeyID    string            `json:"index_key_id,omitempty"`
	SourceSummary PlanSourceSummary `json:"source_summary"`
	Decisions     []PlanDecision    `json:"decisions"`
	Findings      []PlanFinding     `json:"findings"`
}

// ApplyStatus describes the outcome of `koigo migrate apply`.
type ApplyStatus string

const (
	ApplyStatusApplied       ApplyStatus = "applied"
	ApplyStatusReplayed      ApplyStatus = "replayed"
	ApplyStatusBlocked       ApplyStatus = "blocked"
	ApplyStatusError         ApplyStatus = "error"
	ApplyStatusCommitUnknown ApplyStatus = "commit_unknown"
)

// ApplyReceipt is the sanitized batch receipt persisted in migration_runs and returned by apply/replay.
// It explicitly records migration-time counts and NEVER represents live authorization state.
type ApplyReceipt struct {
	RunID                   string             `json:"run_id"`
	PlanID                  string             `json:"plan_id"`
	PolicyVersion           string             `json:"policy_version"`
	TargetSchema            int                `json:"target_schema"`
	FormatVersion           int                `json:"format_version"`
	DataKeyID               string             `json:"data_key_id"`
	IndexKeyID              string             `json:"index_key_id"`
	AppliedAt               string             `json:"applied_at"`
	ReceiptNote             string             `json:"receipt_note"`
	DecisionCounts          PlanDecisionCounts `json:"decision_counts"`
	IdentitiesWritten       int                `json:"identities_written"`
	IdentitiesQuarantined   int                `json:"identities_quarantined"`
	GrantsEnabled           int                `json:"grants_enabled"`
	GrantsRevokedRecorded   int                `json:"grants_revoked_recorded"`
	AdminGrants             int                `json:"admin_grants"`
	UseGrants               int                `json:"use_grants"`
	InviteGroupGrants       int                `json:"invite_group_grants"`
	PrivateRulesActive      int                `json:"private_rules_active"`
	PrivateRulesQuarantined int                `json:"private_rules_quarantined"`
	StaticNameReservations  int                `json:"static_name_reservations"`
	AuditOperations         int                `json:"audit_operations"`
}

// ApplyReport is the sanitized output of `koigo migrate apply`.
type ApplyReport struct {
	SchemaVersion int           `json:"schema_version"`
	Status        ApplyStatus   `json:"status"`
	Replayed      bool          `json:"replayed"`
	PlanID        string        `json:"plan_id,omitempty"`
	Receipt       *ApplyReceipt `json:"receipt,omitempty"`
	Guidance      string        `json:"guidance,omitempty"`
	Findings      []PlanFinding `json:"findings"`
}

// PlanOptions configures a strictly read-only dynamic migration plan run (M06).
type PlanOptions struct {
	ConfigPath    string
	TargetPath    string
	ResourcesRoot string
	KeyEnv        string
	IndexKeyEnv   string
}

// ApplyOptions configures an isolated, transactional trial migration apply run (M06).
type ApplyOptions struct {
	ConfigPath    string
	TargetPath    string
	ResourcesRoot string
	KeyEnv        string
	IndexKeyEnv   string
	ExpectPlanID  string
	Now           time.Time

	// Internal test hooks (never exposed via CLI flags).
	BeforeCommitHook       func(tx *sql.Tx) error
	CommitHook             func(tx *sql.Tx) error
	AfterCommitBeforeClose func(dbPath string) error
}

// ComputePlanID computes the versioned, purpose-isolated, length-prefixed HMAC plan identifier
// over the exact raw input bytes, canonical target path, policy version, target schema version,
// and key identifiers (never delimiter concatenation).
func ComputePlanID(rawInput []byte, canonicalTargetPath string, keys *store.CryptoKeyRing) string {
	return keys.PlanHMAC(
		PlanHMACPurpose,
		rawInput,
		[]byte(canonicalTargetPath),
		[]byte(MigrationPolicyVersion),
		[]byte(strconv.Itoa(store.CurrentSchemaVersion)),
		[]byte(keys.DataKeyID()),
		[]byte(keys.IndexKeyID()),
	)
}

type evaluatedMigrationPlan struct {
	report          PlanReport
	exitCode        int
	rawBytes        []byte
	sourceSHA256    string
	canonicalTarget string
	keys            *store.CryptoKeyRing
	identities      []store.TrialIdentityInput
	privateRules    []store.TrialPrivateRuleInput
	staticTemplates []store.TrialStaticTemplateInput
}

// Plan computes a strictly read-only M06 dynamic trial migration plan without creating directories,
// databases, lock files, WAL files, or calling store.Open.
func Plan(opts PlanOptions) (report PlanReport, exitCode int) {
	defer func() {
		if r := recover(); r != nil {
			report = newPlanErrorReport("internal_panic", "cli", "$", "迁移计划生成发生内部异常（细节已脱敏）")
			exitCode = ExitError
		}
	}()

	ev := evaluateMigrationPlan(opts, true)
	return ev.report, ev.exitCode
}

// Apply executes an isolated, single-transaction trial migration into a fresh or verified trial SQLite DB,
// requiring an exact plan_id match over the single-read input snapshot.
func Apply(ctx context.Context, opts ApplyOptions) (report ApplyReport, exitCode int) {
	defer func() {
		if r := recover(); r != nil {
			report = newApplyErrorReport("internal_panic", "cli", "$", "试迁移执行发生内部异常（细节已脱敏）", "")
			exitCode = ExitError
		}
	}()

	if strings.TrimSpace(opts.ExpectPlanID) == "" {
		return newApplyErrorReport("cli_expect_plan_required", "cli", "--expect-plan",
			"缺少必填参数 --expect-plan；必须先运行 migrate plan 并显式确认计划标识", ""), ExitError
	}

	ev := evaluateMigrationPlan(PlanOptions{
		ConfigPath:    opts.ConfigPath,
		TargetPath:    opts.TargetPath,
		ResourcesRoot: opts.ResourcesRoot,
		KeyEnv:        opts.KeyEnv,
		IndexKeyEnv:   opts.IndexKeyEnv,
	}, false)

	if ev.exitCode == ExitError {
		return ApplyReport{
			SchemaVersion: ApplySchemaVersion,
			Status:        ApplyStatusError,
			Findings:      ev.report.Findings,
		}, ExitError
	}
	if ev.exitCode == ExitBlocked {
		return ApplyReport{
			SchemaVersion: ApplySchemaVersion,
			Status:        ApplyStatusBlocked,
			Findings:      ev.report.Findings,
		}, ExitBlocked
	}

	// Verify --expect-plan against the single-read snapshot plan_id BEFORE touching target filesystem.
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(opts.ExpectPlanID)), []byte(ev.report.PlanID)) != 1 {
		f := PlanFinding{
			Code:     "plan_mismatch",
			Severity: SeverityBlocker,
			Impact:   ImpactDynamicBlock,
			Scope:    "plan",
			Path:     "--expect-plan",
			Message:  "提供的 --expect-plan 与当前输入快照、目标规范路径、策略版本或密钥计算出的计划标识不匹配，已拒绝写入（请重新运行 migrate plan 核对）",
		}
		return ApplyReport{
			SchemaVersion: ApplySchemaVersion,
			Status:        ApplyStatusBlocked,
			Findings:      []PlanFinding{f},
		}, ExitBlocked
	}

	countsJSONBytes, err := json.Marshal(ev.report.SourceSummary)
	if err != nil {
		return newApplyErrorReport("internal_encode_error", "cli", "$", "序列化迁移汇总计数失败", ""), ExitError
	}

	summary := ev.report.SourceSummary
	batch := store.TrialMigrationBatch{
		PlanID:          ev.report.PlanID,
		PolicyVersion:   MigrationPolicyVersion,
		SourceSHA256:    ev.sourceSHA256,
		CountsJSON:      string(countsJSONBytes),
		Identities:      ev.identities,
		PrivateRules:    ev.privateRules,
		StaticTemplates: ev.staticTemplates,
		Now:             opts.Now,
		BeforeCommitHook: func(tx *sql.Tx) error {
			if opts.BeforeCommitHook != nil {
				return opts.BeforeCommitHook(tx)
			}
			return nil
		},
		CommitHook:             opts.CommitHook,
		AfterCommitBeforeClose: opts.AfterCommitBeforeClose,
		BuildReceipt: func(runID string, appliedAt time.Time, auditOps int) (string, error) {
			rc := ApplyReceipt{
				RunID:                   runID,
				PlanID:                  ev.report.PlanID,
				PolicyVersion:           MigrationPolicyVersion,
				TargetSchema:            store.CurrentSchemaVersion,
				FormatVersion:           store.TrialPayloadFormatVersion,
				DataKeyID:               ev.keys.DataKeyID(),
				IndexKeyID:              ev.keys.IndexKeyID(),
				AppliedAt:               appliedAt.UTC().Format(time.RFC3339Nano),
				ReceiptNote:             "收据仅记录本次试迁移提交时的写入结果，不代表目标库当前的实时授权状态",
				DecisionCounts:          summary.DecisionCounts,
				IdentitiesWritten:       summary.PlannedIdentities,
				IdentitiesQuarantined:   summary.PlannedQuarantinedIDs,
				GrantsEnabled:           summary.PlannedActiveGrants + summary.PlannedInviteGrants,
				GrantsRevokedRecorded:   summary.PlannedRevokedGrants,
				AdminGrants:             summary.PlannedAdminGrants,
				UseGrants:               summary.PlannedUseGrants,
				InviteGroupGrants:       summary.PlannedInviteGrants,
				PrivateRulesActive:      summary.PlannedActiveRules,
				PrivateRulesQuarantined: summary.PlannedQuarantinedRules,
				StaticNameReservations:  summary.PlannedStaticTemplates,
				AuditOperations:         auditOps,
			}
			b, err := json.Marshal(rc)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
	}

	if ctx == nil {
		ctx = context.Background()
	}
	res, err := store.ApplyTrialMigration(ctx, opts.TargetPath, opts.ConfigPath, ev.keys, batch)
	if err != nil {
		return mapApplyStoreError(ev.report.PlanID, err)
	}

	var receipt ApplyReceipt
	if err := json.Unmarshal([]byte(res.ReceiptJSON), &receipt); err != nil {
		return newApplyErrorReport("receipt_decode_error", "store", "--target",
			"试迁移已提交但解析持久化收据失败，请勿自动重发，请以只读方式核对目标库 migration_runs", ""), ExitError
	}

	status := ApplyStatusApplied
	if res.Replayed {
		status = ApplyStatusReplayed
	}

	return ApplyReport{
		SchemaVersion: ApplySchemaVersion,
		Status:        status,
		Replayed:      res.Replayed,
		PlanID:        ev.report.PlanID,
		Receipt:       &receipt,
		Findings:      ev.report.Findings,
	}, ExitOK
}

func evaluateMigrationPlan(opts PlanOptions, forPlan bool) evaluatedMigrationPlan {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		return evaluatedMigrationPlan{
			report:   newPlanErrorReport("cli_config_required", "cli", "--config", "缺少必填参数 --config"),
			exitCode: ExitError,
		}
	}
	if strings.TrimSpace(opts.TargetPath) == "" {
		return evaluatedMigrationPlan{
			report:   newPlanErrorReport("cli_target_required", "cli", "--target", "缺少必填参数 --target"),
			exitCode: ExitError,
		}
	}
	if strings.TrimSpace(opts.KeyEnv) == "" {
		return evaluatedMigrationPlan{
			report:   newPlanErrorReport("cli_key_env_required", "cli", "--key-env", "缺少必填参数 --key-env（仅接收环境变量名，不接收密钥原文）"),
			exitCode: ExitError,
		}
	}
	if strings.TrimSpace(opts.IndexKeyEnv) == "" {
		return evaluatedMigrationPlan{
			report:   newPlanErrorReport("cli_index_key_env_required", "cli", "--index-key-env", "缺少必填参数 --index-key-env（仅接收环境变量名，不接收密钥原文）"),
			exitCode: ExitError,
		}
	}

	keys, keyErr := store.LoadCryptoKeyRingFromEnv(opts.KeyEnv, opts.IndexKeyEnv)
	if keyErr != nil {
		code, path, msg := classifyKeyError(keyErr)
		return evaluatedMigrationPlan{
			report:   newPlanErrorReport(code, "crypto", path, msg),
			exitCode: ExitError,
		}
	}

	canonTarget, err := store.CanonicalTargetPath(opts.TargetPath)
	if err != nil {
		return evaluatedMigrationPlan{
			report:   newPlanErrorReport("target_path_invalid", "target", "--target", "目标路径无效，无法规范化（路径已脱敏）"),
			exitCode: ExitError,
		}
	}

	col := NewCollector()
	rawBytes, ok := ReadConfigSnapshot(opts.ConfigPath, col)
	if !ok {
		return evaluatedMigrationPlan{
			report:   planErrorFromCollector(col, keys),
			exitCode: ExitError,
		}
	}

	root, ok := ParseYAMLRootBytes(rawBytes, col)
	if !ok {
		return evaluatedMigrationPlan{
			report:   planErrorFromCollector(col, keys),
			exitCode: ExitError,
		}
	}

	doc := ParseKoipyDoc(root, col)
	counts := Counts{
		Admins:   len(doc.Admins),
		Users:    len(doc.Users),
		Rules:    len(doc.Rules),
		Commands: len(doc.Bot.Commands),
		Backends: len(doc.SlaveConfig.Slaves),
		Scripts:  len(doc.ScriptConfig.Scripts),
	}
	for _, u := range doc.UnknownFields {
		counts.UnknownFields++
		if u.Security {
			counts.UnknownSecurityFields++
		}
	}

	m02Res := analyzeM02(doc, &counts, col)
	m03Res := analyzeM03(doc, m02Res, &counts, col)
	m04Res := analyzeM04(doc, opts.ResourcesRoot, m02Res, m03Res, &counts, col)
	previews := buildM05Previews(doc, m02Res, m03Res, m04Res, &counts, col)
	sections := updateSectionDispositions(doc.Sections, col)
	globalRep, _ := FinalizeReport(sections, counts, col, previews)

	planFindings := make([]PlanFinding, 0, len(globalRep.Findings)+8)
	staticOnlyBlockers := 0
	dynamicBlockersFromCheck := 0

	// Map each original check finding with explicit impact tag so nothing is dropped and
	// static-execution blockers remain distinct from dynamic-scope blockers.
	for _, f := range globalRep.Findings {
		impact := classifyCheckFindingImpact(f, doc, m02Res)
		if impact == ImpactStaticOnlyBlock {
			staticOnlyBlockers++
		} else if impact == ImpactDynamicBlock || impact == ImpactError {
			dynamicBlockersFromCheck++
		}
		planFindings = append(planFindings, PlanFinding{
			Code:     f.Code,
			Severity: f.Severity,
			Impact:   impact,
			Scope:    f.Scope,
			Path:     f.Path,
			Ref:      f.Ref,
			Line:     f.Line,
			Column:   f.Column,
			Message:  f.Message,
		})
	}

	// Read-only target, derived-path (-journal/-wal/-shm/.lock), alias, and stray-sidecar safety check
	// (never creates dirs, locks, DBs, or opens SQLite).
	targetCheckErr := store.CheckTargetDistinctFromSource(opts.ConfigPath, opts.TargetPath)
	if targetCheckErr == nil && forPlan {
		targetCheckErr = store.CheckPlanTargetSidecars(opts.TargetPath)
	}
	if targetCheckErr != nil {
		switch {
		case errors.Is(targetCheckErr, store.ErrTargetSameAsSource):
			planFindings = append(planFindings, PlanFinding{
				Code:     "target_same_as_source",
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "target",
				Path:     "--target",
				Message:  "目标库路径或其 SQLite/锁派生路径（.lock/-wal/-shm/-journal）与源配置文件或其文件别名冲突，严禁覆盖或删除源文件",
			})
		case errors.Is(targetCheckErr, store.ErrTargetNotRegularFile):
			planFindings = append(planFindings, PlanFinding{
				Code:     "target_not_regular_file",
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "target",
				Path:     "--target",
				Message:  "目标路径或其派生路径已存在且为目录、符号链接或非常规文件，拒绝作为试迁移目标",
			})
		case errors.Is(targetCheckErr, store.ErrDatabaseLocked):
			planFindings = append(planFindings, PlanFinding{
				Code:     "target_locked",
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "target",
				Path:     "--target",
				Message:  "目标库当前被另一运行中的进程/任务持锁，拒绝并发写入",
			})
		case errors.Is(targetCheckErr, store.ErrTargetStraySidecar):
			planFindings = append(planFindings, PlanFinding{
				Code:     "target_sidecar_exists",
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "target",
				Path:     "--target",
				Message:  "目标路径旁已存在非本次创建的 SQLite 回滚日志（-journal）、WAL/SHM 或游离锁文件，拒绝接管或打开 SQLite",
			})
		default:
			planFindings = append(planFindings, PlanFinding{
				Code:     "target_path_invalid",
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "target",
				Path:     "--target",
				Message:  "目标路径安全核验失败（细节已脱敏）",
			})
		}
	}

	// Build closed-accounting decisions and dynamic batch payloads.
	decisions, identities, privateRules, staticTemplates, extraFindings, stats := buildDynamicPlan(doc, m02Res, m03Res, m04Res, col)
	planFindings = append(planFindings, extraFindings...)

	// Count total dynamic blockers across findings and decisions.
	dynamicBlockers := 0
	for _, pf := range planFindings {
		if pf.Impact == ImpactDynamicBlock || pf.Impact == ImpactError {
			dynamicBlockers++
		}
	}
	decisionCounts := PlanDecisionCounts{Total: len(decisions)}
	for _, d := range decisions {
		switch d.Action {
		case DecisionImport:
			decisionCounts.Import++
		case DecisionQuarantine:
			decisionCounts.Quarantine++
		case DecisionStaticOnly:
			decisionCounts.StaticOnly++
		case DecisionBlock:
			decisionCounts.Block++
		}
	}
	if decisionCounts.Block > 0 && dynamicBlockers == 0 {
		dynamicBlockers = decisionCounts.Block
	}

	_ = dynamicBlockersFromCheck
	summary := PlanSourceSummary{
		GlobalCheckStatus:       globalRep.Status,
		GlobalFindingsBlocker:   globalRep.Counts.FindingsBlocker,
		GlobalFindingsWarning:   globalRep.Counts.FindingsWarning,
		GlobalFindingsInfo:      globalRep.Counts.FindingsInfo,
		DynamicBlockers:         dynamicBlockers,
		StaticOnlyBlockers:      staticOnlyBlockers,
		SourceCounts:            globalRep.Counts,
		DecisionCounts:          decisionCounts,
		PlannedIdentities:       stats.plannedIdentities,
		PlannedActiveGrants:     stats.plannedAdminGrants + stats.plannedUseGrants,
		PlannedAdminGrants:      stats.plannedAdminGrants,
		PlannedUseGrants:        stats.plannedUseGrants,
		PlannedInviteGrants:     stats.plannedInviteGrants,
		PlannedRevokedGrants:    stats.plannedRevokedGrants,
		PlannedQuarantinedIDs:   stats.plannedQuarantinedIDs,
		PlannedActiveRules:      stats.plannedActiveRules,
		PlannedQuarantinedRules: stats.plannedQuarantinedRules,
		PlannedStaticTemplates:  stats.plannedStaticTemplates,
	}

	srcHash := sha256.Sum256(rawBytes)
	rep := PlanReport{
		SchemaVersion: PlanSchemaVersion,
		PolicyVersion: MigrationPolicyVersion,
		TargetSchema:  store.CurrentSchemaVersion,
		DataKeyID:     keys.DataKeyID(),
		IndexKeyID:    keys.IndexKeyID(),
		SourceSummary: summary,
		Decisions:     decisions,
		Findings:      planFindings,
	}

	if dynamicBlockers > 0 {
		rep.Status = StatusBlocked
		return evaluatedMigrationPlan{
			report:          rep,
			exitCode:        ExitBlocked,
			rawBytes:        rawBytes,
			sourceSHA256:    hex.EncodeToString(srcHash[:]),
			canonicalTarget: canonTarget,
			keys:            keys,
		}
	}

	rep.Status = StatusOK
	rep.PlanID = ComputePlanID(rawBytes, canonTarget, keys)

	return evaluatedMigrationPlan{
		report:          rep,
		exitCode:        ExitOK,
		rawBytes:        rawBytes,
		sourceSHA256:    hex.EncodeToString(srcHash[:]),
		canonicalTarget: canonTarget,
		keys:            keys,
		identities:      identities,
		privateRules:    privateRules,
		staticTemplates: staticTemplates,
	}
}

type dynamicBatchStats struct {
	plannedIdentities       int
	plannedAdminGrants      int
	plannedUseGrants        int
	plannedInviteGrants     int
	plannedRevokedGrants    int
	plannedQuarantinedIDs   int
	plannedActiveRules      int
	plannedQuarantinedRules int
	plannedStaticTemplates  int
}

type identityBuilder struct {
	order []string
	byKey map[string]*identityAcc
}

type identityAcc struct {
	key         string
	kind        string
	lookupValue string
	profile     store.IdentityProfile
	isAdmin     bool
	isUser      bool
	isInviteGrp bool
	isRevoked   bool
	isPending   bool
}

func newIdentityBuilder() *identityBuilder {
	return &identityBuilder{
		byKey: make(map[string]*identityAcc),
	}
}

func (b *identityBuilder) getOrCreateUID(uid int64) *identityAcc {
	dec := strconv.FormatInt(uid, 10)
	key := "tg_uid:" + dec
	if existing, ok := b.byKey[key]; ok {
		return existing
	}
	acc := &identityAcc{
		key:         key,
		kind:        store.IdentityKindTelegramUID,
		lookupValue: dec,
		profile: store.IdentityProfile{
			Kind:        store.IdentityKindTelegramUID,
			TelegramUID: dec,
		},
	}
	b.order = append(b.order, key)
	b.byKey[key] = acc
	return acc
}

func (b *identityBuilder) getOrCreateGroup(chatID int64) *identityAcc {
	dec := strconv.FormatInt(chatID, 10)
	key := "tg_group:" + dec
	if existing, ok := b.byKey[key]; ok {
		return existing
	}
	acc := &identityAcc{
		key:         key,
		kind:        store.IdentityKindTelegramGroup,
		lookupValue: dec,
		profile: store.IdentityProfile{
			Kind:   store.IdentityKindTelegramGroup,
			ChatID: dec,
		},
	}
	b.order = append(b.order, key)
	b.byKey[key] = acc
	return acc
}

func (b *identityBuilder) getOrCreatePendingUsername(normUser string) *identityAcc {
	key := "tg_username_pending:" + normUser
	if existing, ok := b.byKey[key]; ok {
		return existing
	}
	acc := &identityAcc{
		key:         key,
		kind:        store.IdentityKindUsernamePending,
		lookupValue: normUser,
		profile: store.IdentityProfile{
			Kind:     store.IdentityKindUsernamePending,
			Username: normUser,
		},
		isPending: true,
	}
	b.order = append(b.order, key)
	b.byKey[key] = acc
	return acc
}

func buildDynamicPlan(
	doc *KoipyDoc,
	m02 *m02Result,
	m03 *m03Result,
	m04 *m04Result,
	col *Collector,
) (
	decisions []PlanDecision,
	identities []store.TrialIdentityInput,
	privateRules []store.TrialPrivateRuleInput,
	staticTemplates []store.TrialStaticTemplateInput,
	extraFindings []PlanFinding,
	stats dynamicBatchStats,
) {
	decisions = make([]PlanDecision, 0, len(doc.Admins)+len(doc.Users)+len(doc.Bot.InviteGroups)+len(doc.Rules)+len(doc.Bot.Commands)+len(doc.SlaveConfig.Slaves)+len(doc.ScriptConfig.Scripts)+16)
	idBuilder := newIdentityBuilder()

	// Track verified personal numeric UIDs granted admin / user access.
	adminUIDs := make(map[int64]bool)
	userUIDs := make(map[int64]bool)
	inviteGroupIDs := make(map[int64]bool)

	// 0. If a dynamic container itself (admin / user / bot.inviteGroup / rules) had a container-level
	// structural blocker (e.g. wrong YAML type producing 0 items), record an explicit block decision.
	for _, dc := range []struct {
		kind    string
		path    string
		present bool
		count   int
		nodePos Pos
	}{
		{"admin", "admin", doc.AdminNode != nil, len(doc.Admins), NodePos(doc.AdminNode)},
		{"user", "user", doc.UserNode != nil, len(doc.Users), NodePos(doc.UserNode)},
		{"invite_group", "bot.inviteGroup", doc.Bot.InvitePresent, len(doc.Bot.InviteGroups), doc.Bot.Pos},
		{"rule", "rules", doc.RulesNode != nil, len(doc.Rules), NodePos(doc.RulesNode)},
	} {
		if dc.present && dc.count == 0 && hasExactPathDynamicBlocker(dc.path, col, doc, m02) {
			decisions = append(decisions, PlanDecision{
				ObjectKind:   dc.kind,
				SourceIndex:  0,
				SourceRef:    "section:" + dc.path,
				SourcePath:   dc.path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "container_structure_invalid",
				Reason:       "动态配置段结构损坏或类型错误，无法安全解析，阻断本批导入",
				Line:         dc.nodePos.Line,
				Column:       dc.nodePos.Column,
			})
		}
	}

	// 1. Admins (personal numeric UIDs ONLY; negative groups, usernames, nulls, overflows BLOCK dynamic batch).
	for i, e := range doc.Admins {
		ref := fmt.Sprintf("admin[%d]", i)
		switch e.Kind {
		case IdentityInt64UID:
			acc := idBuilder.getOrCreateUID(e.IntVal)
			acc.isAdmin = true
			if adminUIDs[e.IntVal] {
				decisions = append(decisions, PlanDecision{
					ObjectKind:   "admin",
					SourceIndex:  i,
					SourceRef:    ref,
					SourcePath:   e.Path,
					Action:       DecisionImport,
					TargetTable:  "identities+grants",
					TargetStatus: "merged_duplicate",
					ReasonCode:   "admin_uid_duplicate_merged",
					Reason:       "重复的数字管理员 UID 已去重并归并至同一主体",
					Line:         e.Pos.Line,
					Column:       e.Pos.Column,
				})
			} else {
				adminUIDs[e.IntVal] = true
				decisions = append(decisions, PlanDecision{
					ObjectKind:   "admin",
					SourceIndex:  i,
					SourceRef:    ref,
					SourcePath:   e.Path,
					Action:       DecisionImport,
					TargetTable:  "identities+grants",
					TargetStatus: "active",
					ReasonCode:   "admin_uid_import",
					Reason:       "无损数字管理员 UID 导入为主体并授予独立 admin 权限",
					Line:         e.Pos.Line,
					Column:       e.Pos.Column,
				})
			}
		case IdentityUsername, IdentityNull:
			extraFindings = append(extraFindings, PlanFinding{
				Code:     "admin_identity_ambiguous",
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "identity",
				Path:     e.Path,
				Ref:      ref,
				Line:     e.Pos.Line,
				Column:   e.Pos.Column,
				Message:  "管理员条目为用户名或空值，无法证明唯一不可变个人数字 UID；管理员身份歧义阻断本批动态导入",
			})
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "admin",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   e.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "admin_identity_ambiguous",
				Reason:       "管理员身份存在歧义（非正数个人 UID），阻断本批导入",
				Line:         e.Pos.Line,
				Column:       e.Pos.Column,
			})
		default:
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "admin",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   e.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "admin_identity_invalid",
				Reason:       "管理员条目为负群号、零值、溢出或非法类型，阻断本批导入",
				Line:         e.Pos.Line,
				Column:       e.Pos.Column,
			})
		}
	}

	// 2. Users (personal numeric UIDs -> import; negative group IDs & usernames -> quarantine pending_review without use grant; unparseable -> block).
	for i, e := range doc.Users {
		ref := fmt.Sprintf("user[%d]", i)
		switch e.Kind {
		case IdentityInt64UID:
			acc := idBuilder.getOrCreateUID(e.IntVal)
			acc.isUser = true
			if userUIDs[e.IntVal] {
				decisions = append(decisions, PlanDecision{
					ObjectKind:   "user",
					SourceIndex:  i,
					SourceRef:    ref,
					SourcePath:   e.Path,
					Action:       DecisionImport,
					TargetTable:  "identities+grants",
					TargetStatus: "merged_duplicate",
					ReasonCode:   "user_uid_duplicate_merged",
					Reason:       "重复的数字用户 UID 已去重并归并至同一主体",
					Line:         e.Pos.Line,
					Column:       e.Pos.Column,
				})
			} else {
				userUIDs[e.IntVal] = true
				reasonCode := "user_uid_import"
				reason := "无损数字用户 UID 导入为主体并授予普通 use 权限"
				if adminUIDs[e.IntVal] {
					reasonCode = "user_uid_merged_with_admin"
					reason = "与管理员重叠的数字 UID 仅建单一主体，同时保留独立 admin 与 use 权限"
				}
				decisions = append(decisions, PlanDecision{
					ObjectKind:   "user",
					SourceIndex:  i,
					SourceRef:    ref,
					SourcePath:   e.Path,
					Action:       DecisionImport,
					TargetTable:  "identities+grants",
					TargetStatus: "active",
					ReasonCode:   reasonCode,
					Reason:       reason,
					Line:         e.Pos.Line,
					Column:       e.Pos.Column,
				})
			}
		case IdentityInt64Group:
			acc := idBuilder.getOrCreateGroup(e.IntVal)
			acc.isPending = true
			extraFindings = append(extraFindings, PlanFinding{
				Code:     "user_group_chat_pending_review",
				Severity: SeverityWarning,
				Impact:   ImpactDynamicQuarantine,
				Scope:    "identity",
				Path:     e.Path,
				Ref:      ref,
				Line:     e.Pos.Line,
				Column:   e.Pos.Column,
				Message:  "user 列表中的负群号无法证明个人身份，已单独隔离为待核对象且不授予普通人 use 权限",
			})
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "user",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   e.Path,
				Action:       DecisionQuarantine,
				TargetTable:  "identities",
				TargetStatus: "pending_review",
				ReasonCode:   "user_group_chat_pending_review",
				Reason:       "负群号隔离为待核群组对象，不转换为普通人 use 授权",
				Line:         e.Pos.Line,
				Column:       e.Pos.Column,
			})
		case IdentityUsername:
			_ = idBuilder.getOrCreatePendingUsername(e.NormUser)
			extraFindings = append(extraFindings, PlanFinding{
				Code:     "user_username_pending_review",
				Severity: SeverityWarning,
				Impact:   ImpactDynamicQuarantine,
				Scope:    "identity",
				Path:     e.Path,
				Ref:      ref,
				Line:     e.Pos.Line,
				Column:   e.Pos.Column,
				Message:  "user 列表中的用户名无法证明不可变个人 UID，已单独隔离为待核对象且不授予普通人 use 权限",
			})
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "user",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   e.Path,
				Action:       DecisionQuarantine,
				TargetTable:  "identities",
				TargetStatus: "pending_review",
				ReasonCode:   "user_username_pending_review",
				Reason:       "用户名隔离为待核对象，不转换为普通人 use 授权",
				Line:         e.Pos.Line,
				Column:       e.Pos.Column,
			})
		default:
			if e.Kind == IdentityNull {
				extraFindings = append(extraFindings, PlanFinding{
					Code:     "identity_null_unparseable",
					Severity: SeverityBlocker,
					Impact:   ImpactDynamicBlock,
					Scope:    "identity",
					Path:     e.Path,
					Ref:      ref,
					Line:     e.Pos.Line,
					Column:   e.Pos.Column,
					Message:  "身份条目为 null，无法无损解释主体归属，阻断本批动态导入",
				})
			}
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "user",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   e.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "identity_unparseable_block",
				Reason:       "身份条目不可无损解释（空值/零值/浮点精度丢失/溢出/非法类型），阻断本批导入",
				Line:         e.Pos.Line,
				Column:       e.Pos.Column,
			})
		}
	}

	// 3. InviteGroups (negative group ID -> import invite_group ONLY; positive UID/username -> quarantine pending_review; unparseable -> block).
	for i, e := range doc.Bot.InviteGroups {
		ref := fmt.Sprintf("bot.inviteGroup[%d]", i)
		switch e.Kind {
		case IdentityInt64Group:
			acc := idBuilder.getOrCreateGroup(e.IntVal)
			acc.isInviteGrp = true
			if inviteGroupIDs[e.IntVal] {
				decisions = append(decisions, PlanDecision{
					ObjectKind:   "invite_group",
					SourceIndex:  i,
					SourceRef:    ref,
					SourcePath:   e.Path,
					Action:       DecisionImport,
					TargetTable:  "identities+grants",
					TargetStatus: "merged_duplicate",
					ReasonCode:   "invite_group_duplicate_merged",
					Reason:       "重复邀请群号已去重并归并至同一群组主体",
					Line:         e.Pos.Line,
					Column:       e.Pos.Column,
				})
			} else {
				inviteGroupIDs[e.IntVal] = true
				decisions = append(decisions, PlanDecision{
					ObjectKind:   "invite_group",
					SourceIndex:  i,
					SourceRef:    ref,
					SourcePath:   e.Path,
					Action:       DecisionImport,
					TargetTable:  "identities+grants",
					TargetStatus: "active",
					ReasonCode:   "invite_group_only_grant",
					Reason:       "邀请群仅授予群范围 invite_group 权限，不授普通 use/admin/full_ip 权限",
					Line:         e.Pos.Line,
					Column:       e.Pos.Column,
				})
			}
		case IdentityInt64UID:
			acc := idBuilder.getOrCreateUID(e.IntVal)
			acc.isPending = true
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "invite_group",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   e.Path,
				Action:       DecisionQuarantine,
				TargetTable:  "identities",
				TargetStatus: "pending_review",
				ReasonCode:   "invite_group_positive_id_pending_review",
				Reason:       "bot.inviteGroup 中的正数 ID 无法证明为有效群号，已隔离为待核对象且不授予任何权限",
				Line:         e.Pos.Line,
				Column:       e.Pos.Column,
			})
		case IdentityUsername:
			_ = idBuilder.getOrCreatePendingUsername(e.NormUser)
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "invite_group",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   e.Path,
				Action:       DecisionQuarantine,
				TargetTable:  "identities",
				TargetStatus: "pending_review",
				ReasonCode:   "invite_group_username_pending_review",
				Reason:       "bot.inviteGroup 中的用户名无法证明唯一群号，已隔离为待核对象且不授予任何权限",
				Line:         e.Pos.Line,
				Column:       e.Pos.Column,
			})
		default:
			if e.Kind == IdentityNull {
				extraFindings = append(extraFindings, PlanFinding{
					Code:     "identity_null_unparseable",
					Severity: SeverityBlocker,
					Impact:   ImpactDynamicBlock,
					Scope:    "identity",
					Path:     e.Path,
					Ref:      ref,
					Line:     e.Pos.Line,
					Column:   e.Pos.Column,
					Message:  "bot.inviteGroup 条目为 null，无法无损解释群组标识，阻断本批动态导入",
				})
			}
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "invite_group",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   e.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "identity_unparseable_block",
				Reason:       "邀请群条目不可无损解释，阻断本批导入",
				Line:         e.Pos.Line,
				Column:       e.Pos.Column,
			})
		}
	}

	// 4. Rules:
	//   - Dynamic structural/duplicate/security blockers -> block
	//   - Static templates (no URL) -> static_only (reserve exact case-sensitive name HMAC in static_name_reservations)
	//   - Private URL rules with authorized personal numeric UID -> import (active)
	//   - Private URL rules with clear personal numeric UID who lost authorization -> quarantine (preserve encrypted content, no active grant)
	//   - Private URL rules with missing or non-personal-UID owner -> block
	for i, r := range doc.Rules {
		ar := m02.Rules[i]
		ref := ar.Ref
		nameInvalid := !r.Name.Present || r.Name.Null || !r.Name.Valid || r.Name.Value == ""
		urlInvalid := r.URL.Present && !r.URL.Null && !r.URL.Valid
		hasDynamicRuleBlocker := hasDynamicBlockerUnderPrefix(r.Path, col, doc, m02)
		ownerUnparseable := r.OwnerPresent && !r.OwnerNull &&
			(r.Owner.Kind == IdentityInvalid || r.Owner.Kind == IdentityIntOverflow || r.Owner.Kind == IdentityZero)

		// For private subscription rules (HasURL), strictly validate lossless preservation of
		// script/slaveid/runtime fields AND check unknown policy/extension fields inside the rule.
		var ruleLosslessBlocks []PlanFinding
		var ruleUnknownWarns []PlanFinding
		if ar.HasURL {
			ruleLosslessBlocks, ruleUnknownWarns = validatePrivateRuleLossless(r, ref, doc.UnknownFields)
		}

		switch {
		case nameInvalid:
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "rule_name_empty",
				Reason:       "规则名称缺失或为空，无法建立确定引用，阻断本批导入",
				Line:         r.Pos.Line,
				Column:       r.Pos.Column,
			})
		case urlInvalid:
			extraFindings = append(extraFindings, PlanFinding{
				Code:     "rule_url_unlossless",
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "rule",
				Path:     r.Path + ".url",
				Ref:      ref,
				Line:     r.URL.Pos.Line,
				Column:   r.URL.Pos.Column,
				Message:  "规则 url 字段类型无效（非标量），无法无损区分模板与私人订阅，阻断本批导入",
			})
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "rule_url_unlossless",
				Reason:       "规则 url 字段类型无效，无法无损处理，阻断本批导入",
				Line:         r.URL.Pos.Line,
				Column:       r.URL.Pos.Column,
			})
		case ar.ExactDuplicate:
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "rule_name_duplicate_exact",
				Reason:       "存在精确重名规则冲突，拒绝静默合并并阻断本批导入",
				Line:         r.Pos.Line,
				Column:       r.Pos.Column,
			})
		case ownerUnparseable:
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "rule_owner_unparseable",
				Reason:       "规则 owner 不可无损解释，阻断本批导入",
				Line:         r.OwnerPos.Line,
				Column:       r.OwnerPos.Column,
			})
		case hasDynamicRuleBlocker:
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "rule_dynamic_security_or_structure_blocked",
				Reason:       "规则包含无法解释的安全/权限未知字段、倒挂上限或结构阻断项，阻断本批导入",
				Line:         r.Pos.Line,
				Column:       r.Pos.Column,
			})
		case len(ruleLosslessBlocks) > 0:
			extraFindings = append(extraFindings, ruleLosslessBlocks...)
			extraFindings = append(extraFindings, ruleUnknownWarns...)
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   ruleLosslessBlocks[0].Code,
				Reason:       "私人规则包含不可无损提取的 runtime/字段类型或未知策略限额字段，拒绝静默降级并阻断本批导入",
				Line:         ruleLosslessBlocks[0].Line,
				Column:       ruleLosslessBlocks[0].Column,
			})
		case !ar.HasURL:
			// Static template rule: never written to private_rules; reserve exact case-sensitive name HMAC.
			staticTemplates = append(staticTemplates, store.TrialStaticTemplateInput{
				ExactName: ar.Name,
				SourceRef: ref,
			})
			stats.plannedStaticTemplates++
			targetStatus := "reserved_name"
			reasonCode := "rule_template_static_only"
			reason := "无源静态模板不写入动态订阅表，已保留精确大小写名称冲突检测位"
			if ruleHasStaticExecutionBlock(i, m03, m04) {
				targetStatus = "reserved_name_static_unready"
				reasonCode = "rule_template_static_unready"
				reason = "无源静态模板不写入动态订阅表（引用的后端或脚本存在静态执行阻断，原诊断已保留），已保留精确名称冲突位"
			}
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionStaticOnly,
				TargetTable:  "static_name_reservations",
				TargetStatus: targetStatus,
				ReasonCode:   reasonCode,
				Reason:       reason,
				Line:         r.Pos.Line,
				Column:       r.Pos.Column,
			})
		case !r.OwnerPresent || r.OwnerNull:
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "rule_url_owner_missing",
				Reason:       "带订阅 URL 的规则缺少可信 owner，禁止转为公共资源并阻断本批动态导入",
				Line:         r.Pos.Line,
				Column:       r.Pos.Column,
			})
		case r.Owner.Kind != IdentityInt64UID:
			extraFindings = append(extraFindings, PlanFinding{
				Code:     "rule_url_owner_not_personal_uid",
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "rule",
				Path:     r.Path + ".owner",
				Ref:      ref,
				Line:     r.OwnerPos.Line,
				Column:   r.OwnerPos.Column,
				Message:  "带订阅 URL 的规则 owner 不是明确正数个人 UID（如用户名或负群号），无法确定可信个人归属，阻断本批动态导入",
			})
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "rule",
				SourceIndex:  i,
				SourceRef:    ref,
				SourcePath:   r.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "rule_url_owner_not_personal_uid",
				Reason:       "带订阅 URL 的规则 owner 非明确正数个人 UID，无法确定可信归属，阻断本批导入",
				Line:         r.OwnerPos.Line,
				Column:       r.OwnerPos.Column,
			})
		default:
			// URL rule with clear positive int64 UID owner.
			extraFindings = append(extraFindings, ruleUnknownWarns...)
			ownerUID := r.Owner.IntVal
			acc := idBuilder.getOrCreateUID(ownerUID)
			payload := buildPrivateRulePayload(i, r, ar)

			if adminUIDs[ownerUID] || userUIDs[ownerUID] {
				privateRules = append(privateRules, store.TrialPrivateRuleInput{
					OwnerKey:  acc.key,
					ExactName: ar.Name,
					Status:    store.PrivateRuleStatusActive,
					Payload:   payload,
				})
				stats.plannedActiveRules++
				targetStatus := "active"
				reasonCode := "private_rule_active"
				reason := "已授权主体的私人订阅规则将加密写入 private_rules 并按精确大小写名称建索引"
				if ruleHasStaticExecutionBlock(i, m03, m04) {
					targetStatus = "active_static_unready"
					reasonCode = "private_rule_active_static_unready"
					reason = "已授权主体的私人订阅规则将加密写入 private_rules（其引用的静态后端/脚本当前不可执行，原静态阻断诊断已保留）"
				}
				decisions = append(decisions, PlanDecision{
					ObjectKind:   "rule",
					SourceIndex:  i,
					SourceRef:    ref,
					SourcePath:   r.Path,
					Action:       DecisionImport,
					TargetTable:  "private_rules",
					TargetStatus: targetStatus,
					ReasonCode:   reasonCode,
					Reason:       reason,
					Line:         r.Pos.Line,
					Column:       r.Pos.Column,
				})
			} else {
				// Clear numeric owner who lost authorization (or only appeared in inviteGroup):
				// Preserve owner & encrypted payload, mark quarantined, NEVER grant active authorization.
				acc.isRevoked = true
				qReason := "rule_owner_unauthorized"
				qMsg := "带订阅 URL 的规则具有明确数字 owner 但已失去授权；保留归属与加密内容并标为 quarantined，不自动授有效权限且重授权不自动解隔离"
				if ar.OwnerInviteOnly {
					qReason = "rule_owner_invite_group_only"
					qMsg = "带订阅 URL 的规则数字 owner 仅在邀请群而无一般授权；保留归属与加密内容并标为 quarantined，不自动授有效权限"
				}
				privateRules = append(privateRules, store.TrialPrivateRuleInput{
					OwnerKey:         acc.key,
					ExactName:        ar.Name,
					Status:           store.PrivateRuleStatusQuarantined,
					QuarantineReason: qReason,
					Payload:          payload,
				})
				stats.plannedQuarantinedRules++
				decisions = append(decisions, PlanDecision{
					ObjectKind:   "rule",
					SourceIndex:  i,
					SourceRef:    ref,
					SourcePath:   r.Path,
					Action:       DecisionQuarantine,
					TargetTable:  "private_rules",
					TargetStatus: "quarantined",
					ReasonCode:   qReason,
					Reason:       qMsg,
					Line:         r.Pos.Line,
					Column:       r.Pos.Column,
				})
			}
		}
	}

	// 5. Bot commands (static configuration; unapproved URL sharing stays disabled, unknown security field blocks).
	for i, c := range doc.Bot.Commands {
		ac := m02.Commands[i]
		if hasUnknownSecurityUnderPrefix(c.Path, doc.UnknownFields) {
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "command",
				SourceIndex:  i,
				SourceRef:    ac.Ref,
				SourcePath:   c.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "command_unknown_security_field",
				Reason:       "指令配置包含无法解释的安全或权限未知字段，阻断本批导入",
				Line:         c.Pos.Line,
				Column:       c.Pos.Column,
			})
			continue
		}
		targetStatus := "static_only"
		reasonCode := "command_static_only"
		reason := "自定义指令属静态配置，不写入动态授权与私人订阅表"
		if ac.ShareRiskBlocked {
			targetStatus = "static_unready"
			reasonCode = "command_url_sharing_disabled"
			reason = "绑定 URL 规则的指令未经共享许可，命令共享保持禁用（私人规则按归属独立处理）"
		} else if ac.Blocked {
			targetStatus = "static_unready"
			reasonCode = "command_static_unready"
			reason = "自定义指令存在静态引用或执行阻断（原 check 诊断已保留），不写入动态表"
		}
		decisions = append(decisions, PlanDecision{
			ObjectKind:   "command",
			SourceIndex:  i,
			SourceRef:    ac.Ref,
			SourcePath:   c.Path,
			Action:       DecisionStaticOnly,
			TargetTable:  "none",
			TargetStatus: targetStatus,
			ReasonCode:   reasonCode,
			Reason:       reason,
			Line:         c.Pos.Line,
			Column:       c.Pos.Column,
		})
	}

	// 6. Backends (static configuration; empty token / unsupported protocol stays static_unready, unknown security field blocks).
	for i, s := range doc.SlaveConfig.Slaves {
		ab := m03.Backends[i]
		if hasUnknownSecurityUnderPrefix(s.Path, doc.UnknownFields) {
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "backend",
				SourceIndex:  i,
				SourceRef:    ab.Ref,
				SourcePath:   s.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "backend_unknown_security_field",
				Reason:       "后端配置包含无法解释的安全或权限未知字段，阻断本批导入",
				Line:         s.Pos.Line,
				Column:       s.Pos.Column,
			})
			continue
		}
		targetStatus := "static_only"
		reasonCode := "backend_static_only"
		reason := "后端节点由静态配置驱动，不写入动态授权或订阅表"
		if ab.Blocked {
			targetStatus = "static_unready"
			reasonCode = "backend_static_execution_blocked"
			reason = "后端节点存在静态执行阻断（如空 token 或协议不支持），标为静态不可启用，不丢弃无关动态对象"
		}
		decisions = append(decisions, PlanDecision{
			ObjectKind:   "backend",
			SourceIndex:  i,
			SourceRef:    ab.Ref,
			SourcePath:   s.Path,
			Action:       DecisionStaticOnly,
			TargetTable:  "none",
			TargetStatus: targetStatus,
			ReasonCode:   reasonCode,
			Reason:       reason,
			Line:         s.Pos.Line,
			Column:       s.Pos.Column,
		})
	}

	// 7. Scripts (static configuration; unsupported scripts stay static_unready, unknown security field blocks).
	for i, sc := range doc.ScriptConfig.Scripts {
		as := m04.Scripts[i]
		if hasUnknownSecurityUnderPrefix(sc.Path, doc.UnknownFields) {
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "script",
				SourceIndex:  i,
				SourceRef:    as.Ref,
				SourcePath:   sc.Path,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "script_unknown_security_field",
				Reason:       "脚本配置包含无法解释的安全或权限未知字段，阻断本批导入",
				Line:         sc.Pos.Line,
				Column:       sc.Pos.Column,
			})
			continue
		}
		targetStatus := "static_only"
		reasonCode := "script_static_only"
		reason := "检测脚本由静态配置驱动，不写入动态表"
		if as.Blocked {
			targetStatus = "static_unready"
			reasonCode = "script_static_execution_blocked"
			reason = "脚本存在静态执行阻断（原 check 诊断已保留），标为静态不可启用"
		}
		decisions = append(decisions, PlanDecision{
			ObjectKind:   "script",
			SourceIndex:  i,
			SourceRef:    as.Ref,
			SourcePath:   sc.Path,
			Action:       DecisionStaticOnly,
			TargetTable:  "none",
			TargetStatus: targetStatus,
			ReasonCode:   reasonCode,
			Reason:       reason,
			Line:         sc.Pos.Line,
			Column:       sc.Pos.Column,
		})
	}

	// 8. Account for every present static top-level section so no config block disappears silently.
	staticSectionOrder := []struct {
		name    string
		present bool
		pos     Pos
	}{
		{"bot", doc.Bot.Present, doc.Bot.Pos},
		{"callbacks", doc.Callbacks.Present, doc.Callbacks.Pos},
		{"image", doc.Image.Present, doc.Image.Pos},
		{"license", doc.LicenseNode != nil, NodePos(doc.LicenseNode)},
		{"log-level", doc.LogLevel.Present, doc.LogLevel.Pos},
		{"network", doc.Network.Present, doc.Network.Pos},
		{"runtime", doc.Runtime.Present, doc.Runtime.Pos},
		{"scriptConfig", doc.ScriptConfig.Present, doc.ScriptConfig.Pos},
		{"slaveConfig", doc.SlaveConfig.Present, doc.SlaveConfig.Pos},
		{"subconverter", doc.Subconverter.Present, doc.Subconverter.Pos},
		{"subscription", doc.Subscription.Present, doc.Subscription.Pos},
		{"translation", doc.Translation.Present, doc.Translation.Pos},
		{"webapi", doc.WebAPI.Present, doc.WebAPI.Pos},
	}
	for idx, sec := range staticSectionOrder {
		if !sec.present {
			continue
		}
		if hasDirectSectionUnknownSecurity(sec.name, doc.UnknownFields) {
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "section",
				SourceIndex:  idx,
				SourceRef:    "section:" + sec.name,
				SourcePath:   sec.name,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "section_unknown_security_field",
				Reason:       "配置段包含无法解释的安全或权限未知字段，阻断本批动态导入",
				Line:         sec.pos.Line,
				Column:       sec.pos.Column,
			})
			continue
		}
		reasonCode := "section_static_only"
		reason := "配置段属静态驱动或外部依赖边界，不写入动态授权与私人订阅表"
		if sec.name == "license" {
			reasonCode = "license_ignored"
			reason = "旧版 license 激活段明确不迁移，已安全忽略"
		}
		decisions = append(decisions, PlanDecision{
			ObjectKind:   "section",
			SourceIndex:  idx,
			SourceRef:    "section:" + sec.name,
			SourcePath:   sec.name,
			Action:       DecisionStaticOnly,
			TargetTable:  "none",
			TargetStatus: "static_only",
			ReasonCode:   reasonCode,
			Reason:       reason,
			Line:         sec.pos.Line,
			Column:       sec.pos.Column,
		})
	}

	// 9. Account for top-level unknown fields explicitly.
	for _, u := range doc.UnknownFields {
		if u.ParentPath != "$" {
			continue
		}
		uPath := fmt.Sprintf("$.__unknown[%d]", u.Index)
		uRef := fmt.Sprintf("unknown#%d", u.Index)
		if u.Security {
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "unknown_field",
				SourceIndex:  u.Index,
				SourceRef:    uRef,
				SourcePath:   uPath,
				Action:       DecisionBlock,
				TargetTable:  "none",
				TargetStatus: "blocked",
				ReasonCode:   "unknown_security_or_permission_field",
				Reason:       "顶层存在无法解释的未知安全/权限配置段，阻断本批动态导入",
				Line:         u.Pos.Line,
				Column:       u.Pos.Column,
			})
		} else {
			decisions = append(decisions, PlanDecision{
				ObjectKind:   "unknown_field",
				SourceIndex:  u.Index,
				SourceRef:    uRef,
				SourcePath:   uPath,
				Action:       DecisionStaticOnly,
				TargetTable:  "none",
				TargetStatus: "unmapped_extension",
				ReasonCode:   "unknown_extension_static_only",
				Reason:       "顶层未识别非安全扩展字段不写入动态表，已保留告警供核对",
				Line:         u.Pos.Line,
				Column:       u.Pos.Column,
			})
		}
	}

	// Finalize deduplicated identities & independent grants in deterministic order.
	identities = make([]store.TrialIdentityInput, 0, len(idBuilder.order))
	for _, key := range idBuilder.order {
		acc := idBuilder.byKey[key]
		var grants []store.TrialGrantInput
		source := "koipy_migration_pending_review"

		switch acc.kind {
		case store.IdentityKindTelegramUID:
			switch {
			case acc.isAdmin && acc.isUser:
				source = "koipy_migration_admin_user"
			case acc.isAdmin:
				source = "koipy_migration_admin"
			case acc.isUser:
				source = "koipy_migration_user"
			case acc.isRevoked:
				source = "koipy_migration_revoked_owner"
			default:
				source = "koipy_migration_pending_review"
			}
			if acc.isAdmin {
				grants = append(grants, store.TrialGrantInput{
					Permission: store.PermissionAdmin,
					Enabled:    true,
					Source:     "koipy_migration_admin",
					ReasonCode: "migrate_admin_grant",
				})
				stats.plannedAdminGrants++
			}
			if acc.isUser {
				grants = append(grants, store.TrialGrantInput{
					Permission: store.PermissionUse,
					Enabled:    true,
					Source:     "koipy_migration_user",
					ReasonCode: "migrate_user_grant",
				})
				stats.plannedUseGrants++
			}
			if !acc.isAdmin && !acc.isUser && acc.isRevoked {
				// Record explicit disabled 'use' state (0 active grants) for revoked numeric rule owner.
				grants = append(grants, store.TrialGrantInput{
					Permission: store.PermissionUse,
					Enabled:    false,
					Source:     "koipy_migration_revoked_owner",
					ReasonCode: "migrate_revoked_owner_no_grant",
				})
				stats.plannedRevokedGrants++
				stats.plannedQuarantinedIDs++
			} else if !acc.isAdmin && !acc.isUser && acc.isPending {
				stats.plannedQuarantinedIDs++
			}
		case store.IdentityKindTelegramGroup:
			if acc.isInviteGrp {
				source = "koipy_migration_invite_group"
				grants = append(grants, store.TrialGrantInput{
					Permission: store.PermissionInviteGroup,
					Enabled:    true,
					Source:     "koipy_migration_invite_group",
					ReasonCode: "migrate_invite_group_grant",
				})
				stats.plannedInviteGrants++
			} else {
				source = "koipy_migration_pending_group"
				stats.plannedQuarantinedIDs++
			}
		case store.IdentityKindUsernamePending:
			source = "koipy_migration_pending_username"
			stats.plannedQuarantinedIDs++
		}

		identities = append(identities, store.TrialIdentityInput{
			Key:         acc.key,
			Kind:        acc.kind,
			LookupValue: acc.lookupValue,
			Profile:     acc.profile,
			Source:      source,
			Grants:      grants,
		})
		stats.plannedIdentities++
	}

	return decisions, identities, privateRules, staticTemplates, extraFindings, stats
}

func buildPrivateRulePayload(idx int, r RuleConfig, ar AnalyzedRule) store.PrivateRulePayload {
	var scripts []string
	if r.Script.Present && !r.Script.Null {
		for _, item := range r.Script.Items {
			if !item.Null && strings.TrimSpace(item.Value) != "" {
				scripts = append(scripts, item.Value)
			}
		}
	}
	var slaveIDs []string
	if r.SlaveID.Present && !r.SlaveID.Null {
		for _, item := range r.SlaveID.Items {
			if !item.Null && strings.TrimSpace(item.Value) != "" {
				slaveIDs = append(slaveIDs, item.Value)
			}
		}
	}
	var explicitShareApprove *bool
	if r.ShareApprove.Present && !r.ShareApprove.Null && r.ShareApprove.Valid {
		v := r.ShareApprove.Value
		explicitShareApprove = &v
	}
	return store.PrivateRulePayload{
		PayloadVersion:     store.TrialPayloadFormatVersion,
		Name:               ar.Name,
		URL:                strings.TrimSpace(r.URL.Value),
		Scripts:            scripts,
		SlaveIDs:           slaveIDs,
		Runtime:            extractPrivateRuleRuntime(r.Runtime),
		ShareApproved:      ar.ShareApproved,
		AllowSharedCommand: explicitShareApprove,
		SourceIndex:        idx,
	}
}

var dynamicPolicyUnknownTokens = []string{
	"quota", "limit", "cap", "rate", "scope", "share", "public", "invite", "visibility", "expire", "ttl", "maxthread", "maxduration",
}

func isDynamicPolicyUnknownKey(rawKey string) bool {
	norm := strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "").Replace(rawKey))
	for _, tok := range dynamicPolicyUnknownTokens {
		if strings.Contains(norm, tok) {
			return true
		}
	}
	return false
}

// validatePrivateRuleLossless ensures that NO rule-level script, slaveid, or runtime field
// (including the 4 explicit policy limits, default request values, booleans, lists, and unknown
// policy keys) can be silently dropped or degraded during M06 dynamic import.
func validatePrivateRuleLossless(r RuleConfig, ref string, unknowns []UnknownEntry) (blocks []PlanFinding, warns []PlanFinding) {
	addBlock := func(code, path string, pos Pos, msg string) {
		blocks = append(blocks, PlanFinding{
			Code:     code,
			Severity: SeverityBlocker,
			Impact:   ImpactDynamicBlock,
			Scope:    "rule",
			Path:     path,
			Ref:      ref,
			Line:     pos.Line,
			Column:   pos.Column,
			Message:  msg,
		})
	}

	if r.Script.Present && !r.Script.Null && !r.Script.Valid {
		addBlock("rule_field_unlossless", r.Path+".script", r.Script.Pos,
			"私人规则 script 字段包含非法结构元素，无法无损保存，阻断本批导入")
	}
	if r.SlaveID.Present && !r.SlaveID.Null && !r.SlaveID.Valid {
		addBlock("rule_field_unlossless", r.Path+".slaveid", r.SlaveID.Pos,
			"私人规则 slaveid 字段包含非法结构元素，无法无损保存，阻断本批导入")
	}

	rt := r.Runtime
	if rt.Present && !rt.Null {
		if rt.InvalidType {
			addBlock("rule_runtime_unlossless", r.Path+".runtime", rt.Pos,
				"私人规则 runtime 段不是有效 YAML 映射，无法无损提取运行参数，阻断本批导入")
		} else {
			checkStr := func(name string, f StringField) {
				if f.Present && !f.Null && !f.Valid {
					addBlock("rule_runtime_field_unlossless", r.Path+".runtime."+name, f.Pos,
						"私人规则 runtime 字符串字段类型无效，拒绝静默丢弃，阻断本批导入")
				}
			}
			checkInt := func(name string, f Int64Field) {
				if f.Present && !f.Null && !f.Valid {
					addBlock("rule_runtime_field_unlossless", r.Path+".runtime."+name, f.Pos,
						"私人规则 runtime 整数字段（含限额或默认请求参数）无法无损解析，拒绝静默丢弃，阻断本批导入")
				}
			}
			checkBool := func(name string, f BoolField) {
				if f.Present && !f.Null && !f.Valid {
					addBlock("rule_runtime_field_unlossless", r.Path+".runtime."+name, f.Pos,
						"私人规则 runtime 布尔字段类型无效或含歧义，拒绝静默降级，阻断本批导入")
				}
			}
			checkList := func(name string, f StringListField) {
				if f.Present && !f.Null && !f.Valid {
					addBlock("rule_runtime_field_unlossless", r.Path+".runtime."+name, f.Pos,
						"私人规则 runtime 列表字段包含非标量元素，无法无损保存，阻断本批导入")
				}
			}

			checkStr("pingURL", rt.PingURL)
			checkList("speedFiles", rt.SpeedFiles)
			checkStr("downloadURL", rt.DownloadURL)
			checkStr("uploadURL", rt.UploadURL)
			checkInt("uploadDuration", rt.UploadDuration)
			checkInt("uploadThreading", rt.UploadThreading)
			checkInt("speedNodes", rt.SpeedNodes)
			checkInt("speedThreads", rt.SpeedThreads)
			checkInt("duration", rt.Duration)
			checkInt("userMaxDuration", rt.UserMaxDuration)
			checkInt("adminMaxDuration", rt.AdminMaxDuration)
			checkInt("userMaxThreads", rt.UserMaxThreads)
			checkInt("adminMaxThreads", rt.AdminMaxThreads)
			checkStr("entrance", rt.Entrance)
			checkBool("entrance", rt.EntranceBool)
			checkStr("ipstack", rt.IPStack)
			checkBool("ipstack", rt.IPStackBool)
			checkBool("localip", rt.LocalIP)
			checkBool("nospeed", rt.NoSpeed)
			checkStr("sort", rt.Sort)
			checkStr("includeFilter", rt.IncludeFilter)
			checkStr("excludeFilter", rt.ExcludeFilter)
			checkStr("output", rt.Output)
			checkBool("realtime", rt.Realtime)
			checkBool("disableSubCvt", rt.DisableSubCvt)
			checkBool("protectContent", rt.ProtectContent)
			checkBool("enableDNSInject", rt.EnableDNSInject)
			checkList("dnsServer", rt.DNSServers)
			checkStr("stunURL", rt.STUNURL)
			checkInt("pingAverageOver", rt.PingAverageOver)
			checkInt("taskRetry", rt.TaskRetry)
			checkInt("taskTimeout", rt.TaskTimeout)
			checkBool("enableUpload", rt.EnableUpload)
			checkBool("geoClustering", rt.GeoClustering)
			checkBool("useClashPing", rt.UseClashPing)
		}
	}

	// Check unknown fields nested under this private rule or its runtime:
	// - Security/permission/limit-related unknown keys block dynamic import.
	// - Non-security unknown extension keys are explicitly reported (never silently dropped).
	dotPrefix := r.Path + "."
	for _, u := range unknowns {
		if u.ParentPath != r.Path && !strings.HasPrefix(u.ParentPath, dotPrefix) {
			continue
		}
		uPath := fmt.Sprintf("%s.__unknown[%d]", u.ParentPath, u.Index)
		if u.Security {
			// Already covered by unknown_security_or_permission_field blocker.
			continue
		}
		if isDynamicPolicyUnknownKey(u.rawKey) {
			addBlock("private_rule_unknown_policy_field", uPath, u.Pos,
				"私人规则包含无法解释的限额、配额或共享策略未知字段，拒绝静默丢弃并阻断本批导入（原始键名已脱敏）")
		} else {
			warns = append(warns, PlanFinding{
				Code:     "private_rule_unknown_field_not_persisted",
				Severity: SeverityWarning,
				Impact:   ImpactDynamicWarning,
				Scope:    "rule",
				Path:     uPath,
				Ref:      ref,
				Line:     u.Pos.Line,
				Column:   u.Pos.Column,
				Message:  "私人规则包含未识别的非安全扩展字段，未写入加密结构化载荷（原始键名与值已脱敏）",
			})
		}
	}

	return blocks, warns
}

// extractPrivateRuleRuntime losslessly maps ALL 35 rule-applicable fields of RuntimeConfig into
// store.PrivateRuleRuntime, explicitly separating legacy policy limits (LegacyLimits) from
// default request values and preserving explicit false/0/""/empty-list vs absent (nil).
func extractPrivateRuleRuntime(rt RuntimeConfig) *store.PrivateRuleRuntime {
	if !rt.Present || rt.Null || rt.InvalidType {
		return nil
	}
	out := &store.PrivateRuleRuntime{}
	hasAny := false

	setStr := func(f StringField, dst **string) {
		if f.Present && !f.Null && f.Valid {
			v := f.Value
			*dst = &v
			hasAny = true
		}
	}
	setInt := func(f Int64Field, dst **int64) {
		if f.Present && !f.Null && f.Valid {
			v := f.Value
			*dst = &v
			hasAny = true
		}
	}
	setBool := func(f BoolField, dst **bool) {
		if f.Present && !f.Null && f.Valid {
			v := f.Value
			*dst = &v
			hasAny = true
		}
	}
	setList := func(f StringListField, dst **[]string) {
		if f.Present && !f.Null && f.Valid {
			items := make([]string, 0, len(f.Items))
			for _, it := range f.Items {
				if !it.Null && strings.TrimSpace(it.Value) != "" {
					items = append(items, it.Value)
				}
			}
			*dst = &items
			hasAny = true
		}
	}

	setStr(rt.PingURL, &out.PingURL)
	setList(rt.SpeedFiles, &out.SpeedFiles)
	setStr(rt.DownloadURL, &out.DownloadURL)
	setStr(rt.UploadURL, &out.UploadURL)
	setInt(rt.UploadDuration, &out.UploadDuration)
	setInt(rt.UploadThreading, &out.UploadThreading)
	setInt(rt.SpeedNodes, &out.SpeedNodes)
	setInt(rt.SpeedThreads, &out.SpeedThreads)
	setInt(rt.Duration, &out.Duration)

	limits := &store.LegacyRuleLimits{}
	hasLimits := false
	setLimitInt := func(f Int64Field, dst **int64) {
		if f.Present && !f.Null && f.Valid {
			v := f.Value
			*dst = &v
			hasLimits = true
		}
	}
	setLimitInt(rt.UserMaxDuration, &limits.UserMaxDuration)
	setLimitInt(rt.AdminMaxDuration, &limits.AdminMaxDuration)
	setLimitInt(rt.UserMaxThreads, &limits.UserMaxThreads)
	setLimitInt(rt.AdminMaxThreads, &limits.AdminMaxThreads)
	if hasLimits {
		out.LegacyLimits = limits
		hasAny = true
	}

	setStr(rt.Entrance, &out.Entrance)
	setBool(rt.EntranceBool, &out.EntranceBool)
	setStr(rt.IPStack, &out.IPStack)
	setBool(rt.IPStackBool, &out.IPStackBool)
	setBool(rt.LocalIP, &out.LocalIP)
	setBool(rt.NoSpeed, &out.NoSpeed)
	setStr(rt.Sort, &out.Sort)
	setStr(rt.IncludeFilter, &out.IncludeFilter)
	setStr(rt.ExcludeFilter, &out.ExcludeFilter)
	setStr(rt.Output, &out.Output)
	setBool(rt.Realtime, &out.Realtime)
	setBool(rt.DisableSubCvt, &out.DisableSubCvt)
	setBool(rt.ProtectContent, &out.ProtectContent)
	setBool(rt.EnableDNSInject, &out.EnableDNSInject)
	setList(rt.DNSServers, &out.DNSServers)
	setStr(rt.STUNURL, &out.STUNURL)
	setInt(rt.PingAverageOver, &out.PingAverageOver)
	setInt(rt.TaskRetry, &out.TaskRetry)
	setInt(rt.TaskTimeout, &out.TaskTimeout)
	setBool(rt.EnableUpload, &out.EnableUpload)
	setBool(rt.GeoClustering, &out.GeoClustering)
	setBool(rt.UseClashPing, &out.UseClashPing)

	if !hasAny {
		return nil
	}
	return out
}

// staticExecutionOnlyBlockerCodes enumerates blocker codes strictly proven to affect only static
// execution readiness (backends, scripts, resources, themes, static command bindings) and NOT
// dynamic identity/grant/private-rule storage integrity. Fail-closed: any unlisted blocker code
// blocks the dynamic trial migration batch.
var staticExecutionOnlyBlockerCodes = map[string]bool{
	// Backends (M03)
	"backend_id_empty":                          true,
	"backend_id_duplicate":                      true,
	"backend_reverse_unsupported":               true,
	"backend_reverse_listen_empty":              true,
	"backend_reverse_tls_cert_missing":          true,
	"backend_legacy_type_unsupported":           true,
	"backend_type_unknown":                      true,
	"backend_api_v0_requires_opt_in":            true,
	"backend_api_v3_unsupported":                true,
	"backend_api_version_unsupported":           true,
	"backend_address_missing":                   true,
	"backend_token_empty":                       true,
	"backend_mtls_requires_tls":                 true,
	"backend_mtls_incomplete":                   true,
	"backend_socks5_proxy_unsupported":          true,
	"rule_backend_blocked":                      true,
	"rule_backend_duplicate_id":                 true,
	"download_dynamic_all_no_candidates":        true,
	"download_dynamic_all_disallowed_api_v2":    true,
	"runtime_upload_api_v3_gated_off":           true,
	"runtime_task_timeout_exceeds_protocol_cap": true,

	// Scripts, resources, themes, translations (M04)
	"script_name_empty":                   true,
	"script_name_duplicate":               true,
	"script_type_unknown":                 true,
	"script_goja_content_missing":         true,
	"script_gofunc_unknown_name":          true,
	"script_path_escape":                  true,
	"script_file_missing":                 true,
	"script_file_not_regular":             true,
	"script_file_unreadable":              true,
	"rule_script_not_found":               true,
	"rule_script_blocked":                 true,
	"builtin_check_unsupported_execution": true,
	"resources_root_invalid":              true,
	"resource_path_escape":                true,
	"resource_file_missing":               true,
	"resource_file_not_regular":           true,
	"resource_file_unreadable":            true,
	"theme_path_escape":                   true,
	"translation_path_escape":             true,

	// Static command bindings (private URL rules themselves are evaluated in dynamic scope)
	"command_name_empty":                true,
	"command_rule_not_found":            true,
	"command_rule_ambiguous":            true,
	"command_binds_url_rule_unapproved": true,
	"command_binds_blocked_rule":        true,
}

func classifyCheckFindingImpact(f Finding, doc *KoipyDoc, m02 *m02Result) PlanFindingImpact {
	if f.Severity == SeverityError {
		return ImpactError
	}
	if f.Severity == SeverityWarning {
		if f.Scope == "identity" || f.Scope == "rule" {
			return ImpactDynamicWarning
		}
		return ImpactStaticOnlyWarning
	}
	if f.Severity == SeverityInfo {
		if f.Scope == "identity" || f.Scope == "rule" {
			return ImpactDynamicInfo
		}
		return ImpactStaticOnlyInfo
	}

	// SeverityBlocker classification (fail-closed -> ImpactDynamicBlock):
	if f.Code == "rule_owner_unauthorized" {
		// In M06, a URL rule with a clear positive numeric UID owner who lost authorization is
		// quarantined rather than blocking unrelated dynamic objects.
		if idx, ok := parseRuleRefIndex(f.Ref); ok && idx >= 0 && idx < len(doc.Rules) {
			if doc.Rules[idx].Owner.Kind == IdentityInt64UID {
				return ImpactDynamicQuarantine
			}
		}
		return ImpactDynamicBlock
	}
	if f.Code == "runtime_limit_inverted" {
		// Inverted admin/user limits on a private rule contradict permission boundaries and MUST block
		// dynamic import; on purely global/backend static runtime they remain static-only blockers.
		if strings.HasPrefix(f.Path, "rules[") {
			return ImpactDynamicBlock
		}
		return ImpactStaticOnlyBlock
	}
	if staticExecutionOnlyBlockerCodes[f.Code] {
		return ImpactStaticOnlyBlock
	}
	if f.Code == "field_type_invalid" {
		// Never treat field_type_invalid inside a rule's runtime as static-only.
		if strings.HasPrefix(f.Path, "rules[") {
			return ImpactDynamicBlock
		}
		switch f.Scope {
		case "backend", "script", "theme", "translation", "runtime":
			return ImpactStaticOnlyBlock
		}
	}
	return ImpactDynamicBlock
}

func parseRuleRefIndex(ref string) (int, bool) {
	if !strings.HasPrefix(ref, "rule#") {
		return -1, false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(ref, "rule#"))
	if err != nil {
		return -1, false
	}
	return n, true
}

func hasExactPathDynamicBlocker(exactPath string, col *Collector, doc *KoipyDoc, m02 *m02Result) bool {
	for _, f := range col.Findings() {
		if f.Path != exactPath {
			continue
		}
		if f.Severity != SeverityBlocker && f.Severity != SeverityError {
			continue
		}
		impact := classifyCheckFindingImpact(f, doc, m02)
		if impact == ImpactDynamicBlock || impact == ImpactError {
			return true
		}
	}
	return false
}

func hasDynamicBlockerUnderPrefix(prefix string, col *Collector, doc *KoipyDoc, m02 *m02Result) bool {
	if prefix == "" {
		return false
	}
	dotPrefix := prefix + "."
	bracketPrefix := prefix + "["
	for _, f := range col.Findings() {
		if f.Severity != SeverityBlocker && f.Severity != SeverityError {
			continue
		}
		if f.Path != prefix && !strings.HasPrefix(f.Path, dotPrefix) && !strings.HasPrefix(f.Path, bracketPrefix) {
			continue
		}
		impact := classifyCheckFindingImpact(f, doc, m02)
		if impact == ImpactDynamicBlock || impact == ImpactError {
			return true
		}
	}
	return false
}

func hasUnknownSecurityUnderPrefix(prefix string, unknowns []UnknownEntry) bool {
	dotPrefix := prefix + "."
	bracketPrefix := prefix + "["
	for _, u := range unknowns {
		if !u.Security {
			continue
		}
		if u.ParentPath == prefix || strings.HasPrefix(u.ParentPath, dotPrefix) || strings.HasPrefix(u.ParentPath, bracketPrefix) {
			return true
		}
	}
	return false
}

func hasDirectSectionUnknownSecurity(sectionName string, unknowns []UnknownEntry) bool {
	dotPrefix := sectionName + "."
	bracketPrefix := sectionName + "["
	for _, u := range unknowns {
		if !u.Security {
			continue
		}
		if u.ParentPath == sectionName {
			return true
		}
		if strings.HasPrefix(u.ParentPath, dotPrefix) || strings.HasPrefix(u.ParentPath, bracketPrefix) {
			// Skip item-level paths already attributed to command/backend/script decisions.
			if strings.HasPrefix(u.ParentPath, "bot.commands[") ||
				strings.HasPrefix(u.ParentPath, "slaveConfig.slaves[") ||
				strings.HasPrefix(u.ParentPath, "scriptConfig.scripts[") {
				continue
			}
			return true
		}
	}
	return false
}

func ruleHasStaticExecutionBlock(ruleIdx int, m03 *m03Result, m04 *m04Result) bool {
	if m03 != nil && ruleIdx >= 0 && ruleIdx < len(m03.RuleMappings) {
		if m03.RuleMappings[ruleIdx].SelectionStatus == "blocked" {
			return true
		}
	}
	if m04 != nil && ruleIdx >= 0 && ruleIdx < len(m04.RuleScripts) {
		rs := m04.RuleScripts[ruleIdx]
		if rs.BlockedAny || rs.UnsupportedExecAny || rs.MissingCount > 0 {
			return true
		}
	}
	return false
}

func classifyKeyError(err error) (code, path, msg string) {
	switch {
	case errors.Is(err, store.ErrKeyEnvInvalidName):
		return "key_env_invalid_name", "--key-env/--index-key-env",
			"密钥环境变量名格式无效（仅接受环境变量名，严禁直接传入密钥原文）"
	case errors.Is(err, store.ErrKeyEnvDuplicate):
		return "key_env_duplicate", "--key-env/--index-key-env",
			"--key-env 与 --index-key-env 不能使用同一环境变量名，必须分别提供独立密钥"
	case errors.Is(err, store.ErrKeyEnvMissing):
		return "key_env_missing", "--key-env/--index-key-env",
			"指定的密钥环境变量未设置或为空（不得自动生成密钥）"
	case errors.Is(err, store.ErrKeyInvalidBase64):
		return "key_invalid_base64", "--key-env/--index-key-env",
			"密钥不是合法的标准 Base64 编码（原始密钥值已脱敏）"
	case errors.Is(err, store.ErrKeyInvalidLength):
		return "key_invalid_length", "--key-env/--index-key-env",
			"解码后的密钥长度必须严格为 32 字节（256 位）"
	case errors.Is(err, store.ErrKeyIdentical):
		return "key_bytes_identical", "--key-env/--index-key-env",
			"数据加密密钥与索引 HMAC 密钥不能使用相同字节内容，必须相互独立"
	case errors.Is(err, store.ErrKeyWeakAllZero):
		return "key_weak_all_zero", "--key-env/--index-key-env",
			"拒绝全零弱密钥，请注入独立随机 32 字节密钥"
	default:
		return "key_load_failed", "--key-env/--index-key-env",
			"密钥校验失败（细节已脱敏）"
	}
}

func mapApplyStoreError(planID string, err error) (ApplyReport, int) {
	var we *store.WriteError
	if errors.As(err, &we) {
		if we.CommitUnknown {
			return ApplyReport{
				SchemaVersion: ApplySchemaVersion,
				Status:        ApplyStatusCommitUnknown,
				PlanID:        planID,
				Guidance:      "数据库提交结果未知，请勿自动重发或删除目标文件；请先使用相同的 --config、--target、密钥环境变量与 --expect-plan 重新核对原批次收据，确认是否已落盘后再决定后续操作",
				Findings: []PlanFinding{{
					Code:     "commit_unknown",
					Severity: SeverityError,
					Impact:   ImpactError,
					Scope:    "store",
					Path:     "--target",
					Message:  "SQLite 事务提交结果未知，禁止自动重发，请按核对指引确认批次状态",
				}},
			}, ExitError
		}
		return ApplyReport{
			SchemaVersion: ApplySchemaVersion,
			Status:        ApplyStatusError,
			PlanID:        planID,
			Guidance:      "单事务写入失败并已回滚，未产生半套业务数据；若目标库为已初始化的可识别空试迁移库，排除故障后可沿用同一 --target 与 --expect-plan 安全重试，勿依赖自动删除",
			Findings: []PlanFinding{{
				Code:     "db_transaction_rolled_back",
				Severity: SeverityError,
				Impact:   ImpactError,
				Scope:    "store",
				Path:     "--target",
				Message:  "试迁移事务执行失败并已整批回滚（细节已脱敏）",
			}},
		}, ExitError
	}

	blockErr := func(code, msg, guidance string) (ApplyReport, int) {
		return ApplyReport{
			SchemaVersion: ApplySchemaVersion,
			Status:        ApplyStatusBlocked,
			PlanID:        planID,
			Guidance:      guidance,
			Findings: []PlanFinding{{
				Code:     code,
				Severity: SeverityBlocker,
				Impact:   ImpactDynamicBlock,
				Scope:    "target",
				Path:     "--target",
				Message:  msg,
			}},
		}, ExitBlocked
	}

	switch {
	case errors.Is(err, store.ErrTargetSameAsSource):
		return blockErr("target_same_as_source",
			"目标路径或其 SQLite/锁派生路径（.lock/-wal/-shm/-journal）与源配置文件或其文件别名冲突，拒绝写入",
			"请指定独立的私有目录及新的试迁移库文件路径")
	case errors.Is(err, store.ErrTargetNotRegularFile):
		return blockErr("target_not_regular_file",
			"目标路径或其派生路径不是常规文件（目录、符号链接或特殊文件），拒绝写入",
			"请指定不存在或合法隔离试迁移库对应的常规文件路径")
	case errors.Is(err, store.ErrTargetStraySidecar):
		return blockErr("target_sidecar_exists",
			"目标路径旁已存在非本次创建的 SQLite 回滚日志（-journal）、WAL/SHM 或游离锁文件，已拒绝接管且未修改原文件",
			"请核查目标目录中已有同名日志/锁文件，并指定全新的隔离目标路径")
	case errors.Is(err, store.ErrTargetPermissionsInvalid):
		return blockErr("target_permissions_invalid",
			"目标目录或已有目标文件权限过宽（要求专用 0700 目录与 0600 文件），已拒绝且未修改原权限",
			"请使用由工具新建的独立私有目录或手动核查并收紧专用目录权限")
	case errors.Is(err, store.ErrDatabaseLocked):
		return blockErr("target_locked",
			"目标库正在被其他进程或实例持有独占运行锁，拒绝并发写入",
			"请等待正在进行的任务完成，或核实目标库是否为运行中服务库后新建隔离目标")
	case errors.Is(err, store.ErrTargetNotTrialDB):
		return blockErr("target_not_trial_db",
			"已有目标文件不是本工具创建的可识别隔离试迁移 SQLite 库，已拒绝且未修改原文件",
			"请勿复用任意已有文件，指定全新的隔离目标路径")
	case errors.Is(err, store.ErrTargetForeignDB):
		return blockErr("target_foreign_db",
			"已有目标为其他应用的 SQLite 数据库，已拒绝且未初始化或修改原文件",
			"请指定全新的隔离试迁移库路径")
	case errors.Is(err, store.ErrTargetExistingNonTrialDB):
		return blockErr("target_existing_non_trial_db",
			"已有目标为非试迁移库（如已有旧版或运行态 serve 数据库），禁止借 schema 升级写入",
			"请指定全新的隔离试迁移库路径")
	case errors.Is(err, store.ErrSchemaVersionTooNew):
		return blockErr("target_schema_too_new",
			"已有目标库 schema 或格式版本高于当前二进制支持版本，已拒绝且未修改原文件",
			"请勿降级打开高版本库，请核对程序版本或使用新隔离目标")
	case errors.Is(err, store.ErrTargetKeyMismatch):
		return blockErr("target_key_mismatch",
			"提供的数据密钥或索引密钥与已有目标试迁移库的密钥校验标识不匹配，拒绝写入",
			"请核对 --key-env 与 --index-key-env，或为新密钥组合新建隔离目标")
	case errors.Is(err, store.ErrTargetLegacyPolicyVersion):
		return blockErr("target_legacy_policy_version",
			"目标试迁移库由旧版迁移策略/格式（如 m06-v1 / format_version=1）创建，拒绝将其重放误报为当前无损策略成功，也禁止覆盖旧库",
			"请新建全新的隔离目标库路径重新执行 migrate plan 与 migrate apply 以获得无损试迁移结果，勿覆盖旧库")
	case errors.Is(err, store.ErrTargetDifferentPlan):
		return blockErr("target_already_migrated_different_plan",
			"目标试迁移库已包含其他批次记录，禁止合并或覆盖",
			"输入发生变更或需导入新批次时，请新建隔离目标库路径重新执行 plan 与 apply")
	case errors.Is(err, store.ErrTargetInconsistentState):
		return blockErr("target_inconsistent_state",
			"目标试迁移库处于不一致状态（缺少批次收据但存在业务数据），拒绝继续写入",
			"请人工核查目标库并新建隔离目标路径，勿自动删除")
	default:
		return newApplyErrorReport("db_io_error", "store", "--target",
			"目标库访问或 I/O 失败（路径与底层细节已脱敏）",
			"请核查磁盘空间、文件权限及隔离目录状态，勿自动删除已有文件"), ExitError
	}
}

func newPlanErrorReport(code, scope, path, msg string) PlanReport {
	return PlanReport{
		SchemaVersion: PlanSchemaVersion,
		Status:        StatusError,
		PolicyVersion: MigrationPolicyVersion,
		TargetSchema:  store.CurrentSchemaVersion,
		Decisions:     []PlanDecision{},
		Findings: []PlanFinding{{
			Code:     code,
			Severity: SeverityError,
			Impact:   ImpactError,
			Scope:    scope,
			Path:     path,
			Message:  msg,
		}},
	}
}

func planErrorFromCollector(col *Collector, keys *store.CryptoKeyRing) PlanReport {
	raw := col.Findings()
	out := make([]PlanFinding, 0, len(raw))
	for _, f := range raw {
		out = append(out, PlanFinding{
			Code:     f.Code,
			Severity: f.Severity,
			Impact:   ImpactError,
			Scope:    f.Scope,
			Path:     f.Path,
			Ref:      f.Ref,
			Line:     f.Line,
			Column:   f.Column,
			Message:  f.Message,
		})
	}
	rep := PlanReport{
		SchemaVersion: PlanSchemaVersion,
		Status:        StatusError,
		PolicyVersion: MigrationPolicyVersion,
		TargetSchema:  store.CurrentSchemaVersion,
		Decisions:     []PlanDecision{},
		Findings:      out,
	}
	if keys != nil {
		rep.DataKeyID = keys.DataKeyID()
		rep.IndexKeyID = keys.IndexKeyID()
	}
	return rep
}

func newApplyErrorReport(code, scope, path, msg, guidance string) ApplyReport {
	return ApplyReport{
		SchemaVersion: ApplySchemaVersion,
		Status:        ApplyStatusError,
		Guidance:      guidance,
		Findings: []PlanFinding{{
			Code:     code,
			Severity: SeverityError,
			Impact:   ImpactError,
			Scope:    scope,
			Path:     path,
			Message:  msg,
		}},
	}
}

// NewPlanErrorReport builds a sanitized exit-1 PlanReport for CLI flag errors.
func NewPlanErrorReport(code, scope, path, msg string) (PlanReport, int) {
	return newPlanErrorReport(code, scope, path, msg), ExitError
}

// NewApplyErrorReport builds a sanitized exit-1 ApplyReport for CLI flag errors.
func NewApplyErrorReport(code, scope, path, msg string) (ApplyReport, int) {
	return newApplyErrorReport(code, scope, path, msg, ""), ExitError
}

// FormatPlanJSON renders PlanReport as deterministic indented JSON.
func FormatPlanJSON(r PlanReport) ([]byte, error) {
	if r.Decisions == nil {
		r.Decisions = []PlanDecision{}
	}
	if r.Findings == nil {
		r.Findings = []PlanFinding{}
	}
	return json.MarshalIndent(r, "", "  ")
}

// FormatApplyJSON renders ApplyReport as deterministic indented JSON.
func FormatApplyJSON(r ApplyReport) ([]byte, error) {
	if r.Findings == nil {
		r.Findings = []PlanFinding{}
	}
	return json.MarshalIndent(r, "", "  ")
}

// FormatPlanText renders PlanReport as deterministic sanitized human-readable text.
func FormatPlanText(r PlanReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "KoiGo Migrate Plan (schema_version=%d, policy=%s, target_schema=%d)\n",
		r.SchemaVersion, r.PolicyVersion, r.TargetSchema)
	fmt.Fprintf(&b, "Status: %s\n", r.Status)
	if r.PlanID != "" {
		fmt.Fprintf(&b, "PlanID: %s\n", r.PlanID)
	}
	if r.DataKeyID != "" || r.IndexKeyID != "" {
		fmt.Fprintf(&b, "KeyIDs: data=%s index=%s\n", r.DataKeyID, r.IndexKeyID)
	}
	s := r.SourceSummary
	fmt.Fprintf(&b, "Scope: global_check=%s (global_blockers=%d, static_only_blockers=%d) dynamic_blockers=%d\n",
		s.GlobalCheckStatus, s.GlobalFindingsBlocker, s.StaticOnlyBlockers, s.DynamicBlockers)
	fmt.Fprintf(&b, "Decisions: total=%d import=%d quarantine=%d static_only=%d block=%d\n",
		s.DecisionCounts.Total, s.DecisionCounts.Import, s.DecisionCounts.Quarantine,
		s.DecisionCounts.StaticOnly, s.DecisionCounts.Block)
	fmt.Fprintf(&b, "Planned Writes: identities=%d (quarantined=%d) grants(admin=%d use=%d invite_group=%d revoked=%d) private_rules(active=%d quarantined=%d) static_name_reservations=%d\n",
		s.PlannedIdentities, s.PlannedQuarantinedIDs,
		s.PlannedAdminGrants, s.PlannedUseGrants, s.PlannedInviteGrants, s.PlannedRevokedGrants,
		s.PlannedActiveRules, s.PlannedQuarantinedRules, s.PlannedStaticTemplates)

	if len(r.Decisions) > 0 {
		b.WriteString("\nItem Decisions:\n")
		for _, d := range r.Decisions {
			fmt.Fprintf(&b, "  - [%s] %s#%d (%s @ %s) -> %s/%s (%s): %s\n",
				strings.ToUpper(string(d.Action)), d.ObjectKind, d.SourceIndex, d.SourceRef, d.SourcePath,
				d.TargetTable, d.TargetStatus, d.ReasonCode, d.Reason)
		}
	}

	b.WriteString("\nFindings:\n")
	if len(r.Findings) == 0 {
		b.WriteString("  (none)\n")
	} else {
		for _, f := range r.Findings {
			loc := ""
			if f.Line > 0 {
				loc = fmt.Sprintf(" (line %d, col %d)", f.Line, f.Column)
			}
			fmt.Fprintf(&b, "  - [%s/%s] %s (%s) @ %s%s: %s\n",
				strings.ToUpper(string(f.Severity)), f.Impact, f.Code, f.Scope, f.Path, loc, f.Message)
		}
	}
	return b.String()
}

// FormatApplyText renders ApplyReport as deterministic sanitized human-readable text.
func FormatApplyText(r ApplyReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "KoiGo Migrate Apply (schema_version=%d)\n", r.SchemaVersion)
	fmt.Fprintf(&b, "Status: %s (replayed=%v)\n", r.Status, r.Replayed)
	if r.PlanID != "" {
		fmt.Fprintf(&b, "PlanID: %s\n", r.PlanID)
	}
	if r.Receipt != nil {
		rc := r.Receipt
		fmt.Fprintf(&b, "Receipt: run_id=%s applied_at=%s schema=%d format=%d keys=(%s,%s)\n",
			rc.RunID, rc.AppliedAt, rc.TargetSchema, rc.FormatVersion, rc.DataKeyID, rc.IndexKeyID)
		fmt.Fprintf(&b, "Written: identities=%d (quarantined=%d) grants_enabled=%d (admin=%d use=%d invite_group=%d) grants_revoked=%d private_rules(active=%d quarantined=%d) static_reservations=%d audit_ops=%d\n",
			rc.IdentitiesWritten, rc.IdentitiesQuarantined, rc.GrantsEnabled,
			rc.AdminGrants, rc.UseGrants, rc.InviteGroupGrants, rc.GrantsRevokedRecorded,
			rc.PrivateRulesActive, rc.PrivateRulesQuarantined, rc.StaticNameReservations, rc.AuditOperations)
		fmt.Fprintf(&b, "Note: %s\n", rc.ReceiptNote)
	}
	if r.Guidance != "" {
		fmt.Fprintf(&b, "Guidance: %s\n", r.Guidance)
	}
	if len(r.Findings) > 0 {
		b.WriteString("\nFindings:\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "  - [%s/%s] %s (%s) @ %s: %s\n",
				strings.ToUpper(string(f.Severity)), f.Impact, f.Code, f.Scope, f.Path, f.Message)
		}
	}
	return b.String()
}
