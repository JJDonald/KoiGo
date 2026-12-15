package command

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
)

// DefaultSpeedChecks is the exact 6-item native Koipy `/speed` matrix (Spec §3.1).
// UDP_TYPE MUST NOT be dropped.
var DefaultSpeedChecks = []string{
	"TEST_PING_RTT",
	"TEST_PING_CONN",
	"SPEED_AVERAGE",
	"SPEED_MAX",
	"SPEED_PER_SECOND",
	"UDP_TYPE",
}

// DefaultTopoChecks preserves GEOIP_INBOUND and GEOIP_OUTBOUND separately (Spec §3.1).
var DefaultTopoChecks = []string{
	"GEOIP_INBOUND",
	"GEOIP_OUTBOUND",
}

var deferredBuiltinReasons = map[string]struct {
	code string
	msg  string
}{
	"uspeed":       {"command_uspeed_unsupported_api_v3", "/uspeed 需要上行能力与 API v3，当前阶段不支持执行"},
	"invite":       {"command_invite_deferred", "/invite 交互邀请流程属后续阶段，当前未开放"},
	"re":           {"command_retest_deferred", "/re 快速重测属后续阶段，当前未开放"},
	"rule":         {"command_deferred_to_later_stage", "/rule 规则管理指令属后续阶段"},
	"new":          {"command_deferred_to_later_stage", "/new 规则管理指令属后续阶段"},
	"remove":       {"command_deferred_to_later_stage", "/remove 规则管理指令属后续阶段"},
	"checkslave":   {"command_deferred_to_later_stage", "/checkslave 后端检查指令属后续阶段"},
	"checkslaves":  {"command_deferred_to_later_stage", "/checkslaves 后端检查指令属后续阶段"},
	"subinfo":      {"command_deferred_to_later_stage", "/subinfo 流量查询指令属后续阶段"},
	"traffic":      {"command_deferred_to_later_stage", "/traffic 流量查询指令属后续阶段"},
	"流量查询":         {"command_deferred_to_later_stage", "/流量查询 指令属后续阶段"},
	"grant":        {"command_deferred_to_later_stage", "/grant 聊天管理指令属后续阶段"},
	"ungrant":      {"command_deferred_to_later_stage", "/ungrant 聊天管理指令属后续阶段"},
	"reload":       {"command_deferred_to_later_stage", "/reload 聊天管理指令属后续阶段"},
	"panel":        {"command_deferred_to_later_stage", "/panel 面板管理指令属后续阶段"},
	"get":          {"command_deferred_to_later_stage", "/get 配置管理指令属后续阶段"},
	"set":          {"command_deferred_to_later_stage", "/set 配置管理指令属后续阶段"},
	"del":          {"command_deferred_to_later_stage", "/del 配置管理指令属后续阶段"},
	"lang":         {"command_deferred_to_later_stage", "/lang 语言切换指令属后续阶段"},
	"log":          {"command_deferred_to_later_stage", "/log 日志摘要指令属后续阶段"},
	"logs":         {"command_deferred_to_later_stage", "/logs 日志摘要指令属后续阶段"},
	"nightshift":   {"command_deferred_to_later_stage", "/nightshift 主题指令属后续阶段"},
	"setantigroup": {"command_deferred_to_later_stage", "/setantigroup 群管理指令属后续阶段"},
	"leave":        {"command_deferred_to_later_stage", "/leave 群管理指令属后续阶段"},
	"demo":         {"command_deferred_to_later_stage", "/demo 绘图演示指令属后续阶段"},
	"help":         {"command_deferred_to_later_stage", "/help 机器人帮助指令属后续阶段"},
	"about":        {"command_deferred_to_later_stage", "/about 机器人信息指令属后续阶段"},
	"version":      {"command_deferred_to_later_stage", "/version 机器人版本指令属后续阶段"},
	"id":           {"command_deferred_to_later_stage", "/id 身份查询指令属后续阶段"},
	"license":      {"command_license_not_migrated", "/license 原激活机制不迁移"},
	"reboot":       {"command_process_control_disabled", "/reboot 进程重启不通过聊天开放"},
	"restart":      {"command_process_control_disabled", "/restart 进程重启不通过聊天开放"},
	"killme":       {"command_process_control_disabled", "/killme 进程退出不通过聊天开放"},
}

// RegisteredCommandView is a sanitized summary of one config-driven command entry.
type RegisteredCommandView struct {
	Ref            string `json:"ref"`
	Enabled        bool   `json:"enabled"`
	Pinned         bool   `json:"pinned"`
	AttachToInvite bool   `json:"attach_to_invite"`
	Kind           string `json:"kind"` // custom_test | text_only | builtin_override | blocked
	TemplateRef    string `json:"template_ref,omitempty"`
}

// Resolver implements M09 offline command registration, template + personal-rule merging,
// native Koipy syntax/override resolution, and sanitized preview projection, as well as M10 Prepare.
// Binding runtime execution metadata via BindExecutionRuntime lets Prepare compile the final
// per-backend UnitPlans before reporting StatusReady (R02) and resolve already-committed
// idempotent replays before external network I/O (R03).
type Resolver struct {
	catalog *migrate.StaticCatalog
	tgAuth  *access.TelegramAuthorizer

	rtMu                sync.RWMutex
	backends            BackendRegistry
	admitPolicy         *AdmitPolicy
	replayStore         *store.Store
	idemSecret          []byte
	gojaEnabled         bool
	scriptPolicy        migrate.ScriptLoadPolicy
	selectableGoja      map[int]bool
	selectableGojaPol   migrate.ScriptLoadPolicy
	selectableGojaReady bool
}

// NewResolver constructs an M09 Resolver backed by a static Koipy catalog and M07 live TelegramAuthorizer.
func NewResolver(catalog *migrate.StaticCatalog, tgAuth *access.TelegramAuthorizer) (*Resolver, error) {
	if catalog == nil {
		return nil, errors.New("command: static catalog is required")
	}
	if tgAuth == nil {
		return nil, errors.New("command: M07 TelegramAuthorizer is required")
	}
	return &Resolver{
		catalog: catalog,
		tgAuth:  tgAuth,
	}, nil
}

// BindExecutionRuntime attaches the live read-only BackendRegistry, SQLite Store, HMAC idempotency
// secret, and server AdmitPolicy so Prepare compiles exact final UnitPlans before StatusReady (R02),
// detects already-committed idempotent replays before external fetching (R03), and enables controlled
// M15 gojajs script validation/execution.
func (r *Resolver) BindExecutionRuntime(backends BackendRegistry, st *store.Store, idemSecret []byte, policy AdmitPolicy) {
	if r == nil {
		return
	}
	pCopy := cloneAdmitPolicy(policy)
	var secCopy []byte
	if len(idemSecret) > 0 {
		secCopy = append([]byte(nil), idemSecret...)
	}
	sp := scriptLoadPolicyFromAdmit(r.catalog, pCopy)
	sel := computeSelectableGoja(r.catalog, sp)
	r.rtMu.Lock()
	r.backends = backends
	r.replayStore = st
	r.idemSecret = secCopy
	r.admitPolicy = &pCopy
	r.gojaEnabled = true
	r.scriptPolicy = sp
	r.selectableGoja = sel
	r.selectableGojaPol = sp
	r.selectableGojaReady = true
	r.rtMu.Unlock()
}

// EnableGojaScripts explicitly enables controlled M15 gojajs script loading/execution on this Resolver
// with the given ScriptLoadPolicy (for callers that do not bind a full scheduler runtime).
func (r *Resolver) EnableGojaScripts(policy migrate.ScriptLoadPolicy) {
	if r == nil {
		return
	}
	if strings.TrimSpace(policy.ResourcesRoot) == "" && r.catalog != nil {
		policy.ResourcesRoot = r.catalog.ResourcesRoot
	}
	sel := computeSelectableGoja(r.catalog, policy)
	r.rtMu.Lock()
	r.gojaEnabled = true
	r.scriptPolicy = policy
	r.selectableGoja = sel
	r.selectableGojaPol = policy
	r.selectableGojaReady = true
	r.rtMu.Unlock()
}

// CanSelectGojaScript reports whether the catalog script at configIndex is eligible to appear in
// interactive check pickers, reusing the eligibility cache computed at runtime binding (N03) so
// panel renders do not repeatedly read script files from disk. Real dispatch paths still perform
// full live Fail-Closed LoadTaskScripts validation before execution.
func (r *Resolver) CanSelectGojaScript(configIndex int, fallbackPolicy migrate.ScriptLoadPolicy) bool {
	if r == nil || r.catalog == nil || configIndex < 0 || configIndex >= len(r.catalog.Scripts) {
		return false
	}
	eff := fallbackPolicy
	if strings.TrimSpace(eff.ResourcesRoot) == "" {
		eff.ResourcesRoot = r.ScriptLoadPolicy().ResourcesRoot
	}
	r.rtMu.RLock()
	if r.selectableGojaReady && sameScriptLoadPolicy(r.selectableGojaPol, eff) {
		ok := r.selectableGoja[configIndex]
		r.rtMu.RUnlock()
		return ok
	}
	r.rtMu.RUnlock()

	sel := computeSelectableGoja(r.catalog, eff)
	r.rtMu.Lock()
	r.selectableGoja = sel
	r.selectableGojaPol = eff
	r.selectableGojaReady = true
	r.rtMu.Unlock()
	return sel[configIndex]
}

func computeSelectableGoja(cat *migrate.StaticCatalog, policy migrate.ScriptLoadPolicy) map[int]bool {
	if cat == nil || len(cat.OrderedSelectorScripts) == 0 {
		return nil
	}
	out := make(map[int]bool, len(cat.OrderedSelectorScripts))
	for _, sIdx := range cat.OrderedSelectorScripts {
		if sIdx < 0 || sIdx >= len(cat.Scripts) {
			continue
		}
		sc := cat.Scripts[sIdx]
		if sc.Engine != "gojajs" || sc.IsGeo || !sc.Enabled || sc.Blocked || sc.ExactDuplicate {
			continue
		}
		if migrate.CanSelectGojaScript(sc, policy) {
			out[sIdx] = true
		}
	}
	return out
}

func sameScriptLoadPolicy(a, b migrate.ScriptLoadPolicy) bool {
	return strings.TrimSpace(a.ResourcesRoot) == strings.TrimSpace(b.ResourcesRoot) &&
		a.MaxSingleScriptBytes == b.MaxSingleScriptBytes &&
		a.MaxTotalScriptBytes == b.MaxTotalScriptBytes &&
		a.DefaultTimeoutMs == b.DefaultTimeoutMs
}

// GojaScriptsEnabled reports whether controlled M15 gojajs script execution is enabled on this Resolver.
func (r *Resolver) GojaScriptsEnabled() bool {
	if r == nil {
		return false
	}
	r.rtMu.RLock()
	defer r.rtMu.RUnlock()
	return r.gojaEnabled
}

// ScriptLoadPolicy returns the effective controlled script load policy bound to this Resolver.
func (r *Resolver) ScriptLoadPolicy() migrate.ScriptLoadPolicy {
	if r == nil {
		return migrate.ScriptLoadPolicy{}
	}
	r.rtMu.RLock()
	sp := r.scriptPolicy
	r.rtMu.RUnlock()
	if strings.TrimSpace(sp.ResourcesRoot) == "" && r.catalog != nil {
		sp.ResourcesRoot = r.catalog.ResourcesRoot
	}
	return sp
}

func (r *Resolver) runtimeBindings() (BackendRegistry, *store.Store, []byte, *AdmitPolicy) {
	if r == nil {
		return nil, nil, nil, nil
	}
	r.rtMu.RLock()
	defer r.rtMu.RUnlock()
	var pCopy *AdmitPolicy
	if r.admitPolicy != nil {
		c := cloneAdmitPolicy(*r.admitPolicy)
		pCopy = &c
	}
	var secCopy []byte
	if len(r.idemSecret) > 0 {
		secCopy = append([]byte(nil), r.idemSecret...)
	}
	return r.backends, r.replayStore, secCopy, pCopy
}

// RegisteredCommands returns sanitized metadata for all config-driven `bot.commands[]` entries.
func (r *Resolver) RegisteredCommands() []RegisteredCommandView {
	out := make([]RegisteredCommandView, 0, len(r.catalog.Commands))
	for _, sc := range r.catalog.Commands {
		v := RegisteredCommandView{
			Ref:            sc.Ref,
			Enabled:        sc.Enabled,
			Pinned:         sc.Pinned,
			AttachToInvite: sc.AttachToInvite,
		}
		switch {
		case sc.DuplicateName || sc.Blocked || sc.BoundRuleIsURL || sc.BoundRuleAmbiguous || sc.BoundRuleNotFound || sc.BoundRuleBlocked:
			v.Kind = "blocked"
		case sc.HasRuleDecl && sc.BoundTemplateIdx >= 0:
			v.Kind = "custom_test"
			v.TemplateRef = r.catalog.Templates[sc.BoundTemplateIdx].Ref
		case sc.NormName == "test" || sc.NormName == "speed" || sc.NormName == "topo" || sc.NormName == "analyze":
			v.Kind = "builtin_override"
		default:
			v.Kind = "text_only"
		}
		out = append(out, v)
	}
	return out
}

// Resolve executes the M09 Resolve stage strictly offline (no network, no quota reservation, no scheduler calls).
// When in.Now is zero (production default), zero time is passed straight through to M07 TelegramAuthorizer
// so SQLite evaluates authorization expiry strictly inside transactions (never pre-fixing time).
func (r *Resolver) Resolve(ctx context.Context, in ResolveInput) *ResolvedPlan {
	plan := &ResolvedPlan{
		preview: PlanPreview{
			SchemaVersion: PreviewSchemaVersion,
			Status:        StatusBlocked,
			MissingItems:  []string{},
			CommandKind:   CommandKindUnknown,
			Source:        PreviewSource{Category: "none", Status: "needs_source"},
			Backends: PreviewBackends{
				Status:       "not_applicable",
				Source:       "none",
				DispatchMode: r.catalog.DispatchScheduling,
				Selected:     []PreviewBackend{},
			},
			Checks: PreviewChecks{
				Status: "not_applicable",
				Source: "none",
				Mode:   "not_applicable",
				Items:  []PreviewCheck{},
			},
			Sort: PreviewSort{Status: "not_applicable"},
			Quota: PreviewQuota{
				Status: "not_applicable",
			},
			Diagnostics: []Diagnostic{},
		},
		private: resolvedPrivateData{
			actor:   in.Actor,
			rawText: in.RawText,
		},
	}

	addDiag := func(code, severity, scope, msg string) {
		plan.preview.Diagnostics = append(plan.preview.Diagnostics, Diagnostic{
			Code:     code,
			Severity: severity,
			Scope:    scope,
			Message:  msg,
		})
	}
	addReason := func(dst *[]string, code string) {
		for _, existing := range *dst {
			if existing == code {
				return
			}
		}
		*dst = append(*dst, code)
	}
	missingSet := make(map[string]bool)
	markMissing := func(m string) {
		missingSet[m] = true
	}

	botUser := strings.TrimSpace(in.BotUsername)
	if botUser == "" {
		botUser = r.catalog.BotUsername
	}

	// Step 0: Parse raw command head, @bot target, single-pass query params, and positional args.
	parsed := ParseCommandText(in.RawText, botUser)
	plan.private.rawCommand = parsed.RawCommand

	if parsed.TargetOtherBot {
		plan.preview.Status = StatusIgnored
		plan.preview.Capabilities = CapabilitySummary{
			Parseable:      true,
			Previewable:    false,
			Executable:     false,
			Renderable:     false,
			PreviewReasons: []string{"command_for_other_bot"},
			ExecuteReasons: []string{"command_for_other_bot"},
		}
		addDiag("command_for_other_bot", "info", "command", "指令指向其他 Bot，已忽略且未访问授权或规则库")
		return plan
	}

	if parsed.ParseErrorCode != "" {
		if parsed.ParseErrorCode == "query_param_r_unsupported" {
			plan.preview.Status = StatusUnsupported
			plan.preview.Capabilities = CapabilitySummary{
				Parseable:      true,
				Previewable:    false,
				Executable:     false,
				Renderable:     false,
				PreviewReasons: []string{parsed.ParseErrorCode},
				ExecuteReasons: []string{parsed.ParseErrorCode},
			}
			addDiag(parsed.ParseErrorCode, "unsupported", parsed.ParseErrorScope, parsed.ParseErrorMsg)
			return plan
		}
		plan.preview.Status = StatusBlocked
		plan.preview.Capabilities = CapabilitySummary{
			Parseable:      false,
			Previewable:    false,
			Executable:     false,
			Renderable:     false,
			ParseReasons:   []string{parsed.ParseErrorCode},
			PreviewReasons: []string{parsed.ParseErrorCode},
			ExecuteReasons: []string{parsed.ParseErrorCode},
		}
		addDiag(parsed.ParseErrorCode, "blocker", parsed.ParseErrorScope, parsed.ParseErrorMsg)
		return plan
	}

	plan.preview.Capabilities.Parseable = true

	// Step 1: Resolve command entry dynamically from static catalog (`bot.commands[]` + built-in entries).
	var (
		boundTemplate *migrate.StaticTemplate
		cfgCmd        *migrate.StaticCommand
	)

	if indices := r.catalog.CommandNameIndex[parsed.NormCommand]; len(indices) > 0 {
		if len(indices) > 1 {
			plan.preview.CommandRef = r.catalog.Commands[indices[0]].Ref
			plan.preview.Status = StatusBlocked
			addReason(&plan.preview.Capabilities.PreviewReasons, "command_name_duplicate_ambiguous")
			addReason(&plan.preview.Capabilities.ExecuteReasons, "command_name_duplicate_ambiguous")
			addDiag("command_name_duplicate_ambiguous", "blocker", "command", "bot.commands 中存在重名指令，拒绝静默覆盖")
			return plan
		}
		sc := r.catalog.Commands[indices[0]]
		cfgCmd = &sc
		plan.preview.CommandRef = sc.Ref
		if sc.Pinned {
			addDiag("command_pinned_not_auth", "info", "command", "指令配置了固定菜单（pin: true），仅影响展示而不授予调用权限")
		}
		if sc.InviteExplicitlyHidden && sc.Enabled {
			addDiag("command_invite_hidden_only", "info", "command", "指令仅在邀请按钮中隐藏（attachToInvite: false），指令本体仍可触发")
		}

		// Same-family toggle for topo/analyze.
		if parsed.NormCommand == "topo" || parsed.NormCommand == "analyze" {
			if r.catalog.TopoAnalyzeMismatch {
				plan.preview.CommandKind = CommandKindTopo
				plan.preview.Status = StatusBlocked
				addReason(&plan.preview.Capabilities.ExecuteReasons, "command_topo_analyze_mismatch")
				addDiag("command_topo_analyze_mismatch", "blocker", "command", "topo 与 analyze 同族开关或绑定配置不一致，已保守阻断")
				return plan
			}
			if !sc.Enabled || r.catalog.TopoExplicitDisabled || r.catalog.AnalyzeExplicitDisabled {
				plan.preview.CommandKind = CommandKindTopo
				plan.preview.Status = StatusBlocked
				addReason(&plan.preview.Capabilities.ExecuteReasons, "command_disabled")
				addDiag("command_disabled", "blocker", "command", "topo/analyze 同族指令已禁用，未触发来源读取")
				return plan
			}
			plan.preview.CommandKind = CommandKindTopo
		} else if !sc.Enabled {
			plan.preview.Status = StatusBlocked
			addReason(&plan.preview.Capabilities.ExecuteReasons, "command_disabled")
			addDiag("command_disabled", "blocker", "command", "该自定义指令已被禁用，未触发权限或来源读取")
			return plan
		} else if !sc.HasRuleDecl {
			// Check whether this bot.commands entry merely tunes a built-in command (test/speed/deferred).
			switch parsed.NormCommand {
			case "test":
				plan.preview.CommandKind = CommandKindTest
			case "speed":
				plan.preview.CommandKind = CommandKindSpeed
			default:
				if def, isDef := deferredBuiltinReasons[parsed.NormCommand]; isDef {
					plan.preview.CommandKind = CommandKindDeferredBuiltin
					plan.preview.Status = StatusUnsupported
					addReason(&plan.preview.Capabilities.ExecuteReasons, def.code)
					addDiag(def.code, "unsupported", "command", def.msg)
					return plan
				}
				// Plain unbound text command -> NEVER upgraded to a test command even if a rule shares the name!
				// Business reply text is kept strictly inside ResolvedPlan.private (accessed via TextReplyContent()),
				// while sanitized PlanPreview exposes ONLY non-sensitive metadata (configured + byte_length).
				plan.preview.CommandKind = CommandKindTextOnly
				plan.preview.Status = StatusTextOnly
				plan.preview.Source = PreviewSource{Category: "none", Status: "not_applicable"}
				plan.preview.TextReply = &PreviewTextReply{
					Configured: sc.HasText,
					ByteLength: len(sc.Text),
				}
				plan.private.hasTextReply = sc.HasText
				plan.private.textReplyBody = sc.Text
				plan.preview.Capabilities.Previewable = true
				plan.preview.Capabilities.Executable = false
				plan.preview.Capabilities.Renderable = true
				addReason(&plan.preview.Capabilities.ExecuteReasons, "text_only_not_a_test_command")
				addDiag("command_text_only", "info", "command", "未绑定 rule 的普通文本指令不作为测速指令，不触发规则或来源读取（正文与脱敏预览分离）")
				return plan
			}
		} else {
			// Explicit `rule` binding -> strictly non-URL static template, exact case-sensitive!
			plan.preview.CommandKind = CommandKindCustomTest
			if sc.BoundRuleIsURL {
				plan.preview.Status = StatusBlocked
				addReason(&plan.preview.Capabilities.ExecuteReasons, "command_binds_url_rule_prohibited")
				addDiag("command_binds_url_rule_prohibited", "blocker", "command", "禁止将绑定含 URL 规则的自定义指令当作公开订阅入口")
				return plan
			}
			if sc.BoundRuleAmbiguous {
				plan.preview.Status = StatusBlocked
				addReason(&plan.preview.Capabilities.ExecuteReasons, "command_rule_ambiguous")
				addDiag("command_rule_ambiguous", "blocker", "command", "指令绑定的模板规则存在精确重名冲突")
				return plan
			}
			if sc.BoundRuleNotFound || sc.BoundTemplateIdx < 0 {
				plan.preview.Status = StatusBlocked
				addReason(&plan.preview.Capabilities.ExecuteReasons, "command_template_not_found")
				msg := "指令显式绑定的静态模板不存在（按原字符串精确匹配，不回退到同名私人规则）"
				if len(r.catalog.LowerTemplateIndex[strings.ToLower(sc.RuleName)]) > 0 {
					msg = "指令显式绑定的静态模板精确匹配失败（仅存在大小写不同模板，拒绝模糊回退或回退私人规则）"
				}
				addDiag("command_template_not_found", "blocker", "command", msg)
				return plan
			}
			if sc.BoundRuleBlocked || sc.Blocked || r.catalog.Templates[sc.BoundTemplateIdx].Blocked {
				plan.preview.Status = StatusBlocked
				addReason(&plan.preview.Capabilities.ExecuteReasons, "command_binds_blocked_template")
				addDiag("command_binds_blocked_template", "blocker", "command", "指令绑定的静态模板自身存在阻断项")
				return plan
			}
			tpl := r.catalog.Templates[sc.BoundTemplateIdx]
			boundTemplate = &tpl
			plan.private.template = boundTemplate
			plan.preview.TemplateRef = tpl.Ref
		}
	} else {
		// Built-in entries not explicitly customized in bot.commands[].
		switch parsed.NormCommand {
		case "test":
			plan.preview.CommandKind = CommandKindTest
			plan.preview.CommandRef = "builtin:test"
		case "speed":
			plan.preview.CommandKind = CommandKindSpeed
			plan.preview.CommandRef = "builtin:speed"
		case "topo", "analyze":
			plan.preview.CommandKind = CommandKindTopo
			plan.preview.CommandRef = "builtin:" + parsed.NormCommand
			if r.catalog.TopoAnalyzeMismatch {
				plan.preview.Status = StatusBlocked
				addReason(&plan.preview.Capabilities.ExecuteReasons, "command_topo_analyze_mismatch")
				addDiag("command_topo_analyze_mismatch", "blocker", "command", "topo 与 analyze 同族配置不一致，已保守阻断")
				return plan
			}
			if r.catalog.TopoExplicitDisabled || r.catalog.AnalyzeExplicitDisabled {
				plan.preview.Status = StatusBlocked
				addReason(&plan.preview.Capabilities.ExecuteReasons, "command_disabled")
				addDiag("command_disabled", "blocker", "command", "topo/analyze 同族指令已禁用")
				return plan
			}
		default:
			if def, isDef := deferredBuiltinReasons[parsed.NormCommand]; isDef {
				plan.preview.CommandKind = CommandKindDeferredBuiltin
				plan.preview.CommandRef = "builtin:" + parsed.NormCommand
				plan.preview.Status = StatusUnsupported
				addReason(&plan.preview.Capabilities.ExecuteReasons, def.code)
				addDiag(def.code, "unsupported", "command", def.msg)
				return plan
			}
			// Invite-only built-in buttons (full/ping/udptype) are NEVER auto-registered as standalone commands!
			plan.preview.CommandKind = CommandKindUnknown
			plan.preview.Status = StatusBlocked
			addReason(&plan.preview.Capabilities.ExecuteReasons, "command_unknown")
			addDiag("command_unknown", "blocker", "command", "未注册的指令（邀请按钮名称不自动注册为顶层指令）")
			return plan
		}
	}

	// If topo/analyze had an explicit valid template binding in bot.commands[], attach it safely.
	if cfgCmd != nil && plan.preview.CommandKind == CommandKindTopo && cfgCmd.HasRuleDecl {
		if cfgCmd.BoundRuleIsURL {
			plan.preview.Status = StatusBlocked
			addReason(&plan.preview.Capabilities.ExecuteReasons, "command_binds_url_rule_prohibited")
			addDiag("command_binds_url_rule_prohibited", "blocker", "command", "禁止将含 URL 规则绑定到公开命令")
			return plan
		}
		if cfgCmd.BoundRuleNotFound || cfgCmd.BoundRuleAmbiguous || cfgCmd.BoundTemplateIdx < 0 {
			plan.preview.Status = StatusBlocked
			addReason(&plan.preview.Capabilities.ExecuteReasons, "command_template_not_found")
			addDiag("command_template_not_found", "blocker", "command", "指令绑定的静态模板无效或缺失")
			return plan
		}
		tpl := r.catalog.Templates[cfgCmd.BoundTemplateIdx]
		boundTemplate = &tpl
		plan.private.template = boundTemplate
		plan.preview.TemplateRef = tpl.Ref
	}

	// Step 2: Live M07 Authorization Gate (STRICTLY BEFORE reading any private rule or source!).
	// Pass in.Now as-is (zero in production -> store evaluates UTC time inside SQLite transaction).
	if in.Actor.Kind == access.TelegramActorGroup {
		if invDec := r.tgAuth.CheckInviteGroup(ctx, in.Actor.ChatID, in.Now); invDec.Allowed {
			addDiag("invite_group_not_general_auth", "blocker", "auth", "邀请群资格仅限发起邀请，不授予一般测速或私人规则读取权限")
		}
		plan.preview.Status = StatusBlocked
		addReason(&plan.preview.Capabilities.ExecuteReasons, "actor_group_cannot_run_test")
		addDiag("actor_group_cannot_run_test", "blocker", "auth", "群身份不可作为个人主体执行测速或读取私人订阅")
		return plan
	}
	if !in.Actor.IsVerifiedPersonal() {
		plan.preview.Status = StatusBlocked
		addReason(&plan.preview.Capabilities.ExecuteReasons, "actor_not_verified_personal")
		addDiag("actor_not_verified_personal", "blocker", "auth", "匿名管理员、Bot、频道或未核实身份禁止执行测速或读取私人规则")
		return plan
	}

	subj, authErr := r.tgAuth.ResolveSubject(ctx, in.Actor, in.Now)
	if authErr != nil {
		plan.preview.Status = StatusBlocked
		addReason(&plan.preview.Capabilities.ExecuteReasons, "auth_storage_error")
		addDiag("auth_storage_error", "blocker", "auth", "实时授权校验存储异常，已按默认拒绝处理")
		return plan
	}
	if !subj.Exists {
		plan.preview.Status = StatusBlocked
		addReason(&plan.preview.Capabilities.ExecuteReasons, "actor_not_authorized")
		addDiag("actor_not_authorized", "blocker", "auth", "当前身份未获得一般使用授权，已拒绝且未读取任何私人规则或来源")
		return plan
	}
	if !subj.EffectiveUse {
		code := "actor_use_not_authorized"
		msg := "当前身份一般使用权限已撤销或未启用，已拒绝且未读取任何私人规则或来源"
		if subj.UseGrantEnabled && subj.UseExpiresAt != nil {
			code = "actor_use_expired"
			msg = "当前身份一般使用权限已过期，已拒绝且未读取任何私人规则或来源"
		}
		plan.preview.OwnerID = subj.OwnerID
		plan.preview.AuthRevision = subj.Revision
		plan.preview.Status = StatusBlocked
		addReason(&plan.preview.Capabilities.ExecuteReasons, code)
		addDiag(code, "blocker", "auth", msg)
		return plan
	}

	plan.preview.OwnerID = subj.OwnerID
	plan.preview.AuthRevision = subj.Revision
	plan.private.ownerIdentityID = subj.IdentityID
	plan.private.ownerNamespaceID = subj.OwnerID
	plan.private.authRevision = subj.Revision
	plan.private.policyFingerprint = r.tgAuth.PolicyFingerprint()
	plan.private.principal = subj.Principal
	plan.preview.Capabilities.Previewable = true

	var (
		blocked         bool
		unsupportedExec bool
	)

	if !subj.ExecutionPolicyReady || subj.Principal == nil {
		blocked = true
		addReason(&plan.preview.Capabilities.ExecuteReasons, "execution_policy_unconfigured")
		addDiag("execution_policy_unconfigured", "blocker", "auth", "未配置 Telegram 主体执行策略（后端/模式/限额），绝不自动放宽")
	}

	if r.catalog.DispatchUnrecognized {
		addDiag("dispatch_mode_unrecognized_conservative_pipeline", "warning", "backend", "slaveConfig.speedScheduling 拼写未识别，已保守保持 pipeline，不扩大并发")
	}

	// Step 3: Positional arguments, Reply handling, and STRICT Source Selection Validation (ZERO network/disk I/O!).
	// Distinguish clearly between:
	//   - No explicit source selection (`!hasSourceSelection`): auto-select ONLY when there is a single unambiguous source.
	//   - Explicit source selection (`hasSourceSelection`): strictly validate (SourceKind, SourceRef) against the exact
	//     current candidate set (even when len(Reply.Candidates) == 1 or 0), NEVER silently falling back to another
	//     reply attachment, URL, or personal private rule.
	var (
		posInclude    string
		hasPosInclude bool
		posExclude    string
		hasPosExclude bool
		ownedRule     *store.OwnedPrivateRule
		chosenReply   *ReplyAttachment
		selectedPos   string
		selectedKind  string
	)

	hasReplyCandidates := in.Reply.Present && len(in.Reply.Candidates) > 0
	posArgs := parsed.PositionalArgs
	selKind := strings.TrimSpace(in.Selection.SourceKind)
	selRef := strings.TrimSpace(in.Selection.SourceRef)
	hasSourceSelection := selKind != "" || selRef != ""

	if len(posArgs) >= 2 {
		posInclude = posArgs[1]
		hasPosInclude = true
	}
	if len(posArgs) >= 3 {
		posExclude = posArgs[2]
		hasPosExclude = true
	}

	safePreviewSourceCategory := func(cat string) string {
		switch cat {
		case "none", "reply_candidate", "https_url", "private_rule", "substore_alias",
			"ambiguous", "reply_document", "reply_https_url", "plaintext_http_url",
			"direct_proxy_uri", "age_encrypted":
			return cat
		default:
			return "none"
		}
	}

	rejectSourceSelection := func(category, code, msg string) {
		blocked = true
		plan.preview.Source = PreviewSource{
			Category: safePreviewSourceCategory(category),
			Resolved: false,
			Status:   "blocked",
		}
		addReason(&plan.preview.Capabilities.ExecuteReasons, code)
		addDiag(code, "blocker", "source", msg)
	}

	validateReplySelection := func() *ReplyAttachment {
		if selKind != "reply_candidate" {
			rejectSourceSelection("none", "selection_source_not_in_candidates", "显式来源选择种类与当前回复候选集合不匹配，拒绝静默替换来源")
			return nil
		}
		if selRef == "" {
			rejectSourceSelection("reply_candidate", "selection_source_ref_missing", "显式选择回复候选时必须提供候选标识")
			return nil
		}
		found, dup := findReplyCandidate(in.Reply.Candidates, selRef)
		if dup {
			rejectSourceSelection("reply_candidate", "reply_candidate_ambiguous", "回复候选列表中存在重复标识，拒绝猜测选取")
			return nil
		}
		if found == nil {
			rejectSourceSelection("reply_candidate", "reply_candidate_not_found", "所选回复候选标识不存在于当前回复候选集合中，拒绝静默改选其他候选")
			return nil
		}
		return found
	}

	// Reject malformed explicit source selection immediately: ALWAYS validate the SourceKind allowlist
	// BEFORE checking SourceRef emptiness so raw unvalidated SourceKind strings can NEVER enter PlanPreview.
	if hasSourceSelection {
		switch {
		case selKind == "":
			rejectSourceSelection("none", "selection_source_kind_missing", "显式来源选择缺少来源种类（source_kind），拒绝猜测")
		case selKind != "reply_candidate" && selKind != "https_url" && selKind != "private_rule" && selKind != "substore_alias":
			rejectSourceSelection("none", "selection_source_kind_invalid", "显式来源选择包含未识别的来源种类，拒绝静默回退")
		case selRef == "":
			rejectSourceSelection(selKind, "selection_source_ref_missing", "显式来源选择缺少来源引用（source_ref），拒绝猜测")
		}
	}

	if !blocked {
		switch {
		case in.Reply.UseAsSource:
			// Spec §3.2: adapter explicitly selected reply as source -> pos[0] is STRICTLY a placeholder
			// (pos[1..2] are include/exclude filters). Even when reply candidates are empty, NEVER fall back
			// to interpreting pos[0] as a personal private rule or URL!
			if len(posArgs) >= 1 {
				plan.preview.Source.PlaceholderUsed = true
			}
			plan.preview.Source.CandidateCount = len(in.Reply.Candidates)
			if hasSourceSelection {
				chosenReply = validateReplySelection()
			} else if !in.Reply.Present || len(in.Reply.Candidates) == 0 {
				plan.preview.Source.Category = "none"
				plan.preview.Source.Resolved = false
				plan.preview.Source.Status = "needs_source"
				markMissing(MissingSource)
				addDiag("reply_source_no_candidates", "warning", "source", "已指定回复消息作为来源，但当前回复不含可用候选内容（占位符不会回退为私人规则或 URL）")
			} else if len(in.Reply.Candidates) == 1 {
				c := in.Reply.Candidates[0]
				chosenReply = &c
			} else {
				plan.preview.Source.Category = "ambiguous"
				plan.preview.Source.Status = "needs_source"
				markMissing(MissingSource)
				addDiag("reply_multiple_candidates_ambiguous", "warning", "source", "回复消息包含多个候选内容，请明确选择单一来源，禁止拼接或猜测")
			}

		case hasReplyCandidates && !in.Reply.UseAsSource:
			if len(posArgs) == 0 {
				plan.preview.Source.CandidateCount = len(in.Reply.Candidates)
				if hasSourceSelection {
					chosenReply = validateReplySelection()
				} else if len(in.Reply.Candidates) == 1 {
					c := in.Reply.Candidates[0]
					chosenReply = &c
				} else {
					plan.preview.Source.Category = "ambiguous"
					plan.preview.Source.Status = "needs_source"
					markMissing(MissingSource)
					addDiag("reply_multiple_candidates_ambiguous", "warning", "source", "回复消息包含多个候选内容，请明确选择单一来源，禁止拼接或猜测")
				}
			} else {
				// Determine whether posArgs[0] is a competing explicit source (URL/URI or owned active private rule)
				// or an arbitrary non-empty placeholder for the reply attachment(s).
				posToken := strings.TrimSpace(posArgs[0])
				posIsExplicitToken := looksLikeExplicitSourceToken(posToken)
				var probedRule *store.OwnedPrivateRule
				if !posIsExplicitToken {
					pr, probeErr := r.tgAuth.GetOwnedPrivateRule(ctx, in.Actor, posToken, in.Now)
					if probeErr == nil && pr != nil {
						probedRule = pr
					} else if probeErr != nil && !errors.Is(probeErr, store.ErrNotFound) {
						if errors.Is(probeErr, access.ErrForbidden) {
							blocked = true
							plan.preview.Source = PreviewSource{Category: "private_rule", Status: "blocked"}
							addReason(&plan.preview.Capabilities.ExecuteReasons, "actor_use_not_authorized")
							addDiag("actor_use_not_authorized", "blocker", "auth", "实时复核权限已失效，拒绝读取私人规则")
						} else {
							blocked = true
							plan.preview.Source = PreviewSource{Category: "private_rule", Status: "blocked"}
							addReason(&plan.preview.Capabilities.ExecuteReasons, "auth_storage_error")
							addDiag("auth_storage_error", "blocker", "auth", "读取私人规则时发生存储异常")
						}
					}
				}

				if !blocked {
					posCompeting := posIsExplicitToken || probedRule != nil
					if !posCompeting {
						// posArgs[0] is an arbitrary placeholder; ONLY in.Reply.Candidates are current candidates!
						plan.preview.Source.PlaceholderUsed = true
						plan.preview.Source.CandidateCount = len(in.Reply.Candidates)
						if hasSourceSelection {
							chosenReply = validateReplySelection()
						} else if len(in.Reply.Candidates) == 1 {
							c := in.Reply.Candidates[0]
							chosenReply = &c
						} else {
							plan.preview.Source.Category = "ambiguous"
							plan.preview.Source.Status = "needs_source"
							markMissing(MissingSource)
							addDiag("reply_multiple_candidates_ambiguous", "warning", "source", "回复消息包含多个候选内容，请明确选择单一来源，禁止拼接或猜测")
						}
					} else if !hasSourceSelection {
						// Competing reply candidate(s) AND explicit positional source without selection -> ask user to choose!
						plan.preview.Source = PreviewSource{
							Category:       "ambiguous",
							Resolved:       false,
							CandidateCount: len(in.Reply.Candidates) + 1,
							Status:         "needs_source",
						}
						markMissing(MissingSource)
						if probedRule != nil {
							addDiag("multiple_source_candidates_ambiguous", "warning", "source", "同时存在回复候选内容与本人私人规则名称，请明确选择单一来源")
						} else {
							addDiag("multiple_source_candidates_ambiguous", "warning", "source", "同时存在回复候选内容与显式来源参数，未明确选中前拒绝拼接或猜测")
						}
					} else {
						// Explicit selection against current competing candidates: {in.Reply.Candidates} U {posToken}.
						switch selKind {
						case "reply_candidate":
							plan.preview.Source.CandidateCount = len(in.Reply.Candidates) + 1
							chosenReply = validateReplySelection()
						case "https_url":
							if !posIsExplicitToken || !strings.HasPrefix(strings.ToLower(posToken), "https://") || selRef != posToken {
								rejectSourceSelection("none", "selection_source_not_in_candidates", "所选 HTTPS 来源不在当前候选集合中，拒绝静默改选其他候选")
							} else {
								selectedPos = posToken
								selectedKind = "https_url"
							}
						case "private_rule":
							if probedRule == nil || selRef != posToken {
								rejectSourceSelection("none", "selection_source_not_in_candidates", "所选私人规则不在当前候选集合中，拒绝静默改选其他候选")
							} else {
								applyOwnedRuleSource(probedRule, plan, &ownedRule, &blocked, &unsupportedExec, addDiag, addReason)
							}
						default:
							rejectSourceSelection("none", "selection_source_not_in_candidates", "显式来源选择不在当前候选集合中，拒绝静默改选其他候选")
						}
					}
				}
			}

		default:
			// NO reply candidates at all!
			if len(posArgs) >= 1 {
				posToken := strings.TrimSpace(posArgs[0])
				if hasSourceSelection {
					// If caller supplied an explicit source selection alongside a positional source,
					// it MUST match the positional source strictly (never silently fall back or switch kind).
					switch selKind {
					case "reply_candidate":
						rejectSourceSelection("reply_candidate", "reply_candidate_not_found", "当前不存在任何回复候选附件，所选回复候选无效，拒绝静默改选其他来源")
					case "https_url":
						if !strings.HasPrefix(strings.ToLower(posToken), "https://") || selRef != posToken {
							rejectSourceSelection("none", "selection_source_not_in_candidates", "显式 HTTPS 来源选择与当前指令位置来源不一致，拒绝静默替换")
						} else {
							selectedPos = posToken
							selectedKind = "https_url"
						}
					case "private_rule":
						if looksLikeExplicitSourceToken(posToken) || selRef != posToken {
							rejectSourceSelection("none", "selection_source_not_in_candidates", "显式私人规则选择与当前指令位置来源不一致，拒绝静默替换")
						} else {
							selectedPos = posToken
							selectedKind = "private_rule"
						}
					default:
						rejectSourceSelection("none", "selection_source_not_in_candidates", "显式来源选择与当前指令位置来源不匹配，拒绝静默替换")
					}
				} else {
					selectedPos = posToken
					selectedKind = ""
				}
			} else if hasSourceSelection {
				// No positional source and zero reply candidates -> dispatch STRICTLY by selKind (zero cross-kind fallback!).
				switch selKind {
				case "reply_candidate":
					rejectSourceSelection("reply_candidate", "reply_candidate_not_found", "当前不存在任何回复候选附件，所选回复候选无效，拒绝回退为私人规则或其他来源")
				case "https_url", "private_rule", "substore_alias":
					selectedPos = selRef
					selectedKind = selKind
				default:
					rejectSourceSelection("none", "selection_source_kind_invalid", "未识别的显式来源种类")
				}
			} else {
				plan.preview.Source = PreviewSource{
					Category: "none",
					Resolved: false,
					Status:   "needs_source",
				}
				markMissing(MissingSource)
				addDiag("source_required", "info", "source", "缺少订阅或文档来源，请提供本人规则名、唯一 HTTPS 链接或回复文档")
			}
		}
	}

	// Finalize chosen reply attachment or explicit non-reply source.
	if !blocked {
		if chosenReply != nil {
			applyReplyAttachmentSource(chosenReply, plan, &blocked, &unsupportedExec, markMissing, addDiag, addReason)
		} else if selectedPos != "" {
			resolveExplicitSource(ctx, r, in, selectedPos, selectedKind, plan, &ownedRule, &blocked, &unsupportedExec, addDiag, addReason)
		}
	}

	// Step 4: Resolve Checks (Matrix) via shared M04 registry + unified stable rank sorting.
	// Spec §5.1 precedence: explicit query > command template > personal rule > entry default or selection.
	//   - `/topo` / `/analyze` preserve their dedicated separate GEOIP_INBOUND/GEOIP_OUTBOUND & privacy constraints.
	//   - `/speed` preserves the native 6-item matrix (including UDP_TYPE) whenever entry default is used (e.g. URL
	//     source or personal rule without explicit scripts), while respecting explicit scripts saved on a personal rule.
	//   - Generic `/test` uses personalRule.Scripts directly when present, otherwise requires Selection.Checks (`needs_checks`).
	var (
		rawChecks   []string
		checkSource string
	)
	switch {
	case parsed.Query.HasScript:
		rawChecks = parsed.Query.Scripts
		checkSource = "query"
	case boundTemplate != nil && boundTemplate.HasScripts && len(boundTemplate.Scripts) > 0:
		rawChecks = boundTemplate.Scripts
		checkSource = "template"
	case plan.preview.CommandKind == CommandKindTopo:
		rawChecks = DefaultTopoChecks
		checkSource = "entry_default"
	case ownedRule != nil && len(ownedRule.Payload.Scripts) > 0:
		rawChecks = ownedRule.Payload.Scripts
		checkSource = "personal_rule"
	case plan.preview.CommandKind == CommandKindSpeed:
		rawChecks = DefaultSpeedChecks
		checkSource = "entry_default"
	case len(in.Selection.Checks) > 0:
		rawChecks = in.Selection.Checks
		checkSource = "selection"
	}

	var resolvedChecks []migrate.ResolvedCheckItem
	inferredMode := "undetermined"

	if len(rawChecks) == 0 {
		plan.preview.Checks = PreviewChecks{
			Status: "needs_checks",
			Source: "none",
			Mode:   "undetermined",
			Items:  []PreviewCheck{},
		}
		markMissing(MissingChecks)
		addDiag("checks_selection_required", "info", "checks", "尚未确定检测项目，请通过指令、模板、私人规则或交互选择指定")
	} else {
		gojaOn := r.GojaScriptsEnabled()
		items, unknownChecks, checksBlocked, checksUnsupported := r.catalog.ResolveChecksWithOptions(rawChecks, gojaOn)
		resolvedChecks = items
		plan.private.resolvedChecks = items

		previewItems := make([]PreviewCheck, 0, len(items))
		hasDownload := false
		hasUpload := false
		hasUDP := false
		hasGeo := false
		hasHijack := false
		hasGoja := false
		hasLatency := false

		for _, it := range items {
			execOK := !it.Blocked && it.ExecutionStatus == "supported"
			switch it.Category {
			case "download":
				hasDownload = true
			case "upload":
				hasUpload = true
				execOK = false
			case "udp":
				hasUDP = true
			case "geo":
				hasGeo = true
				if !gojaOn || plan.preview.CommandKind == CommandKindTopo {
					execOK = false
				}
			case "hijack":
				hasHijack = true
				execOK = false
			case "latency":
				hasLatency = true
			case "script":
				hasGoja = true
				if !gojaOn {
					execOK = false
				}
			}
			previewItems = append(previewItems, PreviewCheck{
				Identifier:      it.Identifier,
				Category:        it.Category,
				Rank:            it.Rank,
				Executable:      execOK,
				ExecutionStatus: it.ExecutionStatus,
			})
		}

		plan.preview.Checks = PreviewChecks{
			Status: "resolved",
			Source: checkSource,
			Items:  previewItems,
		}

		if len(unknownChecks) > 0 {
			blocked = true
			plan.preview.Checks.Status = "blocked"
			addReason(&plan.preview.Capabilities.ExecuteReasons, "check_unknown")
			addDiag("check_unknown", "blocker", "checks", fmt.Sprintf("包含 %d 个未识别的检测项名称（既不属于 20 个官方预留项，也未在 scriptConfig 登记）", len(unknownChecks)))
		}
		if checksBlocked {
			blocked = true
			plan.preview.Checks.Status = "blocked"
			addReason(&plan.preview.Capabilities.ExecuteReasons, "check_blocked")
			addDiag("check_blocked", "blocker", "checks", "所选检测项包含被禁用、重名或被阻断的脚本")
			// Also surface specific sanitized script blocker codes (e.g. cpython, path escape, symlink escape, missing file).
			for _, it := range items {
				if !it.Blocked || it.ConfigIndex < 0 || it.ConfigIndex >= len(r.catalog.Scripts) {
					continue
				}
				sc := r.catalog.Scripts[it.ConfigIndex]
				switch {
				case sc.Engine == "cpython":
					addReason(&plan.preview.Capabilities.ExecuteReasons, "script_cpython_unsupported")
					addDiag("script_cpython_unsupported", "blocker", "checks", "所选脚本为不支持的 cpython 类型，已阻断")
				case sc.Engine == "gofunc" && sc.ReservedName == "":
					addReason(&plan.preview.Capabilities.ExecuteReasons, "script_gofunc_unknown_name")
					addDiag("script_gofunc_unknown_name", "blocker", "checks", "所选 gofunc 名称不在官方预留项列表内，已阻断")
				case sc.ResourceStatus == migrate.ResourcePathEscape:
					addReason(&plan.preview.Capabilities.ExecuteReasons, "script_path_escape")
					addDiag("script_path_escape", "blocker", "checks", "所选脚本文件路径越出 resources_root 边界，已阻断")
				case sc.ResourceStatus == migrate.ResourceSymlinkEscape:
					addReason(&plan.preview.Capabilities.ExecuteReasons, "script_symlink_escape")
					addDiag("script_symlink_escape", "blocker", "checks", "所选脚本文件存在越界软链接逃逸，已阻断")
				case sc.ResourceStatus == migrate.ResourceURLForbidden:
					addReason(&plan.preview.Capabilities.ExecuteReasons, "script_url_forbidden")
					addDiag("script_url_forbidden", "blocker", "checks", "所选脚本禁止使用远程 URL 或 file:// 路径，已阻断")
				case sc.ResourceStatus == migrate.ResourceIsDirectory || sc.ResourceStatus == migrate.ResourceNonRegularFile:
					addReason(&plan.preview.Capabilities.ExecuteReasons, "script_not_regular_file")
					addDiag("script_not_regular_file", "blocker", "checks", "所选脚本路径指向目录或非常规文件，已阻断")
				case sc.ResourceStatus == migrate.ResourceMissing:
					addReason(&plan.preview.Capabilities.ExecuteReasons, "script_file_missing")
					addDiag("script_file_missing", "blocker", "checks", "所选脚本文件在 resources_root 内缺失，已阻断")
				}
			}
		}

		// Determine execution mode strictly from compiled matrix (never inferred solely from command name).
		switch {
		case plan.preview.CommandKind == CommandKindTopo:
			inferredMode = "preview_only"
			unsupportedExec = true
			plan.preview.Checks.Status = "unsupported"
			addReason(&plan.preview.Capabilities.ExecuteReasons, "topo_execution_deferred_m17")
			addDiag("topo_execution_deferred_m17", "unsupported", "checks", "topo/analyze 仅交付候选计划与能力诊断，入口/出口完整拓扑分析列入 M17")
		case hasUpload:
			inferredMode = "preview_only"
			unsupportedExec = true
			plan.preview.Checks.Status = "unsupported"
			addReason(&plan.preview.Capabilities.ExecuteReasons, "upload_api_v3_unsupported")
			addDiag("upload_api_v3_unsupported", "unsupported", "checks", "包含上行测速预留项（USPEED_*），需 API v3 且当前不支持执行")
		case checksUnsupported || hasHijack || (!gojaOn && (hasGoja || hasGeo)):
			inferredMode = "preview_only"
			unsupportedExec = true
			plan.preview.Checks.Status = "unsupported"
			if !gojaOn && hasGoja {
				addReason(&plan.preview.Capabilities.ExecuteReasons, "gojajs_execution_deferred")
				addDiag("gojajs_execution_deferred", "unsupported", "checks", "包含 gojajs 脚本项，本阶段仅支持解析与 rank 排序预览，不执行 JS 下发")
			}
			if !gojaOn && hasGeo {
				addReason(&plan.preview.Capabilities.ExecuteReasons, "geo_execution_deferred_m17")
				addDiag("geo_execution_deferred_m17", "unsupported", "checks", "包含 GEOIP_INBOUND/GEOIP_OUTBOUND 项，完整拓扑执行列入后续阶段（普通命令不会由此获得完整 IP 权限）")
			}
			if hasHijack {
				addReason(&plan.preview.Capabilities.ExecuteReasons, "hijack_execution_deferred")
				addDiag("hijack_execution_deferred", "unsupported", "checks", "TEST_HIJACK_DETECTION 劫持检测仅支持解析与预览，执行属后续阶段")
			}
			if checksUnsupported && (gojaOn || (!hasGoja && !hasGeo)) && !hasHijack {
				addReason(&plan.preview.Capabilities.ExecuteReasons, "builtin_check_unsupported_execution")
				addDiag("builtin_check_unsupported_execution", "unsupported", "checks", "包含官方预留但当前后端版本未注册或不支持执行的测试项")
			}
		case hasDownload:
			inferredMode = "speed"
		case hasLatency || hasUDP || (gojaOn && (hasGoja || hasGeo)):
			inferredMode = "ping"
		default:
			inferredMode = "undetermined"
		}
		plan.preview.Checks.Mode = inferredMode

		// Fail-Closed controlled gojajs script verification right at Resolve (zero external I/O, zero quota deduction).
		if gojaOn && !blocked && !unsupportedExec && (hasGoja || hasGeo) {
			if _, sErr := migrate.LoadTaskScripts(r.catalog, items, r.ScriptLoadPolicy()); sErr != nil {
				blocked = true
				plan.preview.Checks.Status = "blocked"
				addReason(&plan.preview.Capabilities.ExecuteReasons, sErr.Code)
				addDiag(sErr.Code, "blocker", "checks", sErr.Message)
			}
		}

		if hasUDP {
			addReason(&plan.preview.Capabilities.RenderReasons, "udp_result_display_deferred")
			addDiag("udp_result_display_deferred", "info", "checks", "已保留原生 UDP_TYPE 检测项；UDP 结果专项展示限制将在后续展示阶段完善")
		}

		// Mode authorization check against M07 principal (never widen unconfigured modes).
		if subj.Principal != nil && (inferredMode == "ping" || inferredMode == "speed") {
			if !subj.Principal.CanUseMode(inferredMode) {
				blocked = true
				code := fmt.Sprintf("actor_mode_%s_unauthorized", inferredMode)
				addReason(&plan.preview.Capabilities.ExecuteReasons, code)
				addDiag(code, "blocker", "auth", fmt.Sprintf("当前身份策略未授权执行 %s 模式任务", inferredMode))
			}
		}
	}

	// Step 5: Resolve Backends (preserve appearance order, exact dedup, NEVER drop bad backends or run a subset!).
	// Build actor's authorized usable candidates for selection/re-selection.
	candidateBackends := make([]PreviewBackend, 0, len(r.catalog.Backends))
	for _, b := range r.catalog.Backends {
		if b.ID == "" || b.ExactDuplicate || b.Disabled || b.Blocked || b.Hidden {
			continue
		}
		if b.TransportKind != migrate.TransportForwardMiaospeed || (b.APIVersion != 1 && b.APIVersion != 2) {
			continue
		}
		if subj.Principal == nil || !subj.Principal.CanAccessBackend(b.ID) {
			continue
		}
		candidateBackends = append(candidateBackends, PreviewBackend{
			Alias:      b.ID,
			Ref:        b.Ref,
			APIVersion: b.APIVersion,
		})
	}
	plan.preview.Backends.Candidates = candidateBackends

	var (
		requestedBackends []string
		backendSource     string
	)
	switch {
	case parsed.Query.HasBackend:
		requestedBackends = parsed.Query.BackendIDs
		backendSource = "query"
	case boundTemplate != nil && boundTemplate.HasBackends && len(boundTemplate.BackendIDs) > 0:
		requestedBackends = dedupePreserveOrder(boundTemplate.BackendIDs)
		backendSource = "template"
	case ownedRule != nil && len(ownedRule.Payload.SlaveIDs) > 0:
		requestedBackends = dedupePreserveOrder(ownedRule.Payload.SlaveIDs)
		backendSource = "personal_rule"
	case len(in.Selection.BackendIDs) > 0:
		requestedBackends = dedupePreserveOrder(in.Selection.BackendIDs)
		backendSource = "selection"
	}

	validateBackends := func(ids []string) ([]migrate.StaticBackend, string, string) {
		resolved := make([]migrate.StaticBackend, 0, len(ids))
		for _, id := range ids {
			if id == "" {
				return nil, "backend_id_empty", "后端 ID 不能为空"
			}
			matches := r.catalog.ExactBackendIndex[id]
			if len(matches) == 0 {
				return nil, "backend_not_found", "指定后端在静态注册表中不存在（local 不会自动映射到任何设备）"
			}
			if len(matches) > 1 {
				return nil, "backend_id_duplicate", "指定后端存在重名冲突"
			}
			b := r.catalog.Backends[matches[0]]
			if b.Disabled {
				return nil, "backend_disabled", "指定后端已被管理员禁用，不降级或跳过"
			}
			if b.Blocked || b.TransportKind != migrate.TransportForwardMiaospeed || (b.APIVersion != 1 && b.APIVersion != 2) {
				return nil, "backend_blocked", "指定后端协议不受支持或存在阻断项，不降级或改投"
			}
			if subj.Principal == nil || !subj.Principal.CanAccessBackend(b.ID) {
				return nil, "backend_unauthorized", "当前身份无权访问所选后端，不降级或提交子集"
			}
			resolved = append(resolved, b)
		}
		return resolved, "", ""
	}

	var selectedBackends []migrate.StaticBackend
	if len(requestedBackends) == 0 {
		plan.preview.Backends.Status = "needs_backend"
		plan.preview.Backends.Source = "none"
		markMissing(MissingBackend)
		addDiag("backend_selection_required", "info", "backend", "尚未指定后端，请从已授权候选后端中选择（未选后端前不假定首台参数）")
	} else {
		validList, badCode, badMsg := validateBackends(requestedBackends)
		if badCode != "" {
			// If template/personal_rule had a mismatched backend AND caller supplied Selection.BackendIDs, allow Selection to replace the missing backend!
			if (backendSource == "template" || backendSource == "personal_rule") && len(in.Selection.BackendIDs) > 0 {
				selIDs := dedupePreserveOrder(in.Selection.BackendIDs)
				selValid, selErrCode, selErrMsg := validateBackends(selIDs)
				if selErrCode != "" {
					blocked = true
					plan.preview.Backends.Status = "blocked"
					plan.preview.Backends.Source = "selection"
					addReason(&plan.preview.Capabilities.ExecuteReasons, selErrCode)
					addDiag(selErrCode, "blocker", "backend", selErrMsg)
				} else {
					selectedBackends = selValid
					plan.preview.Backends.Status = "resolved"
					plan.preview.Backends.Source = "selection"
				}
			} else if backendSource == "template" || backendSource == "personal_rule" {
				// Spec §3.2: mismatched backend in template/rule returns `needs_backend`, keeping valid candidates for re-selection, NEVER running a subset!
				plan.preview.Backends.Status = "needs_backend"
				plan.preview.Backends.Source = backendSource
				markMissing(MissingBackend)
				mismatchCode := "template_backend_mismatch_needs_selection"
				if backendSource == "personal_rule" {
					mismatchCode = "rule_backend_mismatch_needs_selection"
				}
				addDiag(mismatchCode, "warning", "backend", badMsg+"；已返回 needs_backend 供重选，不擅自提交子集")
			} else {
				// Explicit query or selection pointing to missing/disabled/blocked/unauthorized backend -> BLOCKED!
				blocked = true
				plan.preview.Backends.Status = "blocked"
				plan.preview.Backends.Source = backendSource
				addReason(&plan.preview.Capabilities.ExecuteReasons, badCode)
				addDiag(badCode, "blocker", "backend", badMsg)
			}
		} else {
			selectedBackends = validList
			plan.preview.Backends.Status = "resolved"
			plan.preview.Backends.Source = backendSource
		}
	}
	plan.private.selectedBackends = selectedBackends

	// Step 6: Resolve Sort (with internal topo sort precedence & metric compatibility check).
	// Global runtime.sort is NEVER auto-confirmed (Spec §5.1); only recorded as an informational hint.
	var globalSortHint string
	if r.catalog.GlobalRuntime != nil && r.catalog.GlobalRuntime.Sort != nil {
		if sp, ok := ParseSort(*r.catalog.GlobalRuntime.Sort); ok {
			globalSortHint = string(sp.Mode)
		}
	}
	if len(resolvedChecks) > 0 {
		plan.preview.Sort.CompatibleOptions = CompatibleSortsForChecks(resolvedChecks)
	}
	plan.preview.Sort.GlobalHint = globalSortHint

	if plan.preview.CommandKind == CommandKindTopo {
		plan.preview.Sort.Status = "resolved"
		plan.preview.Sort.Effective = string(SortTopoInternal)
		plan.preview.Sort.Source = "topo_internal"
		plan.preview.Sort.Compatible = true
		plan.private.resolvedSort = SortTopoInternal
		if parsed.Query.HasSort || (boundTemplate != nil && boundTemplate.Runtime != nil && boundTemplate.Runtime.Sort != nil) {
			addDiag("sort_overridden_by_topo_internal", "info", "sort", "topo/analyze 使用内部拓扑排序优先，已覆盖普通排序参数")
		}
	} else {
		var (
			chosenSort SortMode
			sortSource string
			sortValid  bool
			sortBadRaw bool
		)
		trySortStr := func(p *string, src string) {
			if sortValid || sortBadRaw || p == nil || strings.TrimSpace(*p) == "" {
				return
			}
			if sp, ok := ParseSort(*p); ok {
				chosenSort = sp.Mode
				sortSource = src
				sortValid = true
			} else {
				sortBadRaw = true
				sortSource = src
			}
		}

		if parsed.Query.HasSort {
			chosenSort = parsed.Query.Sort
			sortSource = "query"
			sortValid = true
		} else {
			if boundTemplate != nil && boundTemplate.Runtime != nil {
				trySortStr(boundTemplate.Runtime.Sort, "template")
			}
			if ownedRule != nil && ownedRule.Payload.Runtime != nil {
				trySortStr(ownedRule.Payload.Runtime.Sort, "personal_rule")
			}
			if !sortValid && strings.TrimSpace(in.Selection.Sort) != "" {
				s := in.Selection.Sort
				sortBadRaw = false
				trySortStr(&s, "selection")
			}
		}

		if sortBadRaw {
			if sortSource == "selection" {
				blocked = true
				plan.preview.Sort.Status = "needs_sort"
				addReason(&plan.preview.Capabilities.ExecuteReasons, "selection_sort_unknown")
				addDiag("selection_sort_unknown", "blocker", "sort", "交互选择的排序参数未识别")
			} else {
				plan.preview.Sort.Status = "needs_sort"
				markMissing(MissingSort)
				addDiag("rule_sort_unrecognized_needs_selection", "warning", "sort", "规则中配置的排序别名未识别，请重新选择有效排序")
			}
		} else if !sortValid {
			plan.preview.Sort.Status = "needs_sort"
			plan.preview.Sort.Source = "none"
			markMissing(MissingSort)
			addDiag("sort_selection_required", "info", "sort", "尚未确定排序方式（全局 runtime.sort 不会自动确认为交互排序）")
		} else if len(resolvedChecks) > 0 && !SortCompatibleWithChecks(chosenSort, resolvedChecks) {
			// If user supplied Selection.Sort to resolve a prior needs_sort caused by metric incompatibility, evaluate it now.
			if strings.TrimSpace(in.Selection.Sort) != "" && sortSource != "selection" {
				if selSpec, ok := ParseSort(in.Selection.Sort); !ok {
					blocked = true
					plan.preview.Sort.Status = "needs_sort"
					addReason(&plan.preview.Capabilities.ExecuteReasons, "selection_sort_unknown")
					addDiag("selection_sort_unknown", "blocker", "sort", "交互选择的排序参数未识别")
				} else if SortCompatibleWithChecks(selSpec.Mode, resolvedChecks) {
					plan.preview.Sort.Status = "resolved"
					plan.preview.Sort.Effective = string(selSpec.Mode)
					plan.preview.Sort.Source = "selection"
					plan.preview.Sort.Compatible = true
					plan.private.resolvedSort = selSpec.Mode
				} else {
					plan.preview.Sort.Status = "needs_sort"
					plan.preview.Sort.Effective = string(selSpec.Mode)
					plan.preview.Sort.Source = "selection"
					plan.preview.Sort.Compatible = false
					markMissing(MissingSort)
					addDiag("sort_metric_missing_in_checks", "warning", "sort", "所选排序依赖的检测指标不在当前检测项中；不会凭空增加测速项，请重新选择排序")
				}
			} else {
				// Spec §3.2: missing metric MUST NOT auto-add checks; require re-selection of sort!
				plan.preview.Sort.Status = "needs_sort"
				plan.preview.Sort.Effective = string(chosenSort)
				plan.preview.Sort.Source = sortSource
				plan.preview.Sort.Compatible = false
				markMissing(MissingSort)
				addDiag("sort_metric_missing_in_checks", "warning", "sort", "所选排序依赖的检测指标不在当前检测项中；不会凭空增加测速项，请重新选择排序")
			}
		} else {
			plan.preview.Sort.Status = "resolved"
			plan.preview.Sort.Effective = string(chosenSort)
			plan.preview.Sort.Source = sortSource
			plan.preview.Sort.Compatible = true
			plan.private.resolvedSort = chosenSort
		}
	}

	// Step 7: Resolve Filters per-field independently (positional > query > template > personal_rule) and compile RE2.
	var (
		incVal, incSrc string
		hasInc         bool
		excVal, excSrc string
		hasExc         bool
	)
	switch {
	case hasPosInclude:
		hasInc, incVal, incSrc = true, posInclude, "positional"
	case parsed.Query.HasInclude:
		hasInc, incVal, incSrc = true, parsed.Query.Include, "query"
	case boundTemplate != nil && boundTemplate.Runtime != nil && boundTemplate.Runtime.IncludeFilter != nil && *boundTemplate.Runtime.IncludeFilter != "":
		hasInc, incVal, incSrc = true, *boundTemplate.Runtime.IncludeFilter, "template"
	case ownedRule != nil && ownedRule.Payload.Runtime != nil && ownedRule.Payload.Runtime.IncludeFilter != nil && *ownedRule.Payload.Runtime.IncludeFilter != "":
		hasInc, incVal, incSrc = true, *ownedRule.Payload.Runtime.IncludeFilter, "personal_rule"
	}

	switch {
	case hasPosExclude:
		hasExc, excVal, excSrc = true, posExclude, "positional"
	case parsed.Query.HasExclude:
		hasExc, excVal, excSrc = true, parsed.Query.Exclude, "query"
	case boundTemplate != nil && boundTemplate.Runtime != nil && boundTemplate.Runtime.ExcludeFilter != nil && *boundTemplate.Runtime.ExcludeFilter != "":
		hasExc, excVal, excSrc = true, *boundTemplate.Runtime.ExcludeFilter, "template"
	case ownedRule != nil && ownedRule.Payload.Runtime != nil && ownedRule.Payload.Runtime.ExcludeFilter != nil && *ownedRule.Payload.Runtime.ExcludeFilter != "":
		hasExc, excVal, excSrc = true, *ownedRule.Payload.Runtime.ExcludeFilter, "personal_rule"
	}

	plan.preview.Filters.IncludeConfigured = hasInc
	plan.preview.Filters.IncludeSource = incSrc
	plan.preview.Filters.IncludeValid = true
	if hasInc {
		plan.private.includePattern = incVal
		re, err := regexp.Compile(incVal)
		if err != nil {
			plan.preview.Filters.IncludeValid = false
			blocked = true
			addReason(&plan.preview.Capabilities.ExecuteReasons, "filter_include_regex_invalid_re2")
			addDiag("filter_include_regex_invalid_re2", "blocker", "filter", "include 过滤器不是合法的 Go RE2 正则表达式（不支持反向引用/前后查找），拒绝退化为纯文本或静默清空")
		} else {
			plan.private.includeRegex = re
		}
	}

	plan.preview.Filters.ExcludeConfigured = hasExc
	plan.preview.Filters.ExcludeSource = excSrc
	plan.preview.Filters.ExcludeValid = true
	if hasExc {
		plan.private.excludePattern = excVal
		re, err := regexp.Compile(excVal)
		if err != nil {
			plan.preview.Filters.ExcludeValid = false
			blocked = true
			addReason(&plan.preview.Capabilities.ExecuteReasons, "filter_exclude_regex_invalid_re2")
			addDiag("filter_exclude_regex_invalid_re2", "blocker", "filter", "exclude 过滤器不是合法的 Go RE2 正则表达式（不支持反向引用/前后查找），拒绝退化为纯文本或静默清空")
		} else {
			plan.private.excludeRegex = re
		}
	}

	// Step 8: Resolve Runtime Parameters (`duration`, `threads`, `output`, `realtime`, `nocvt`, `dns_inject`)
	// and per-backend views + upper-bound policy constraint checks (NEVER silently truncate!).
	if parsed.Query.DurationIgnoredOutOfRange {
		addDiag("query_duration_out_of_legacy_range_ignored", "warning", "runtime",
			fmt.Sprintf("查询参数 duration/d=%d 超出旧语法 1–60 整数范围，已按原规则忽略并回退至下级生效来源", parsed.Query.DurationIgnoredValue))
	}

	// Compute tightest upper bounds across protocol, principal policy, and applicable legacy_limits.
	maxDurationCap, durConstraints := computeDurationCap(subj.IsAdmin, subj.Principal, boundTemplate, ownedRule, r.catalog.GlobalRuntime)
	maxThreadsCap, thrConstraints := computeThreadsCap(subj.IsAdmin, subj.Principal, boundTemplate, ownedRule, r.catalog.GlobalRuntime)

	// Base (pre-backend) duration & threads provenance: query > template > personal_rule.
	var (
		baseDur    *int64
		baseDurSrc string
		baseThr    *int64
		baseThrSrc string
	)
	if parsed.Query.HasDuration {
		v := parsed.Query.Duration
		baseDur, baseDurSrc = &v, "query"
	} else if boundTemplate != nil && boundTemplate.Runtime != nil && boundTemplate.Runtime.Duration != nil {
		v := *boundTemplate.Runtime.Duration
		baseDur, baseDurSrc = &v, "template"
	} else if ownedRule != nil && ownedRule.Payload.Runtime != nil && ownedRule.Payload.Runtime.Duration != nil {
		v := *ownedRule.Payload.Runtime.Duration
		baseDur, baseDurSrc = &v, "personal_rule"
	}

	if parsed.Query.HasThreads {
		v := parsed.Query.Threads
		baseThr, baseThrSrc = &v, "query"
	} else if boundTemplate != nil && boundTemplate.Runtime != nil && boundTemplate.Runtime.SpeedThreads != nil {
		v := *boundTemplate.Runtime.SpeedThreads
		baseThr, baseThrSrc = &v, "template"
	} else if ownedRule != nil && ownedRule.Payload.Runtime != nil && ownedRule.Payload.Runtime.SpeedThreads != nil {
		v := *ownedRule.Payload.Runtime.SpeedThreads
		baseThr, baseThrSrc = &v, "personal_rule"
	}

	// Pure latency plans (and topo plans without download checks) MUST NOT carry download duration/threads.
	latencyOnly := inferredMode == "ping" || plan.preview.CommandKind == CommandKindTopo
	if latencyOnly {
		plan.preview.Parameters.Duration = IntParamView{
			Requested:  baseDur,
			Source:     "not_applicable",
			Applicable: false,
			Diagnostic: "not_applicable_for_latency_only",
		}
		plan.preview.Parameters.Threads = IntParamView{
			Requested:  baseThr,
			Source:     "not_applicable",
			Applicable: false,
			Diagnostic: "not_applicable_for_latency_only",
		}
		if baseDur != nil || baseThr != nil {
			addDiag("download_params_suppressed_for_latency_only", "info", "runtime", "纯延迟计划不向后端下发下载时长与线程参数")
		}
	} else {
		// Validate explicit requested duration/threads against tightest upper bound (NEVER silently truncate!).
		if baseDur != nil && (*baseDur <= 0 || *baseDur > maxDurationCap) {
			blocked = true
			addReason(&plan.preview.Capabilities.ExecuteReasons, "duration_exceeds_policy_limit")
			addDiag("duration_exceeds_policy_limit", "blocker", "runtime",
				fmt.Sprintf("请求测速时长 %ds 超出允许上限（1–%ds），拒绝静默截断", *baseDur, maxDurationCap))
		}
		if baseThr != nil && (*baseThr <= 0 || *baseThr > maxThreadsCap) {
			blocked = true
			addReason(&plan.preview.Capabilities.ExecuteReasons, "threads_exceeds_policy_limit")
			addDiag("threads_exceeds_policy_limit", "blocker", "runtime",
				fmt.Sprintf("请求测速线程 %d 超出允许上限（1–%d），拒绝静默截断", *baseThr, maxThreadsCap))
		}

		// Populate top-level summary view (never assuming first backend when backend is unselected!).
		if len(selectedBackends) == 0 {
			if baseDur != nil {
				plan.preview.Parameters.Duration = IntParamView{
					Requested:   baseDur,
					Effective:   baseDur,
					Source:      baseDurSrc,
					Applicable:  true,
					Constraints: durConstraints,
				}
			} else {
				plan.preview.Parameters.Duration = IntParamView{
					Source:      "undetermined_until_backend_selected",
					Applicable:  true,
					Constraints: durConstraints,
					Diagnostic:  "backend_not_selected_no_assumed_default",
				}
			}
			if baseThr != nil {
				plan.preview.Parameters.Threads = IntParamView{
					Requested:   baseThr,
					Effective:   baseThr,
					Source:      baseThrSrc,
					Applicable:  true,
					Constraints: thrConstraints,
				}
			} else {
				plan.preview.Parameters.Threads = IntParamView{
					Source:      "undetermined_until_backend_selected",
					Applicable:  true,
					Constraints: thrConstraints,
					Diagnostic:  "backend_not_selected_no_assumed_default",
				}
			}
		}
	}

	// Build per-backend PreviewBackend entries with per-backend parameter resolution (Spec §5.1).
	rtBackends, _, _, _ := r.runtimeBindings()
	previewSelected := make([]PreviewBackend, 0, len(selectedBackends))
	var (
		allDurSame  = true
		firstDur    *int64
		firstDurSrc string
		allThrSame  = true
		firstThr    *int64
		firstThrSrc string
	)
	for i, b := range selectedBackends {
		cfgDNSCount := b.DNSCount
		hasFixedDL := b.HasFixedDownloadURL
		if rtBackends != nil {
			if br, ok := rtBackends.Backend(b.ID); ok {
				if br.Spec.HasFixedDownloadURL && strings.TrimSpace(br.Spec.DownloadURL) != "" {
					hasFixedDL = true
				}
				if b.Option == nil || b.Option.DNSServers == nil {
					if br.Spec.HasExplicitDNS || br.Spec.DNSServers != nil {
						cfgDNSCount = len(cleanDNSList(br.Spec.DNSServers))
					}
				}
			}
		}
		pb := PreviewBackend{
			Alias:              b.ID,
			Ref:                b.Ref,
			APIVersion:         b.APIVersion,
			Mode:               inferredMode,
			Hidden:             b.Hidden,
			ConfiguredDNSCount: cfgDNSCount,
			DNSCount:           cfgDNSCount,
		}
		if !latencyOnly {
			// Per-backend cap may tighten further if backend option specifies legacy_limits.
			bMaxDurCap, bDurConstraints := tightenDurationCap(maxDurationCap, durConstraints, subj.IsAdmin, b.Option, "backend_option")
			bMaxThrCap, bThrConstraints := tightenThreadsCap(maxThreadsCap, thrConstraints, subj.IsAdmin, b.Option, "backend_option")

			// Duration: query > template > personal_rule > backend.option > global_runtime > service_default
			var effDur int64
			var effDurSrc string
			switch {
			case baseDur != nil:
				effDur, effDurSrc = *baseDur, baseDurSrc
			case b.Option != nil && b.Option.Duration != nil:
				effDur, effDurSrc = *b.Option.Duration, "backend_option"
			case r.catalog.GlobalRuntime != nil && r.catalog.GlobalRuntime.Duration != nil:
				effDur, effDurSrc = *r.catalog.GlobalRuntime.Duration, "global_runtime"
			default:
				effDur, effDurSrc = DefaultServiceDurationS, "service_default"
			}
			dCopy := effDur
			pb.Duration = &IntParamView{
				Requested:   &dCopy,
				Effective:   &dCopy,
				Source:      effDurSrc,
				Applicable:  true,
				Constraints: bDurConstraints,
			}
			if effDur <= 0 || effDur > bMaxDurCap {
				blocked = true
				pb.Duration.Diagnostic = "duration_exceeds_policy_limit"
				addReason(&plan.preview.Capabilities.ExecuteReasons, "duration_exceeds_policy_limit")
				addDiag("duration_exceeds_policy_limit", "blocker", "runtime",
					fmt.Sprintf("后端 %s 解析得到的测速时长 %ds 超出允许上限（1–%ds），拒绝静默截断", b.Ref, effDur, bMaxDurCap))
			}

			// Threads: query > template > personal_rule > backend.option > global_runtime > service_default
			var effThr int64
			var effThrSrc string
			switch {
			case baseThr != nil:
				effThr, effThrSrc = *baseThr, baseThrSrc
			case b.Option != nil && b.Option.SpeedThreads != nil:
				effThr, effThrSrc = *b.Option.SpeedThreads, "backend_option"
			case r.catalog.GlobalRuntime != nil && r.catalog.GlobalRuntime.SpeedThreads != nil:
				effThr, effThrSrc = *r.catalog.GlobalRuntime.SpeedThreads, "global_runtime"
			default:
				effThr, effThrSrc = DefaultServiceThreads, "service_default"
			}
			tCopy := effThr
			pb.Threads = &IntParamView{
				Requested:   &tCopy,
				Effective:   &tCopy,
				Source:      effThrSrc,
				Applicable:  true,
				Constraints: bThrConstraints,
			}
			if effThr <= 0 || effThr > bMaxThrCap {
				blocked = true
				pb.Threads.Diagnostic = "threads_exceeds_policy_limit"
				addReason(&plan.preview.Capabilities.ExecuteReasons, "threads_exceeds_policy_limit")
				addDiag("threads_exceeds_policy_limit", "blocker", "runtime",
					fmt.Sprintf("后端 %s 解析得到的线程数 %d 超出允许上限（1–%d），拒绝静默截断", b.Ref, effThr, bMaxThrCap))
			}

			// Download target category summary (never echoing raw URLs; Spec §5.1).
			if hasFixedDL {
				pb.DownloadTargetKind = "backend_fixed_url"
			} else {
				var tplRT, ruleRT *store.PrivateRuleRuntime
				if boundTemplate != nil {
					tplRT = boundTemplate.Runtime
				}
				if ownedRule != nil {
					ruleRT = ownedRule.Payload.Runtime
				}
				switch {
				case classifyRuntimeDownloadTarget(tplRT) != "":
					pb.DownloadTargetKind = classifyRuntimeDownloadTarget(tplRT)
				case classifyRuntimeDownloadTarget(ruleRT) != "":
					pb.DownloadTargetKind = classifyRuntimeDownloadTarget(ruleRT)
				case b.UsesDynamicAll || classifyRuntimeDownloadTarget(b.Option) == "dynamic_all":
					pb.DownloadTargetKind = "dynamic_all"
				case classifyRuntimeDownloadTarget(b.Option) != "":
					pb.DownloadTargetKind = classifyRuntimeDownloadTarget(b.Option)
				case r.catalog.GlobalUsesDynamicAll || classifyRuntimeDownloadTarget(r.catalog.GlobalRuntime) == "dynamic_all":
					pb.DownloadTargetKind = "dynamic_all"
				case r.catalog.GlobalSpeedFileCount > 0 || classifyRuntimeDownloadTarget(r.catalog.GlobalRuntime) == "speed_files_pool":
					pb.DownloadTargetKind = "speed_files_pool"
				case classifyRuntimeDownloadTarget(r.catalog.GlobalRuntime) != "":
					pb.DownloadTargetKind = classifyRuntimeDownloadTarget(r.catalog.GlobalRuntime)
				default:
					pb.DownloadTargetKind = "service_default"
				}
				if pb.DownloadTargetKind == "dynamic_all" && b.APIVersion == 2 {
					blocked = true
					addReason(&plan.preview.Capabilities.ExecuteReasons, "download_dynamic_all_disallowed_api_v2")
					addDiag("download_dynamic_all_disallowed_api_v2", "blocker", "runtime", "API v2 后端禁止使用 DYNAMIC:ALL 下载目标")
				}
			}

			if i == 0 {
				firstDur, firstDurSrc = &dCopy, effDurSrc
				firstThr, firstThrSrc = &tCopy, effThrSrc
			} else {
				if *firstDur != dCopy || firstDurSrc != effDurSrc {
					allDurSame = false
				}
				if *firstThr != tCopy || firstThrSrc != effThrSrc {
					allThrSame = false
				}
			}
		} else {
			pb.DownloadTargetKind = "not_applicable"
		}
		previewSelected = append(previewSelected, pb)
	}
	plan.preview.Backends.Selected = previewSelected

	if !latencyOnly && len(selectedBackends) > 0 {
		if allDurSame {
			plan.preview.Parameters.Duration = IntParamView{
				Requested:   firstDur,
				Effective:   firstDur,
				Source:      firstDurSrc,
				Applicable:  true,
				Constraints: durConstraints,
			}
		} else {
			plan.preview.Parameters.Duration = IntParamView{
				Source:      "per_backend",
				Applicable:  true,
				Constraints: durConstraints,
				Diagnostic:  "see_per_backend_selected_views",
			}
		}
		if allThrSame {
			plan.preview.Parameters.Threads = IntParamView{
				Requested:   firstThr,
				Effective:   firstThr,
				Source:      firstThrSrc,
				Applicable:  true,
				Constraints: thrConstraints,
			}
		} else {
			plan.preview.Parameters.Threads = IntParamView{
				Source:      "per_backend",
				Applicable:  true,
				Constraints: thrConstraints,
				Diagnostic:  "see_per_backend_selected_views",
			}
		}
	}

	// Output / Realtime / NoCvt / DNSInject preferences (query > template > personal_rule > global > default).
	// R02: Validate `output` against the exact recognized enum allowlist BEFORE projecting into PlanPreview,
	// so arbitrary/malformed config values (including URLs or markers) are NEVER echoed even in lowercased form.
	effOut, outSrc := resolveStringPref(parsed.Query.HasOutput, parsed.Query.Output,
		optStrPtr(boundTemplate, func(rt *store.PrivateRuleRuntime) *string { return rt.Output }),
		optRuleStrPtr(ownedRule, func(rt *store.PrivateRuleRuntime) *string { return rt.Output }),
		optCatalogStrPtr(r.catalog.GlobalRuntime, func(rt *store.PrivateRuleRuntime) *string { return rt.Output }),
		"image")
	effOut = strings.ToLower(strings.TrimSpace(effOut))
	switch effOut {
	case "video":
		unsupportedExec = true
		plan.preview.Parameters.Output = StringParamView{
			Requested:  "video",
			Effective:  "video",
			Source:     outSrc,
			Applicable: true,
			Diagnostic: "output_video_unsupported",
		}
		plan.preview.Capabilities.Renderable = false
		addReason(&plan.preview.Capabilities.ExecuteReasons, "output_video_unsupported")
		addReason(&plan.preview.Capabilities.RenderReasons, "output_video_unsupported")
		addDiag("output_video_unsupported", "unsupported", "runtime", "不支持 video 视频输出，不会假装成功或静默降级")
	case "json":
		plan.preview.Parameters.Output = StringParamView{
			Requested:  "json",
			Effective:  "json",
			Source:     outSrc,
			Applicable: true,
		}
		plan.preview.Capabilities.Renderable = len(plan.preview.Capabilities.RenderReasons) == 0
	case "image":
		plan.preview.Parameters.Output = StringParamView{
			Requested:  "image",
			Effective:  "image",
			Source:     outSrc,
			Applicable: true,
		}
		plan.preview.Capabilities.Renderable = len(plan.preview.Capabilities.RenderReasons) == 0
		addDiag("output_image_basic", "info", "runtime", "已启用基础延迟/下载结果 PNG 出图；若缺少本地有效中文字体或渲染受限将自动降级为安全文字")
	default:
		unsupportedExec = true
		plan.preview.Parameters.Output = StringParamView{
			Requested:  "unsupported_value",
			Effective:  "",
			Source:     outSrc,
			Applicable: true,
			Diagnostic: "output_format_unsupported",
		}
		plan.preview.Capabilities.Renderable = false
		addReason(&plan.preview.Capabilities.ExecuteReasons, "output_format_unsupported")
		addReason(&plan.preview.Capabilities.RenderReasons, "output_format_unsupported")
		addDiag("output_format_unsupported", "unsupported", "runtime", "配置或模板中的输出格式未受支持，原始值已脱敏且不会静默降级为 image")
	}

	effRT, rtSrc := resolveBoolPref(parsed.Query.HasRealtime, parsed.Query.Realtime,
		optBoolPtr(boundTemplate, func(rt *store.PrivateRuleRuntime) *bool { return rt.Realtime }),
		optRuleBoolPtr(ownedRule, func(rt *store.PrivateRuleRuntime) *bool { return rt.Realtime }),
		optCatalogBoolPtr(r.catalog.GlobalRuntime, func(rt *store.PrivateRuleRuntime) *bool { return rt.Realtime }),
		false)
	plan.preview.Parameters.Realtime = BoolParamView{
		Requested:  &effRT,
		Effective:  &effRT,
		Source:     rtSrc,
		Applicable: true,
	}
	if effRT {
		plan.preview.Parameters.Realtime.Diagnostic = "realtime_render_deferred"
		plan.preview.Capabilities.Renderable = false
		addReason(&plan.preview.Capabilities.RenderReasons, "realtime_render_deferred")
		addDiag("realtime_render_deferred", "info", "runtime", "已保留 realtime 渲染偏好；实时渲染属后续阶段")
	}

	effNoCvt, noCvtSrc := resolveBoolPref(parsed.Query.HasNoCvt, parsed.Query.NoCvt,
		optBoolPtr(boundTemplate, func(rt *store.PrivateRuleRuntime) *bool { return rt.DisableSubCvt }),
		optRuleBoolPtr(ownedRule, func(rt *store.PrivateRuleRuntime) *bool { return rt.DisableSubCvt }),
		optCatalogBoolPtr(r.catalog.GlobalRuntime, func(rt *store.PrivateRuleRuntime) *bool { return rt.DisableSubCvt }),
		false)
	plan.preview.Parameters.DisableSubCvt = BoolParamView{
		Requested:  &effNoCvt,
		Effective:  &effNoCvt,
		Source:     noCvtSrc,
		Applicable: true,
	}
	if effNoCvt {
		plan.preview.Parameters.DisableSubCvt.Diagnostic = "conversion_skipped_by_nocvt"
		addDiag("conversion_skipped_by_nocvt", "info", "source", "已启用 nocvt/disableSubCvt，将在 M10 跳过可选订阅转换")
	} else if parsed.Query.HasNoCvt && !parsed.Query.NoCvt {
		plan.preview.Parameters.DisableSubCvt.Diagnostic = "nocvt_false_respects_policy"
		addDiag("nocvt_false_respects_policy", "info", "source", "nocvt=false 不得启用未经管理员批准的转换服务，也不能绕过强制安全策略")
	}

	effDNSInj, dnsInjSrc := resolveBoolPref(false, false,
		optBoolPtr(boundTemplate, func(rt *store.PrivateRuleRuntime) *bool { return rt.EnableDNSInject }),
		optRuleBoolPtr(ownedRule, func(rt *store.PrivateRuleRuntime) *bool { return rt.EnableDNSInject }),
		optCatalogBoolPtr(r.catalog.GlobalRuntime, func(rt *store.PrivateRuleRuntime) *bool { return rt.EnableDNSInject }),
		false)
	plan.preview.Parameters.DNSInject = BoolParamView{
		Requested:  &effDNSInj,
		Effective:  &effDNSInj,
		Source:     dnsInjSrc,
		Applicable: true,
	}

	// Step 9: Live M07 Full-IP Diagnostic (NEVER grants full IP on ordinary commands or via script aliases!).
	if plan.preview.CommandKind == CommandKindTopo {
		fDec := r.tgAuth.DecideFullIP(ctx, access.FullIPRequest{
			Actor:      in.Actor,
			RawCommand: parsed.RawCommand,
		}, in.Now)
		plan.preview.FullIP = PreviewFullIP{
			Evaluated:  true,
			Eligible:   fDec.Allowed,
			ReasonCode: fDec.ReasonCode,
		}
	} else {
		plan.preview.FullIP = PreviewFullIP{
			Evaluated:  true,
			Eligible:   false,
			ReasonCode: "ordinary_command_never_gets_full_ip",
		}
	}

	// Step 10: Finalize deterministic MissingItems, Quota (nil/unknown before Prepare!), Status & Capabilities.
	orderedMissing := make([]string, 0, 4)
	for _, key := range []string{MissingSource, MissingBackend, MissingChecks, MissingSort} {
		if missingSet[key] {
			orderedMissing = append(orderedMissing, key)
		}
	}
	plan.preview.MissingItems = orderedMissing

	// Spec §2: before M10 Prepare obtains the subscription snapshot, node count and quota cost MUST be unknown (nil), NEVER 0!
	plan.preview.Quota = PreviewQuota{
		Status:    "unknown_before_prepare",
		NodeCount: nil,
		NodeUnits: nil,
		WorkUnits: nil,
		Conditions: []string{
			"node_count_unknown_before_prepare",
			"cost_computed_per_backend_unit_after_filter",
			"live_auth_recheck_required_before_prepare_and_admit",
		},
	}

	switch {
	case blocked:
		plan.preview.Status = StatusBlocked
		plan.preview.Capabilities.Executable = false
	case plan.preview.Source.Status == "unsupported":
		plan.preview.Status = StatusUnsupported
		plan.preview.Capabilities.Executable = false
	case len(orderedMissing) > 0:
		plan.preview.Status = StatusNeedsSelection
		plan.preview.Capabilities.Executable = false
		for _, m := range orderedMissing {
			addReason(&plan.preview.Capabilities.ExecuteReasons, m)
		}
	case unsupportedExec:
		plan.preview.Status = StatusUnsupported
		plan.preview.Capabilities.Executable = false
	default:
		plan.preview.Status = StatusCandidateReady
		plan.preview.Capabilities.Executable = true
	}

	return plan
}

func findReplyCandidate(candidates []ReplyAttachment, id string) (*ReplyAttachment, bool) {
	if id == "" {
		return nil, false
	}
	var matched *ReplyAttachment
	for i := range candidates {
		if candidates[i].ID == id {
			if matched != nil {
				return nil, true
			}
			c := candidates[i]
			matched = &c
		}
	}
	return matched, false
}

func validateHTTPSURLSyntax(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	return strings.TrimSpace(u.Hostname()) != ""
}

func applyReplyAttachmentSource(
	chosen *ReplyAttachment,
	plan *ResolvedPlan,
	blocked *bool,
	unsupportedExec *bool,
	markMissing func(string),
	addDiag func(code, severity, scope, msg string),
	addReason func(dst *[]string, code string),
) {
	plan.private.replyAttachment = chosen
	plan.preview.Source.ReplyRef = chosen.ID
	switch {
	case chosen.HasAgeArmor:
		plan.preview.Source.Category = "age_encrypted"
		plan.preview.Source.Status = "unsupported"
		*unsupportedExec = true
		addReason(&plan.preview.Capabilities.ExecuteReasons, "source_age_encrypted_unsupported")
		addDiag("source_age_encrypted_unsupported", "unsupported", "source", "已识别 age 加密订阅内容，当前阶段不支持解密且禁止转发给外部转换器")
	case chosen.HasPlainHTTP:
		plan.preview.Source.Category = "plaintext_http_url"
		plan.preview.Source.Status = "unsupported"
		*unsupportedExec = true
		addReason(&plan.preview.Capabilities.ExecuteReasons, "source_plaintext_http_unsupported")
		addDiag("source_plaintext_http_unsupported", "unsupported", "source", "已识别明文 HTTP 来源，当前安全策略不支持读取且禁止猜测转换")
	case chosen.HasDirectURI:
		plan.preview.Source.Category = "direct_proxy_uri"
		plan.preview.Source.Status = "unsupported"
		*unsupportedExec = true
		addReason(&plan.preview.Capabilities.ExecuteReasons, "source_direct_uri_unsupported")
		addDiag("source_direct_uri_unsupported", "unsupported", "source", "已识别直连协议 URI，当前阶段不支持直接解析或发往第三方猜测转换")
	case chosen.Kind == "text_url" && chosen.URLCount > 1:
		plan.preview.Source.Category = "ambiguous"
		plan.preview.Source.Status = "needs_source"
		markMissing(MissingSource)
		addDiag("reply_multiple_urls_ambiguous", "warning", "source", "回复文本包含多个 URL，无法自动猜测唯一订阅来源")
	case chosen.Kind == "document":
		plan.preview.Source.Category = "reply_document"
		plan.preview.Source.Resolved = true
		plan.preview.Source.Status = "resolved"
		plan.private.sourceCategory = "reply_document"
	case chosen.Kind == "text_url" && chosen.URLCount == 1:
		raw := strings.TrimSpace(chosen.RawURL)
		if strings.HasPrefix(strings.ToLower(raw), "https://") {
			if !validateHTTPSURLSyntax(raw) {
				*blocked = true
				plan.preview.Source.Category = "reply_https_url"
				plan.preview.Source.Status = "blocked"
				addReason(&plan.preview.Capabilities.ExecuteReasons, "source_https_url_invalid")
				addDiag("source_https_url_invalid", "blocker", "source", "回复文本中的 HTTPS 链接缺少有效主机名")
				return
			}
			plan.preview.Source.Category = "reply_https_url"
			plan.preview.Source.Resolved = true
			plan.preview.Source.Status = "resolved"
			plan.private.sourceCategory = "reply_https_url"
			plan.private.sourceURL = raw
		} else {
			plan.preview.Source.Category = "plaintext_http_url"
			plan.preview.Source.Status = "unsupported"
			*unsupportedExec = true
			addReason(&plan.preview.Capabilities.ExecuteReasons, "source_plaintext_http_unsupported")
			addDiag("source_plaintext_http_unsupported", "unsupported", "source", "回复文本中的链接不是受控 HTTPS 地址")
		}
	default:
		plan.preview.Source.Category = "none"
		plan.preview.Source.Status = "needs_source"
		markMissing(MissingSource)
		addDiag("reply_candidate_unusable", "warning", "source", "回复消息不含可用的文档或唯一 HTTPS 订阅链接")
	}
}

func applyOwnedRuleSource(
	rule *store.OwnedPrivateRule,
	plan *ResolvedPlan,
	ownedRule **store.OwnedPrivateRule,
	blocked *bool,
	unsupportedExec *bool,
	addDiag func(code, severity, scope, msg string),
	addReason func(dst *[]string, code string),
) {
	*ownedRule = rule
	plan.private.privateRule = rule
	plan.private.sourceCategory = "private_rule"
	plan.private.sourceURL = rule.Payload.URL

	ruleURLLower := strings.ToLower(strings.TrimSpace(rule.Payload.URL))
	if strings.HasPrefix(ruleURLLower, "http://") {
		*unsupportedExec = true
		plan.preview.Source = PreviewSource{
			Category:       "private_rule",
			Resolved:       false,
			CandidateCount: 1,
			PrivateRuleRef: "private_rule:" + rule.ID,
			Status:         "unsupported",
		}
		addReason(&plan.preview.Capabilities.ExecuteReasons, "source_plaintext_http_unsupported")
		addDiag("source_plaintext_http_unsupported", "unsupported", "source", "本人私人规则指向明文 HTTP 地址，当前安全策略不支持读取")
		return
	}
	if isDirectProxyURI(ruleURLLower) {
		*unsupportedExec = true
		plan.preview.Source = PreviewSource{
			Category:       "private_rule",
			Resolved:       false,
			CandidateCount: 1,
			PrivateRuleRef: "private_rule:" + rule.ID,
			Status:         "unsupported",
		}
		addReason(&plan.preview.Capabilities.ExecuteReasons, "source_direct_uri_unsupported")
		addDiag("source_direct_uri_unsupported", "unsupported", "source", "本人私人规则指向直连协议 URI，当前阶段不支持直接解析")
		return
	}
	if strings.HasPrefix(ruleURLLower, "https://") && !validateHTTPSURLSyntax(rule.Payload.URL) {
		*blocked = true
		plan.preview.Source = PreviewSource{
			Category:       "private_rule",
			Resolved:       false,
			CandidateCount: 1,
			PrivateRuleRef: "private_rule:" + rule.ID,
			Status:         "blocked",
		}
		addReason(&plan.preview.Capabilities.ExecuteReasons, "source_https_url_invalid")
		addDiag("source_https_url_invalid", "blocker", "source", "本人私人规则中的 HTTPS 地址缺少有效主机名")
		return
	}

	plan.preview.Source = PreviewSource{
		Category:       "private_rule",
		Resolved:       true,
		CandidateCount: 1,
		PrivateRuleRef: "private_rule:" + rule.ID,
		Status:         "resolved",
	}
}

func resolveExplicitSource(
	ctx context.Context,
	r *Resolver,
	in ResolveInput,
	rawRef string,
	explicitKind string,
	plan *ResolvedPlan,
	ownedRule **store.OwnedPrivateRule,
	blocked *bool,
	unsupportedExec *bool,
	addDiag func(code, severity, scope, msg string),
	addReason func(dst *[]string, code string),
) {
	trimmed := strings.TrimSpace(rawRef)
	lower := strings.ToLower(trimmed)

	switch explicitKind {
	case "substore_alias":
		if plan.private.principal == nil || !plan.private.principal.CanUseSubStoreResource(trimmed) {
			*blocked = true
			plan.preview.Source = PreviewSource{Category: "substore_alias", Status: "blocked"}
			addReason(&plan.preview.Capabilities.ExecuteReasons, "substore_resource_unauthorized")
			addDiag("substore_resource_unauthorized", "blocker", "source", "当前身份无权使用所选 Sub-Store 资源别名")
			return
		}
		plan.preview.Source = PreviewSource{
			Category:       "substore_alias",
			Resolved:       true,
			CandidateCount: 1,
			SubStoreAlias:  trimmed,
			Status:         "resolved",
		}
		plan.private.sourceCategory = "substore_alias"
		plan.private.subStoreAlias = trimmed
		return

	case "https_url":
		if strings.HasPrefix(lower, "http://") {
			*unsupportedExec = true
			plan.preview.Source = PreviewSource{Category: "plaintext_http_url", Resolved: false, CandidateCount: 1, Status: "unsupported"}
			addReason(&plan.preview.Capabilities.ExecuteReasons, "source_plaintext_http_unsupported")
			addDiag("source_plaintext_http_unsupported", "unsupported", "source", "已识别明文 HTTP 订阅链接，当前安全策略不支持读取且禁止转发给外部猜测转换")
			return
		}
		if !validateHTTPSURLSyntax(trimmed) {
			*blocked = true
			plan.preview.Source = PreviewSource{Category: "https_url", Status: "blocked"}
			addReason(&plan.preview.Capabilities.ExecuteReasons, "source_https_url_invalid")
			addDiag("source_https_url_invalid", "blocker", "source", "所选来源不是包含有效主机名的 HTTPS 订阅地址")
			return
		}
		plan.preview.Source = PreviewSource{
			Category:       "https_url",
			Resolved:       true,
			CandidateCount: 1,
			Status:         "resolved",
		}
		plan.private.sourceCategory = "https_url"
		plan.private.sourceURL = trimmed
		return

	case "private_rule":
		// Strictly look up owned active private rule ONLY (never interpret as URL or fallback).
		rule, err := r.tgAuth.GetOwnedPrivateRule(ctx, in.Actor, trimmed, in.Now)
		if err != nil {
			handleOwnedRuleLookupErr(err, plan, blocked, addDiag, addReason)
			return
		}
		applyOwnedRuleSource(rule, plan, ownedRule, blocked, unsupportedExec, addDiag, addReason)
		return

	case "":
		// Auto-classify an explicit positional source token (https / http / direct URI / owned private rule).
		if strings.HasPrefix(lower, "https://") {
			if !validateHTTPSURLSyntax(trimmed) {
				*blocked = true
				plan.preview.Source = PreviewSource{Category: "https_url", Status: "blocked"}
				addReason(&plan.preview.Capabilities.ExecuteReasons, "source_https_url_invalid")
				addDiag("source_https_url_invalid", "blocker", "source", "指令中的 HTTPS 订阅地址缺少有效主机名")
				return
			}
			plan.preview.Source = PreviewSource{
				Category:       "https_url",
				Resolved:       true,
				CandidateCount: 1,
				Status:         "resolved",
			}
			plan.private.sourceCategory = "https_url"
			plan.private.sourceURL = trimmed // verbatim URL with its own ?, &, +, % intact!
			return
		}
		if strings.HasPrefix(lower, "http://") {
			*unsupportedExec = true
			plan.preview.Source = PreviewSource{
				Category:       "plaintext_http_url",
				Resolved:       false,
				CandidateCount: 1,
				Status:         "unsupported",
			}
			addReason(&plan.preview.Capabilities.ExecuteReasons, "source_plaintext_http_unsupported")
			addDiag("source_plaintext_http_unsupported", "unsupported", "source", "已识别明文 HTTP 订阅链接，当前安全策略不支持读取且禁止转发给外部猜测转换")
			return
		}
		if isDirectProxyURI(lower) {
			*unsupportedExec = true
			plan.preview.Source = PreviewSource{
				Category:       "direct_proxy_uri",
				Resolved:       false,
				CandidateCount: 1,
				Status:         "unsupported",
			}
			addReason(&plan.preview.Capabilities.ExecuteReasons, "source_direct_uri_unsupported")
			addDiag("source_direct_uri_unsupported", "unsupported", "source", "已识别直连协议 URI，当前阶段不支持直接解析或转发给外部猜测转换")
			return
		}
		rule, err := r.tgAuth.GetOwnedPrivateRule(ctx, in.Actor, trimmed, in.Now)
		if err != nil {
			handleOwnedRuleLookupErr(err, plan, blocked, addDiag, addReason)
			return
		}
		applyOwnedRuleSource(rule, plan, ownedRule, blocked, unsupportedExec, addDiag, addReason)
		return

	default:
		*blocked = true
		plan.preview.Source = PreviewSource{Category: "none", Status: "blocked"}
		addReason(&plan.preview.Capabilities.ExecuteReasons, "selection_source_kind_invalid")
		addDiag("selection_source_kind_invalid", "blocker", "source", "显式来源选择种类无效，拒绝静默回退")
		return
	}
}

func handleOwnedRuleLookupErr(
	err error,
	plan *ResolvedPlan,
	blocked *bool,
	addDiag func(code, severity, scope, msg string),
	addReason func(dst *[]string, code string),
) {
	if errors.Is(err, store.ErrNotFound) {
		*blocked = true
		plan.preview.Source = PreviewSource{Category: "private_rule", Status: "blocked"}
		addReason(&plan.preview.Capabilities.ExecuteReasons, "source_private_rule_not_found")
		addDiag("source_private_rule_not_found", "blocker", "source", "未找到当前本人名下已启用的同名私人规则（严格区分大小写，他人及隔离规则不可见）")
		return
	}
	if errors.Is(err, access.ErrForbidden) {
		*blocked = true
		plan.preview.Source = PreviewSource{Category: "private_rule", Status: "blocked"}
		addReason(&plan.preview.Capabilities.ExecuteReasons, "actor_use_not_authorized")
		addDiag("actor_use_not_authorized", "blocker", "auth", "实时复核权限已失效，拒绝读取本人私人规则")
		return
	}
	*blocked = true
	plan.preview.Source = PreviewSource{Category: "private_rule", Status: "blocked"}
	addReason(&plan.preview.Capabilities.ExecuteReasons, "auth_storage_error")
	addDiag("auth_storage_error", "blocker", "auth", "读取加密私人规则时发生存储异常")
}

func looksLikeExplicitSourceToken(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") || isDirectProxyURI(lower)
}

func isDirectProxyURI(lower string) bool {
	for _, pfx := range []string{
		"ss://", "ssr://", "vmess://", "vless://", "trojan://",
		"hysteria://", "hysteria2://", "hy2://", "tuic://", "socks://", "socks5://",
	} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return false
}

func dedupePreserveOrder(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

func computeDurationCap(
	isAdmin bool,
	principal *access.Principal,
	tpl *migrate.StaticTemplate,
	owned *store.OwnedPrivateRule,
	globalRT *store.PrivateRuleRuntime,
) (int64, []string) {
	capVal := ProtocolMaxDurationS
	constraints := []string{fmt.Sprintf("protocol_max_duration_s=%d", ProtocolMaxDurationS)}

	if principal != nil && principal.MaxDownloadDurationS > 0 && principal.MaxDownloadDurationS < capVal {
		capVal = principal.MaxDownloadDurationS
		constraints = append(constraints, fmt.Sprintf("principal_max_duration_s=%d", principal.MaxDownloadDurationS))
	}

	applyLegacy := func(rt *store.PrivateRuleRuntime, tag string) {
		if rt == nil || rt.LegacyLimits == nil {
			return
		}
		var lim *int64
		if isAdmin && rt.LegacyLimits.AdminMaxDuration != nil {
			lim = rt.LegacyLimits.AdminMaxDuration
		} else if rt.LegacyLimits.UserMaxDuration != nil {
			lim = rt.LegacyLimits.UserMaxDuration
		}
		if lim != nil && *lim > 0 && *lim < capVal {
			capVal = *lim
			constraints = append(constraints, fmt.Sprintf("%s_legacy_max_duration_s=%d", tag, *lim))
		}
	}
	if tpl != nil {
		applyLegacy(tpl.Runtime, "template")
	}
	if owned != nil {
		applyLegacy(owned.Payload.Runtime, "personal_rule")
	}
	applyLegacy(globalRT, "global")
	return capVal, constraints
}

func computeThreadsCap(
	isAdmin bool,
	principal *access.Principal,
	tpl *migrate.StaticTemplate,
	owned *store.OwnedPrivateRule,
	globalRT *store.PrivateRuleRuntime,
) (int64, []string) {
	capVal := ProtocolMaxThreads
	constraints := []string{fmt.Sprintf("protocol_max_threads=%d", ProtocolMaxThreads)}

	if principal != nil && principal.MaxDownloadThreads > 0 && int64(principal.MaxDownloadThreads) < capVal {
		capVal = int64(principal.MaxDownloadThreads)
		constraints = append(constraints, fmt.Sprintf("principal_max_threads=%d", principal.MaxDownloadThreads))
	}

	applyLegacy := func(rt *store.PrivateRuleRuntime, tag string) {
		if rt == nil || rt.LegacyLimits == nil {
			return
		}
		var lim *int64
		if isAdmin && rt.LegacyLimits.AdminMaxThreads != nil {
			lim = rt.LegacyLimits.AdminMaxThreads
		} else if rt.LegacyLimits.UserMaxThreads != nil {
			lim = rt.LegacyLimits.UserMaxThreads
		}
		if lim != nil && *lim > 0 && *lim < capVal {
			capVal = *lim
			constraints = append(constraints, fmt.Sprintf("%s_legacy_max_threads=%d", tag, *lim))
		}
	}
	if tpl != nil {
		applyLegacy(tpl.Runtime, "template")
	}
	if owned != nil {
		applyLegacy(owned.Payload.Runtime, "personal_rule")
	}
	applyLegacy(globalRT, "global")
	return capVal, constraints
}

func tightenDurationCap(baseCap int64, baseConstraints []string, isAdmin bool, rt *store.PrivateRuleRuntime, tag string) (int64, []string) {
	capVal := baseCap
	out := append([]string{}, baseConstraints...)
	if rt == nil || rt.LegacyLimits == nil {
		return capVal, out
	}
	var lim *int64
	if isAdmin && rt.LegacyLimits.AdminMaxDuration != nil {
		lim = rt.LegacyLimits.AdminMaxDuration
	} else if rt.LegacyLimits.UserMaxDuration != nil {
		lim = rt.LegacyLimits.UserMaxDuration
	}
	if lim != nil && *lim > 0 && *lim < capVal {
		capVal = *lim
		out = append(out, fmt.Sprintf("%s_legacy_max_duration_s=%d", tag, *lim))
	}
	return capVal, out
}

func tightenThreadsCap(baseCap int64, baseConstraints []string, isAdmin bool, rt *store.PrivateRuleRuntime, tag string) (int64, []string) {
	capVal := baseCap
	out := append([]string{}, baseConstraints...)
	if rt == nil || rt.LegacyLimits == nil {
		return capVal, out
	}
	var lim *int64
	if isAdmin && rt.LegacyLimits.AdminMaxThreads != nil {
		lim = rt.LegacyLimits.AdminMaxThreads
	} else if rt.LegacyLimits.UserMaxThreads != nil {
		lim = rt.LegacyLimits.UserMaxThreads
	}
	if lim != nil && *lim > 0 && *lim < capVal {
		capVal = *lim
		out = append(out, fmt.Sprintf("%s_legacy_max_threads=%d", tag, *lim))
	}
	return capVal, out
}

func optStrPtr(tpl *migrate.StaticTemplate, fn func(*store.PrivateRuleRuntime) *string) *string {
	if tpl == nil || tpl.Runtime == nil {
		return nil
	}
	return fn(tpl.Runtime)
}

func optRuleStrPtr(r *store.OwnedPrivateRule, fn func(*store.PrivateRuleRuntime) *string) *string {
	if r == nil || r.Payload.Runtime == nil {
		return nil
	}
	return fn(r.Payload.Runtime)
}

func optCatalogStrPtr(rt *store.PrivateRuleRuntime, fn func(*store.PrivateRuleRuntime) *string) *string {
	if rt == nil {
		return nil
	}
	return fn(rt)
}

func optBoolPtr(tpl *migrate.StaticTemplate, fn func(*store.PrivateRuleRuntime) *bool) *bool {
	if tpl == nil || tpl.Runtime == nil {
		return nil
	}
	return fn(tpl.Runtime)
}

func optRuleBoolPtr(r *store.OwnedPrivateRule, fn func(*store.PrivateRuleRuntime) *bool) *bool {
	if r == nil || r.Payload.Runtime == nil {
		return nil
	}
	return fn(r.Payload.Runtime)
}

func optCatalogBoolPtr(rt *store.PrivateRuleRuntime, fn func(*store.PrivateRuleRuntime) *bool) *bool {
	if rt == nil {
		return nil
	}
	return fn(rt)
}

func resolveStringPref(hasQuery bool, queryVal string, tplVal, ruleVal, globalVal *string, def string) (string, string) {
	if hasQuery {
		return queryVal, "query"
	}
	if tplVal != nil && strings.TrimSpace(*tplVal) != "" {
		return strings.TrimSpace(*tplVal), "template"
	}
	if ruleVal != nil && strings.TrimSpace(*ruleVal) != "" {
		return strings.TrimSpace(*ruleVal), "personal_rule"
	}
	if globalVal != nil && strings.TrimSpace(*globalVal) != "" {
		return strings.TrimSpace(*globalVal), "global_runtime"
	}
	return def, "service_default"
}

func resolveBoolPref(hasQuery bool, queryVal bool, tplVal, ruleVal, globalVal *bool, def bool) (bool, string) {
	if hasQuery {
		return queryVal, "query"
	}
	if tplVal != nil {
		return *tplVal, "template"
	}
	if ruleVal != nil {
		return *ruleVal, "personal_rule"
	}
	if globalVal != nil {
		return *globalVal, "global_runtime"
	}
	return def, "service_default"
}

func classifyRuntimeDownloadTarget(rt *store.PrivateRuleRuntime) string {
	if rt == nil {
		return ""
	}
	if rt.DownloadURL != nil {
		dl := strings.TrimSpace(*rt.DownloadURL)
		if dl != "" {
			if strings.EqualFold(dl, "DYNAMIC:ALL") {
				return "dynamic_all"
			}
			return "explicit_url"
		}
	}
	if rt.SpeedFiles != nil && len(*rt.SpeedFiles) > 0 {
		for _, f := range *rt.SpeedFiles {
			f = strings.TrimSpace(f)
			if f == "" {
				continue
			}
			if strings.EqualFold(f, "DYNAMIC:ALL") {
				return "dynamic_all"
			}
			return "speed_files_pool"
		}
	}
	return ""
}
