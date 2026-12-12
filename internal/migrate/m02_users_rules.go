package migrate

import (
	"fmt"
	"strings"
)

// RuleOwnership classifies the ownership and source-isolation category of a Koipy rule.
type RuleOwnership string

const (
	OwnershipTemplate     RuleOwnership = "template"
	OwnershipPrivateURL   RuleOwnership = "private_url"
	OwnershipUnownedURL   RuleOwnership = "unowned_url"
	OwnershipRevokedOwner RuleOwnership = "revoked_owner"
)

// AnalyzedIdentity represents a deduplicated identity with preserved role flags.
type AnalyzedIdentity struct {
	Ref      string
	Kind     IdentityKind
	IsAdmin  bool
	IsUser   bool
	IntVal   int64
	NormUser string
}

// AnalyzedRule carries M02 findings for a rule so M03/M04/M05 can cross-reference it safely.
type AnalyzedRule struct {
	Index            int
	Ref              string
	Path             string
	Pos              Pos
	Name             string // in-memory only; never echoed
	HasURL           bool
	Ownership        RuleOwnership
	OwnerRef         string
	OwnerKey         string // in-memory only
	OwnerAuthorized  bool
	OwnerInviteOnly  bool
	ExactDuplicate   bool
	CaseCollision    bool
	ShareApproved    bool
	Blocked          bool
	SharedURLGroupID int // >0 if URL matches another rule
}

// AnalyzedCommand carries M02 findings for a `bot.commands` entry so M05 can preview it safely.
type AnalyzedCommand struct {
	Index                  int
	Ref                    string
	Path                   string
	Pos                    Pos
	Enabled                bool
	Pinned                 bool
	AttachToInvite         bool
	InviteExplicitlyHidden bool
	Kind                   string // plain | test | invalid_ref | disabled_plain | disabled_test | disabled_invalid_ref
	RuleIndex              int    // -1 when unbound
	RuleRef                string
	Blocked                bool
	ShareRiskBlocked       bool
	TopoAnalyzeLinked      bool
}

type m02Result struct {
	HasAdmins       bool
	Identities      map[string]*AnalyzedIdentity
	AdminKeys       map[string]bool
	UserKeys        map[string]bool
	InviteGroupKeys map[string]bool
	Rules           []AnalyzedRule
	ExactRuleIndex  map[string][]int // exact raw rule name -> indices
	LowerRuleIndex  map[string][]int // lowercased rule name -> indices
	Commands        []AnalyzedCommand
}

func identityKey(e IdentityEntry) (string, bool) {
	switch e.Kind {
	case IdentityInt64UID, IdentityInt64Group:
		return fmt.Sprintf("id:%d", e.IntVal), true
	case IdentityUsername:
		return "user:" + e.NormUser, true
	default:
		return "", false
	}
}

func analyzeM02(doc *KoipyDoc, counts *Counts, col *Collector) *m02Result {
	res := &m02Result{
		Identities:      make(map[string]*AnalyzedIdentity),
		AdminKeys:       make(map[string]bool),
		UserKeys:        make(map[string]bool),
		InviteGroupKeys: make(map[string]bool),
		ExactRuleIndex:  make(map[string][]int),
		LowerRuleIndex:  make(map[string][]int),
	}

	// 1. Analyze admins (lossless int64 / username, no negative chat ID, deduplicate).
	adminIdx := 0
	for _, e := range doc.Admins {
		if e.Kind == IdentityInt64Group {
			col.AddAt("admin_negative_chat_id", SeverityBlocker, "identity", e.Path, e.Pos.Line, e.Pos.Column,
				"管理员列表不能包含负群组或频道 ID，请仅配置个人管理员身份")
			continue
		}
		key, ok := identityKey(e)
		if !ok {
			continue
		}
		if e.Quoted && e.Kind == IdentityInt64UID {
			col.AddAt("identity_numeric_quoted", SeverityInfo, "identity", e.Path, e.Pos.Line, e.Pos.Column,
				"数字 UID 以引号字符串形式配置，已按无损有符号 64 位整数匹配")
		}
		if res.AdminKeys[key] {
			col.AddAt("identity_duplicate", SeverityWarning, "identity", e.Path, e.Pos.Line, e.Pos.Column,
				"admin 列表存在重复身份，已自动去重")
			continue
		}
		ref := fmt.Sprintf("admin#%d", adminIdx)
		adminIdx++
		res.AdminKeys[key] = true
		res.Identities[key] = &AnalyzedIdentity{
			Ref:      ref,
			Kind:     e.Kind,
			IsAdmin:  true,
			IntVal:   e.IntVal,
			NormUser: e.NormUser,
		}
	}

	res.HasAdmins = len(res.AdminKeys) > 0
	if !res.HasAdmins {
		pos := Pos{}
		if doc.AdminNode != nil {
			pos = NodePos(doc.AdminNode)
		}
		col.AddAt("admin_list_empty", SeverityWarning, "identity", "admin", pos.Line, pos.Column,
			"管理员列表为空或未配置；不会自动认领普通用户或规则 owner 为管理员")
	}

	// 2. Analyze regular users (deduplicate within user and across admin while preserving admin role).
	userIdx := 0
	groupCount := 0
	for _, e := range doc.Users {
		key, ok := identityKey(e)
		if !ok {
			continue
		}
		if e.Quoted && (e.Kind == IdentityInt64UID || e.Kind == IdentityInt64Group) {
			col.AddAt("identity_numeric_quoted", SeverityInfo, "identity", e.Path, e.Pos.Line, e.Pos.Column,
				"数字身份以引号字符串形式配置，已按无损有符号 64 位整数匹配")
		}
		if res.UserKeys[key] {
			col.AddAt("identity_duplicate", SeverityWarning, "identity", e.Path, e.Pos.Line, e.Pos.Column,
				"user 列表存在重复身份，已自动去重")
			continue
		}
		res.UserKeys[key] = true
		if e.Kind == IdentityInt64Group {
			groupCount++
			col.AddAt("user_group_chat_id", SeverityInfo, "identity", e.Path, e.Pos.Line, e.Pos.Column,
				"user 列表包含负群组 ID，迁移时需与个人 UID 分别建模，不可当作个人账号")
		}
		if existing, exists := res.Identities[key]; exists {
			existing.IsUser = true
			col.AddRef("identity_duplicate_across_roles", SeverityInfo, "identity", e.Path, existing.Ref, e.Pos.Line, e.Pos.Column,
				"同一身份同时出现在 admin 与 user 中，已去重并保留管理员角色")
			continue
		}
		ref := fmt.Sprintf("user#%d", userIdx)
		userIdx++
		res.Identities[key] = &AnalyzedIdentity{
			Ref:      ref,
			Kind:     e.Kind,
			IsUser:   true,
			IntVal:   e.IntVal,
			NormUser: e.NormUser,
		}
	}

	// 3. Analyze inviteGroup (never grants general user permission).
	uniqueInviteGroups := 0
	for _, e := range doc.Bot.InviteGroups {
		key, ok := identityKey(e)
		if !ok {
			continue
		}
		if res.InviteGroupKeys[key] {
			col.AddAt("invite_group_duplicate", SeverityWarning, "identity", e.Path, e.Pos.Line, e.Pos.Column,
				"bot.inviteGroup 存在重复群组条目，已去重")
			continue
		}
		res.InviteGroupKeys[key] = true
		uniqueInviteGroups++
		if e.Kind == IdentityInt64UID {
			col.AddAt("invite_group_positive_id", SeverityWarning, "identity", e.Path, e.Pos.Line, e.Pos.Column,
				"bot.inviteGroup 包含正数 ID（非负群号），请核对是否为有效邀请群组")
		}
	}
	if uniqueInviteGroups > 0 {
		col.AddAt("invite_group_no_general_auth", SeverityInfo, "identity", "bot.inviteGroup", doc.Bot.Pos.Line, doc.Bot.Pos.Column,
			"邀请群仅控制邀请发起资格，不会自动授予一般用户权限或规则归属资格")
	}

	// Update identity counts with deduplicated totals.
	counts.Admins = len(res.AdminKeys)
	counts.Users = len(res.UserKeys)
	counts.InviteGroups = uniqueInviteGroups
	counts.UniqueIdentities = len(res.Identities)
	counts.GroupIdentities = groupCount

	// Bot authorization-relevant posture checks.
	if doc.Bot.StrictMode.Present && doc.Bot.StrictMode.Valid && !doc.Bot.StrictMode.Null && !doc.Bot.StrictMode.Value {
		col.AddAt("bot_non_strict_mode", SeverityWarning, "identity", "bot.strictMode", doc.Bot.StrictMode.Pos.Line, doc.Bot.StrictMode.Pos.Column,
			"bot.strictMode 为 false；原版非严格模式允许他人代操作或中止任务，KoiGo 默认仅本人或管理员可取消")
	}
	if doc.Bot.BypassMode.Present && doc.Bot.BypassMode.Valid && doc.Bot.BypassMode.Value {
		col.AddAt("bot_bypass_unsupported", SeverityWarning, "command", "bot.bypass", doc.Bot.BypassMode.Pos.Line, doc.Bot.BypassMode.Pos.Column,
			"bot.bypass 依赖多实例 MTProto 分流，单个 Bot API 实例不等价且不在当前兼容承诺范围")
	}
	if doc.Bot.GuestMode.Present && doc.Bot.GuestMode.Valid && doc.Bot.GuestMode.Value {
		col.AddAt("bot_guest_mode_deferred", SeverityInfo, "command", "bot.guestMode", doc.Bot.GuestMode.Pos.Line, doc.Bot.GuestMode.Pos.Column,
			"检测到访客模式（guestMode），将在后续阶段按独立策略与限频核验，不依赖旧许可证分级")
	}

	// 4. Analyze rules: exact-string matching, case-only collision warning, ownership isolation, shared URL non-merge.
	res.Rules = make([]AnalyzedRule, len(doc.Rules))
	for i, r := range doc.Rules {
		ref := fmt.Sprintf("rule#%d", i)
		ar := AnalyzedRule{
			Index:         i,
			Ref:           ref,
			Path:          r.Path,
			Pos:           r.Pos,
			HasURL:        r.URL.Present && !r.URL.Null && strings.TrimSpace(r.URL.Value) != "",
			ShareApproved: r.ShareApprove.Present && !r.ShareApprove.Null && r.ShareApprove.Valid && r.ShareApprove.Value,
		}

		if !r.Name.Present || r.Name.Null || !r.Name.Valid || r.Name.Value == "" {
			ar.Blocked = true
			col.AddRef("rule_name_empty", SeverityBlocker, "rule", r.Path+".name", ref, r.Pos.Line, r.Pos.Column,
				"规则缺少有效的非空名称，无法建立确定引用")
		} else {
			ar.Name = r.Name.Value
			res.ExactRuleIndex[ar.Name] = append(res.ExactRuleIndex[ar.Name], i)
			lower := strings.ToLower(ar.Name)
			res.LowerRuleIndex[lower] = append(res.LowerRuleIndex[lower], i)
		}

		// Evaluate owner authorization (inviteGroup does NOT grant general/owner authorization).
		ownerValid := false
		if r.OwnerPresent && !r.OwnerNull {
			if k, ok := identityKey(r.Owner); ok {
				ownerValid = true
				ar.OwnerKey = k
				if idObj, authorized := res.Identities[k]; authorized {
					ar.OwnerAuthorized = true
					ar.OwnerRef = idObj.Ref
				} else if res.InviteGroupKeys[k] {
					ar.OwnerInviteOnly = true
				}
			}
		}

		switch {
		case !ar.HasURL:
			// Source-less template rule.
			if r.OwnerPresent && !r.OwnerNull && (!ownerValid || !ar.OwnerAuthorized) {
				ar.Ownership = OwnershipRevokedOwner
				counts.RulesRevokedOwner++
				msg := "无源模板规则的 owner 不在当前 admin/user 授权名单内；已保留隔离且不自动删除或转移"
				if ar.OwnerInviteOnly {
					msg = "无源模板规则的 owner 仅出现在邀请群而非 admin/user 授权名单内；邀请群不授一般权限"
				}
				col.AddRef("rule_template_owner_unauthorized", SeverityWarning, "rule", r.Path+".owner", ref, r.OwnerPos.Line, r.OwnerPos.Column, msg)
			} else {
				ar.Ownership = OwnershipTemplate
				counts.RulesTemplate++
			}
		case !r.OwnerPresent || r.OwnerNull:
			// URL present but owner missing -> isolate & block (never make public or delete).
			ar.Ownership = OwnershipUnownedURL
			ar.Blocked = true
			counts.RulesUnownedURL++
			col.AddRef("rule_url_owner_missing", SeverityBlocker, "rule", r.Path+".owner", ref, r.Pos.Line, r.Pos.Column,
				"带订阅 URL 的规则缺少 owner（归属未明）；已隔离并阻断，不得公开或自动删除")
		case !ownerValid || !ar.OwnerAuthorized:
			// URL present with revoked/unauthorized owner (including inviteGroup-only) -> isolate & block.
			ar.Ownership = OwnershipRevokedOwner
			ar.Blocked = true
			counts.RulesRevokedOwner++
			msg := "带订阅 URL 的规则 owner 失去授权或不在本地 admin/user 名单；异常归属已隔离并阻断，不得公开或删除"
			if ar.OwnerInviteOnly {
				msg = "带订阅 URL 的规则 owner 仅存在于邀请群，邀请群不授一般用户权限；异常归属已隔离并阻断"
			}
			col.AddRef("rule_owner_unauthorized", SeverityBlocker, "rule", r.Path+".owner", ref, r.OwnerPos.Line, r.OwnerPos.Column, msg)
		default:
			// Authorized private URL rule.
			ar.Ownership = OwnershipPrivateURL
			counts.RulesPrivateURL++
		}

		// Propagate any M01 parsing/unknown-security blocker nested under this rule path.
		if col.HasBlockerForPrefix(r.Path) {
			ar.Blocked = true
		}

		res.Rules[i] = ar
	}

	// Exact duplicate rule names (blocker) and case-only collisions (warning, never merged).
	for _, indices := range res.ExactRuleIndex {
		if len(indices) <= 1 {
			continue
		}
		for _, idx := range indices {
			res.Rules[idx].ExactDuplicate = true
			res.Rules[idx].Blocked = true
		}
		for _, idx := range indices[1:] {
			r := res.Rules[idx]
			col.AddRef("rule_name_duplicate_exact", SeverityBlocker, "rule", r.Path+".name", r.Ref, r.Pos.Line, r.Pos.Column,
				"存在完全相同的重复规则名称（精确匹配冲突），已阻断且不静默合并")
		}
	}

	for _, indices := range res.LowerRuleIndex {
		if len(indices) <= 1 {
			continue
		}
		// Check whether there are at least two distinct exact names sharing this lowercase key.
		distinctExact := make(map[string]bool)
		for _, idx := range indices {
			distinctExact[res.Rules[idx].Name] = true
		}
		if len(distinctExact) <= 1 {
			continue
		}
		for _, idx := range indices {
			res.Rules[idx].CaseCollision = true
		}
		// Emit a deterministic warning on each subsequent colliding rule.
		for _, idx := range indices[1:] {
			r := res.Rules[idx]
			col.AddRef("rule_name_case_collision", SeverityWarning, "rule", r.Path+".name", r.Ref, r.Pos.Line, r.Pos.Column,
				"存在仅大小写不同的规则名称；系统按原字符串精确匹配并独立保留，不自动合并")
		}
	}

	// Detect identical URLs across distinct rules (never merged; cross-owner specifically flagged).
	urlGroups := make(map[string][]int)
	for i, r := range doc.Rules {
		if !res.Rules[i].HasURL {
			continue
		}
		normURL := strings.TrimSpace(r.URL.Value)
		urlGroups[normURL] = append(urlGroups[normURL], i)
	}
	groupID := 0
	for _, indices := range urlGroups {
		if len(indices) <= 1 {
			continue
		}
		groupID++
		owners := make(map[string]bool)
		for _, idx := range indices {
			res.Rules[idx].SharedURLGroupID = groupID
			if res.Rules[idx].OwnerKey != "" {
				owners[res.Rules[idx].OwnerKey] = true
			} else {
				owners[fmt.Sprintf("unowned#%d", idx)] = true
			}
		}
		crossOwner := len(owners) > 1
		for _, idx := range indices[1:] {
			r := res.Rules[idx]
			if crossOwner {
				col.AddRef("rule_cross_owner_same_url", SeverityWarning, "rule", r.Path+".url", r.Ref, r.Pos.Line, r.Pos.Column,
					"不同主体（或异常归属）的多条规则包含相同订阅 URL；已按独立规则隔离保留，严禁合并")
			} else {
				col.AddRef("rule_same_owner_duplicate_url", SeverityInfo, "rule", r.Path+".url", r.Ref, r.Pos.Line, r.Pos.Column,
					"同一主体下多条规则包含相同订阅 URL；已独立保留且不合并")
			}
		}
	}

	// If any rule had unauthorized owner or external auth indicators exist, note external auth boundary.
	if counts.RulesRevokedOwner > 0 || doc.WebAPI.ExternalAuthRef || doc.WebAPI.PortalPresent {
		col.Add("external_auth_source_unverified", SeverityInfo, "identity", "user",
			"缺少外部权限来源数据时，仅依据本地 admin/user 名单判定，不推导出额外授权资格")
	}

	// 5. Analyze `bot.commands`: explicit `rule` binding ONLY (never guess by command name).
	res.Commands = make([]AnalyzedCommand, len(doc.Bot.Commands))
	seenCmdName := make(map[string]int)
	seenInviteBtn := make(map[string]int)
	topoCmdIndices := make([]int, 0, 2)
	analyzeCmdIndices := make([]int, 0, 2)

	for i, c := range doc.Bot.Commands {
		ref := fmt.Sprintf("cmd#%d", i)
		enabled := true
		if c.Enable.Present && !c.Enable.Null && c.Enable.Valid && !c.Enable.Value {
			enabled = false
		}
		pinned := c.Pin.Present && !c.Pin.Null && c.Pin.Valid && c.Pin.Value
		attachInvite := c.AttachToInvite.Present && !c.AttachToInvite.Null && c.AttachToInvite.Valid && c.AttachToInvite.Value
		inviteHidden := c.AttachToInvite.Present && !c.AttachToInvite.Null && c.AttachToInvite.Valid && !c.AttachToInvite.Value

		ac := AnalyzedCommand{
			Index:                  i,
			Ref:                    ref,
			Path:                   c.Path,
			Pos:                    c.Pos,
			Enabled:                enabled,
			Pinned:                 pinned,
			AttachToInvite:         attachInvite,
			InviteExplicitlyHidden: inviteHidden,
			RuleIndex:              -1,
		}

		cmdName := ""
		if !c.Name.Present || c.Name.Null || !c.Name.Valid || strings.TrimSpace(c.Name.Value) == "" {
			ac.Blocked = true
			col.AddRef("command_name_empty", SeverityBlocker, "command", c.Path+".name", ref, c.Pos.Line, c.Pos.Column,
				"自定义指令缺少有效的非空名称")
		} else {
			cmdName = strings.TrimPrefix(strings.TrimSpace(c.Name.Value), "/")
			normCmdName := strings.ToLower(cmdName)
			if prevIdx, exists := seenCmdName[normCmdName]; exists {
				_ = prevIdx
				col.AddRef("command_name_duplicate", SeverityWarning, "command", c.Path+".name", ref, c.Pos.Line, c.Pos.Column,
					"存在重复的自定义指令名称，迁移时需确认触发优先级")
			} else {
				seenCmdName[normCmdName] = i
			}
			if normCmdName == "topo" {
				topoCmdIndices = append(topoCmdIndices, i)
			} else if normCmdName == "analyze" {
				analyzeCmdIndices = append(analyzeCmdIndices, i)
			}
		}

		if pinned {
			col.AddRef("command_pinned_not_auth", SeverityInfo, "command", c.Path+".pin", ref, c.Pin.Pos.Line, c.Pin.Pos.Column,
				"指令配置了菜单固定（pin: true）；固定菜单仅影响展示，不授予未授权用户调用权限")
		}
		if inviteHidden && enabled {
			col.AddRef("command_invite_hidden_only", SeverityInfo, "command", c.Path+".attachToInvite", ref, c.AttachToInvite.Pos.Line, c.AttachToInvite.Pos.Column,
				"指令仅隐藏邀请按钮（attachToInvite: false），指令本体仍处于启用状态")
		}

		// Invite button deduplication: same-name invite button overrides rather than duplicating.
		if attachInvite && enabled {
			btnKey := strings.ToLower(strings.TrimSpace(c.Title.Value))
			if btnKey == "" {
				btnKey = strings.ToLower(cmdName)
			}
			if btnKey != "" {
				if _, dup := seenInviteBtn[btnKey]; dup {
					col.AddRef("invite_button_duplicate_override", SeverityWarning, "command", c.Path+".attachToInvite", ref, c.Pos.Line, c.Pos.Column,
						"检测到同名邀请按钮；按兼容语义后者将覆盖前者，不重复添加按钮")
				}
				seenInviteBtn[btnKey] = i
			}
		}

		// Explicit `rule` binding check (never infer from command name).
		hasRuleDecl := c.Rule.Present && !c.Rule.Null && c.Rule.Valid && c.Rule.Value != ""
		if !hasRuleDecl {
			if enabled {
				ac.Kind = "plain"
				counts.CommandsPlain++
			} else {
				ac.Kind = "disabled_plain"
				counts.CommandsDisabled++
			}
			// Explicitly confirm that even if a rule happens to share the command's name,
			// a plain command without `rule` is NEVER upgraded to a test command.
			if cmdName != "" && (len(res.ExactRuleIndex[cmdName]) > 0 || len(res.LowerRuleIndex[strings.ToLower(cmdName)]) > 0) {
				col.AddRef("command_no_rule_not_upgraded", SeverityInfo, "command", c.Path, ref, c.Pos.Line, c.Pos.Column,
					"普通指令未显式声明 rule，即使存在同名规则也不会自动升级为测试指令")
			}
			// Distinguish invite-only builtin tokens (full/ping/udptype) from standalone test commands.
			switch strings.ToLower(cmdName) {
			case "full", "ping", "udptype":
				col.AddRef("command_invite_builtin_button", SeverityInfo, "command", c.Path, ref, c.Pos.Line, c.Pos.Column,
					"检测到邀请内置按钮标识（如 full/ping/udptype），未显式绑定规则时不自动视作独立测试指令")
			}
		} else {
			ruleName := c.Rule.Value
			matches := res.ExactRuleIndex[ruleName]
			switch len(matches) {
			case 0:
				counts.CommandsInvalidRef++
				if enabled {
					ac.Kind = "invalid_ref"
					ac.Blocked = true
					msg := "指令显式引用的规则不存在（按原字符串精确匹配失败）"
					if len(res.LowerRuleIndex[strings.ToLower(ruleName)]) > 0 {
						msg = "指令显式引用的规则精确匹配失败（仅存在大小写不同规则，拒绝模糊回退）"
					}
					col.AddRef("command_rule_not_found", SeverityBlocker, "command", c.Path+".rule", ref, c.Rule.Pos.Line, c.Rule.Pos.Column, msg)
				} else {
					ac.Kind = "disabled_invalid_ref"
					counts.CommandsDisabled++
					col.AddRef("command_disabled_rule_not_found", SeverityWarning, "command", c.Path+".rule", ref, c.Rule.Pos.Line, c.Rule.Pos.Column,
						"已禁用指令引用的规则不存在（按原字符串精确匹配失败）")
				}
			case 1:
				targetIdx := matches[0]
				targetRule := res.Rules[targetIdx]
				ac.RuleIndex = targetIdx
				ac.RuleRef = targetRule.Ref
				if enabled {
					ac.Kind = "test"
					counts.CommandsTest++
				} else {
					ac.Kind = "disabled_test"
					counts.CommandsDisabled++
				}
				// Shared-URL risk check: binding a command to a URL rule is blocked unless explicitly approved.
				if targetRule.HasURL {
					if !targetRule.ShareApproved {
						if enabled {
							ac.Blocked = true
							ac.ShareRiskBlocked = true
							col.AddRef("command_binds_url_rule_unapproved", SeverityBlocker, "command", c.Path+".rule", ref, c.Rule.Pos.Line, c.Rule.Pos.Column,
								"自定义指令引用了带订阅 URL 的规则，存在共享订阅风险；未经明确许可已阻断该映射")
						} else {
							col.AddRef("command_disabled_binds_url_rule", SeverityWarning, "command", c.Path+".rule", ref, c.Rule.Pos.Line, c.Rule.Pos.Column,
								"已禁用指令引用了带订阅 URL 的规则，重新启用前须经明确共享许可")
						}
					} else {
						col.AddRef("command_binds_url_rule_shared_risk", SeverityWarning, "command", c.Path+".rule", ref, c.Rule.Pos.Line, c.Rule.Pos.Column,
							"自定义指令引用了带订阅 URL 的规则（已标记显式许可），迁移时仍须核对共享范围与脱敏策略")
					}
				}
				if targetRule.Blocked && enabled && !ac.ShareRiskBlocked {
					ac.Blocked = true
					col.AddRef("command_binds_blocked_rule", SeverityBlocker, "command", c.Path+".rule", ref, c.Rule.Pos.Line, c.Rule.Pos.Column,
						"自定义指令引用的目标规则自身存在阻断项，无法安全启用该指令映射")
				}
			default:
				// Target rule name is duplicated verbatim -> ambiguous.
				counts.CommandsInvalidRef++
				if enabled {
					ac.Kind = "invalid_ref"
					ac.Blocked = true
					col.AddRef("command_rule_ambiguous", SeverityBlocker, "command", c.Path+".rule", ref, c.Rule.Pos.Line, c.Rule.Pos.Column,
						"指令引用的规则存在精确重名冲突，无法确定唯一目标规则")
				} else {
					ac.Kind = "disabled_invalid_ref"
					counts.CommandsDisabled++
					col.AddRef("command_disabled_rule_ambiguous", SeverityWarning, "command", c.Path+".rule", ref, c.Rule.Pos.Line, c.Rule.Pos.Column,
						"已禁用指令引用的规则存在精确重名冲突")
				}
			}
		}

		// Propagate any M01 parsing/unknown-security blocker nested under this command path.
		if col.HasBlockerForPrefix(c.Path) {
			ac.Blocked = true
		}

		res.Commands[i] = ac
	}

	counts.InviteButtons = len(seenInviteBtn)

	// Check `topo` / `analyze` alias relationship across bot.commands.
	if len(topoCmdIndices) > 0 && len(analyzeCmdIndices) > 0 {
		for _, idx := range topoCmdIndices {
			res.Commands[idx].TopoAnalyzeLinked = true
		}
		for _, idx := range analyzeCmdIndices {
			res.Commands[idx].TopoAnalyzeLinked = true
		}
		tc := res.Commands[topoCmdIndices[0]]
		ac := res.Commands[analyzeCmdIndices[0]]
		if tc.Enabled != ac.Enabled || tc.RuleIndex != ac.RuleIndex || tc.AttachToInvite != ac.AttachToInvite {
			col.AddRef("command_topo_analyze_mismatch", SeverityWarning, "command", ac.Path, ac.Ref, ac.Pos.Line, ac.Pos.Column,
				"topo 与 analyze 互为拓扑检测别名，但二者启用状态、规则绑定或邀请附加配置不一致")
		} else {
			col.AddRef("command_topo_analyze_linked", SeverityInfo, "command", tc.Path, tc.Ref, tc.Pos.Line, tc.Pos.Column,
				"已识别 topo 与 analyze 别名关联配置且状态一致")
		}
	} else if len(topoCmdIndices) > 0 || len(analyzeCmdIndices) > 0 {
		idx := 0
		if len(topoCmdIndices) > 0 {
			idx = topoCmdIndices[0]
		} else {
			idx = analyzeCmdIndices[0]
		}
		res.Commands[idx].TopoAnalyzeLinked = true
		c := res.Commands[idx]
		col.AddRef("command_topo_analyze_partial", SeverityWarning, "command", c.Path, c.Ref, c.Pos.Line, c.Pos.Column,
			"仅配置了 topo 或 analyze 其中之一；二者互为别名，迁移时需同步核对另一别名的启用与权限语义")
	}

	return res
}
