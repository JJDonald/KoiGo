package telegram

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	// KoiGoBotAppVersion is the sanitized application version reported by /version and /about.
	// It intentionally never includes host OS, architecture, Go runtime paths, or local config details.
	KoiGoBotAppVersion = "0.3.4"
)

// BotCompatibilityInfo captures non-secret Koipy `bot` compatibility flags so KoiGo can
// report explicit behavior differences while keeping strict security defaults enforced (§2.3).
type BotCompatibilityInfo struct {
	StrictModeSet        bool
	StrictMode           bool
	CacheTimeSet         bool
	CacheTime            int64
	EchoLimitSet         bool
	EchoLimit            float64
	AutoResetCommandsSet bool
	AutoResetCommands    bool
}

// Notes returns deterministic, sanitized Simplified Chinese compatibility notes explaining
// any non-strict or zero-valued Koipy `bot` settings without relaxing KoiGo's security posture.
func (c BotCompatibilityInfo) Notes() []string {
	var notes []string
	if c.StrictModeSet && !c.StrictMode {
		notes = append(notes, "兼容说明：旧配置 bot.strictMode=false；KoiGo 仍严格执行仅发起人可操作，不开放他人或管理员代点、代取消。")
	}
	if c.CacheTimeSet && c.CacheTime == 0 {
		notes = append(notes, "兼容说明：旧配置 bot.cacheTime=0（与未配置区分）；不取消 KoiGo 默认会话有效期（session_ttl/confirm_ttl/draft_max_ttl）。")
	}
	if c.EchoLimitSet && c.EchoLimit == 0 {
		notes = append(notes, "兼容说明：旧配置 bot.echoLimit=0（与未配置区分）；不取消平台限频与防抖保护。")
	} else if c.EchoLimitSet && c.EchoLimit < 0 {
		notes = append(notes, "兼容说明：旧配置 bot.echoLimit<0；KoiGo 仍保留基础发送节流与限频保护。")
	}
	if c.AutoResetCommandsSet && !c.AutoResetCommands {
		notes = append(notes, "兼容说明：旧配置 bot.autoResetCommands=false；当前阶段不调用 setMyCommands 修改菜单。")
	} else if c.AutoResetCommandsSet && c.AutoResetCommands {
		notes = append(notes, "兼容说明：旧配置 bot.autoResetCommands=true；M12 安全边界禁止调用 setMyCommands。")
	}
	return notes
}

// ExtractBotCompatibilityBytes parses strictly the 4 non-secret Koipy `bot` compatibility
// fields (`strictMode`, `cacheTime`, `echoLimit`, `autoResetCommands`) from YAML bytes.
// It never retains bot tokens, admin/user lists, or rule URLs.
func ExtractBotCompatibilityBytes(data []byte) BotCompatibilityInfo {
	col := migrate.NewCollector()
	root, ok := migrate.ParseYAMLRootBytes(data, col)
	if !ok {
		return BotCompatibilityInfo{}
	}
	return extractCompatFromKoipyDoc(migrate.ParseKoipyDoc(root, col))
}

// ExtractBotCompatibility extracts compatibility flags from the static catalog findings and,
// when catalogPath is available on disk, directly from the 4 non-secret `bot` scalar fields.
func ExtractBotCompatibility(catalogPath string, catalog *migrate.StaticCatalog) BotCompatibilityInfo {
	var info BotCompatibilityInfo
	if strings.TrimSpace(catalogPath) != "" {
		col := migrate.NewCollector()
		if root, ok := migrate.LoadYAMLRoot(catalogPath, col); ok {
			info = extractCompatFromKoipyDoc(migrate.ParseKoipyDoc(root, col))
		}
	}
	if catalog != nil {
		for _, f := range catalog.Findings {
			switch f.Code {
			case "bot_non_strict_mode":
				if !info.StrictModeSet {
					info.StrictModeSet = true
					info.StrictMode = false
				}
			case "bot_auto_reset_commands_enabled":
				if !info.AutoResetCommandsSet {
					info.AutoResetCommandsSet = true
					info.AutoResetCommands = true
				}
			case "bot_echo_limit_disabled":
				if !info.EchoLimitSet {
					info.EchoLimitSet = true
					info.EchoLimit = -1
				}
			}
		}
	}
	return info
}

func extractCompatFromKoipyDoc(doc *migrate.KoipyDoc) BotCompatibilityInfo {
	var info BotCompatibilityInfo
	if doc == nil {
		return info
	}
	if doc.Bot.StrictMode.Present && !doc.Bot.StrictMode.Null && doc.Bot.StrictMode.Valid {
		info.StrictModeSet = true
		info.StrictMode = doc.Bot.StrictMode.Value
	}
	if doc.Bot.CacheTime.Present && !doc.Bot.CacheTime.Null && doc.Bot.CacheTime.Valid {
		info.CacheTimeSet = true
		info.CacheTime = doc.Bot.CacheTime.Value
	}
	if doc.Bot.EchoLimit.Present && !doc.Bot.EchoLimit.Null && doc.Bot.EchoLimit.Valid {
		info.EchoLimitSet = true
		info.EchoLimit = doc.Bot.EchoLimit.Value
	}
	if doc.Bot.AutoResetCommands.Present && !doc.Bot.AutoResetCommands.Null && doc.Bot.AutoResetCommands.Valid {
		info.AutoResetCommandsSet = true
		info.AutoResetCommands = doc.Bot.AutoResetCommands.Value
	}
	return info
}

func isBasicBuiltinCommand(normName string) bool {
	switch normName {
	case "start", "help", "id", "version", "about":
		return true
	default:
		return false
	}
}

func isDeferredBuiltinName(normName string) bool {
	switch normName {
	case "uspeed", "invite", "re", "rule", "new", "remove", "checkslave", "checkslaves",
		"subinfo", "traffic", "流量查询", "grant", "ungrant", "reload", "panel",
		"get", "set", "del", "lang", "log", "logs", "nightshift", "setantigroup",
		"leave", "demo", "license", "reboot", "restart", "killme":
		return true
	default:
		return false
	}
}

func (s *Service) handleMessage(ctx context.Context, msg *Message) (string, bool, time.Duration) {
	if s.isShuttingDown() {
		return "", false, 0
	}
	if msg == nil || !msg.IsAccessible() {
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}
	if msg.Text == "" {
		if s.isExecutionEnabled() && msg.Document != nil {
			actor, err := ExtractMessageActor(s.botID, msg)
			if err == nil && actor.Personal && actor.Identity.IsPrivateDM() {
				return s.handlePendingTextInput(ctx, actor, msg)
			}
		}
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}

	ext, isCmd := ExtractLeadingCommand(msg.Text, msg.Entities)
	if !isCmd {
		// Not a leading command (mid-message "/speed" is ignored).
		// Check §2.4 DM text input guard ONLY for verified personal private DM actors.
		actor, err := ExtractMessageActor(s.botID, msg)
		if err == nil && actor.Personal && actor.Identity.IsPrivateDM() {
			return s.handlePendingTextInput(ctx, actor, msg)
		}
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}

	// Target-bot filtering using verified getMe username (case-insensitive) BEFORE any DB/M07 lookup.
	if ext.Head.HasTargetBot {
		ownBot := strings.TrimPrefix(strings.TrimSpace(s.BotUser().Username), "@")
		if ownBot == "" || !strings.EqualFold(ext.Head.TargetBot, ownBot) {
			// Command addressed to another bot -> silently ignore (zero replies, zero M07/DB reads).
			return store.TelegramUpdateOutcomeIgnored, true, 0
		}
	}

	// Trusted identity extraction strictly from msg.From (NEVER forward/reply/chat ID).
	actor, actorErr := ExtractMessageActor(s.botID, msg)
	if actorErr != nil || !actor.Personal {
		if actor.IsAnonymousOrSenderChat() {
			return s.handleAnonymousCommandRefusal(ctx, actor, ext.Head.NormName)
		}
		// Channel posts, other bots, missing from, or invalid chat bindings are silently ignored.
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}

	// Dispatch built-in basic commands.
	if isBasicBuiltinCommand(ext.Head.NormName) {
		if ext.Head.HasTargetWithQuery {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"不支持将 @Bot 后缀与查询参数（?k=v）组合使用，请去掉 @Bot 后重试。",
				nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}
		switch ext.Head.NormName {
		case "start":
			return s.handleStartCommand(ctx, actor, ext)
		case "help":
			return s.handleHelpCommand(ctx, actor)
		case "id":
			return s.handleIDCommand(ctx, actor)
		case "version", "about":
			return s.handleVersionAboutCommand(ctx, actor, ext.Head.NormName)
		}
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}

	// M13 private DM /status shortcut for owner task recovery, progress, cancel, and persisted result viewing (§3.3).
	if s.isExecutionEnabled() && ext.Head.NormName == "status" {
		if ext.Head.HasTargetWithQuery {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"不支持将 @Bot 后缀与查询参数（?k=v）组合使用，请去掉 @Bot 后重试。",
				nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}
		return s.handleStatusCommand(ctx, actor)
	}

	// Route all test, custom catalog, text_only, deferred, and unknown commands via M09 Resolver.
	return s.handleM09Command(ctx, actor, msg, ext)
}

func (s *Service) handleAnonymousCommandRefusal(ctx context.Context, actor ExtractedActor, normName string) (string, bool, time.Duration) {
	if !actor.Scope.IsGroup() {
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}
	var text string
	if normName == "id" {
		text = "匿名管理员或频道代发身份无法查询个人用户 ID，系统不会合成伪造 UID。\n请切换为个人账号后私聊本机器人发送 /id 查询本人 ID。"
	} else {
		text = "匿名管理员或频道代发身份禁止执行指令、读取私人规则或发起测速（管理员身份不构成例外）。\n请切换为真实个人账号后操作。"
	}
	_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, text, nil, true, nil)
	return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
}

func (s *Service) handleStartCommand(ctx context.Context, actor ExtractedActor, ext CommandExtraction) (string, bool, time.Duration) {
	if strings.TrimSpace(ext.ArgsText) == "" {
		return s.handleHelpCommand(ctx, actor)
	}
	// Live zero-time M07 subject check even for parameterized /start; NEVER echo raw deep-link args.
	_, _ = s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	text := "当前为 KoiGo M12 基础交互阶段，暂不支持带参数的 /start 深度链接或邀请入口。\n请发送 /help 查看当前可用指令与能力说明。"
	_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, text, nil, true, nil)
	return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)
}

func (s *Service) handleHelpCommand(ctx context.Context, actor ExtractedActor) (string, bool, time.Duration) {
	// Live zero-time M07 subject resolution (ALWAYS time.Time{}!).
	subj, authErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	text := s.buildHelpText(actor, subj, authErr)
	var recheck func(context.Context) bool
	if authErr == nil && subj.Exists && subj.EffectiveUse {
		ownerID := subj.OwnerID
		recheck = func(recheckCtx context.Context) bool {
			reSubj, rErr := s.authorizer.ResolveSubject(recheckCtx, actor.Identity, time.Time{})
			return rErr == nil && reSubj.Exists && reSubj.EffectiveUse && reSubj.OwnerID == ownerID
		}
	}
	_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, text, nil, true, recheck)
	return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)
}

func (s *Service) buildHelpText(actor ExtractedActor, subj access.ResolvedTelegramSubject, authErr error) string {
	execMode := s.isExecutionEnabled()
	var b strings.Builder
	if execMode {
		b.WriteString("KoiGo Telegram 机器人帮助（M13 文字闭环）\n\n")
	} else {
		b.WriteString("KoiGo Telegram 机器人帮助（M12）\n\n")
	}

	if authErr != nil {
		b.WriteString("当前状态：授权校验服务暂不可用（已按默认拒绝处理）。\n")
		b.WriteString("可用基础指令：\n")
		b.WriteString("• /help - 查看帮助与当前能力\n")
		b.WriteString("• /id - 查询本人身份或当前群组 ID\n")
		b.WriteString("• /version / /about - 查看版本与协议说明\n\n")
		b.WriteString("可运行示例：/id")
		return b.String()
	}

	authorized := subj.Exists && subj.EffectiveUse
	if !authorized {
		// Guest / revoked / expired view: ONLY safe basic commands and authorization notice.
		// NEVER list private rules, hidden backends, custom test commands, or management endpoints!
		if subj.Exists && subj.UseGrantEnabled && subj.UseExpiresAt != nil {
			b.WriteString("当前状态：使用授权已过期（暂不可执行测速指令，请联系管理员续期）。\n")
		} else {
			b.WriteString("当前状态：未授权访客（仅开放基础查询，请联系管理员完成授权）。\n")
		}
		b.WriteString("\n可用基础指令：\n")
		b.WriteString("• /help - 查看帮助说明\n")
		b.WriteString("• /id - 私聊查询本人用户 ID 与会话 ID（群聊仅显示群组 ID）\n")
		b.WriteString("• /version - 查看 KoiGo 版本与支持协议\n")
		b.WriteString("• /about - 查看项目与开源许可说明\n")
		b.WriteString("\n可运行示例：/id")
		return b.String()
	}

	roleLabel := "已授权用户"
	if subj.IsAdmin {
		roleLabel = "已授权管理员"
	}
	policyLabel := "执行策略已就绪"
	if !subj.ExecutionPolicyReady {
		policyLabel = "执行策略未配置（暂不可发起测速）"
	}
	fmt.Fprintf(&b, "当前状态：%s · %s\n", roleLabel, policyLabel)
	if execMode {
		b.WriteString("当前阶段：M13 受控读取、费用确认、任务调度与脱敏文字结果闭环（暂不生成 PNG 图片，绘图属 M14）\n")
	} else {
		b.WriteString("当前阶段：M12 基础命令与 M09 候选预览（暂未提交实际测速任务，不读取外部订阅）\n")
	}

	b.WriteString("\n基础指令：\n")
	b.WriteString("• /help - 查看动态帮助\n")
	b.WriteString("• /id - 私聊查询本人 ID（群聊仅显示群组 ID，不公开个人 UID）\n")
	if execMode {
		b.WriteString("• /status - 私聊查看本人近期任务进度、取消或重看已持久化文字结果\n")
	}
	b.WriteString("• /version / /about - 查看版本、协议与开源许可摘要\n")

	if execMode {
		b.WriteString("\n测速指令（需本人确认费用后提交）：\n")
		b.WriteString("• /test - 交互式补全来源/后端/检测项/排序并执行测速\n")
		b.WriteString("• /speed - 延迟与下载测速（支持查询参数与回复 YAML 文档）\n")
	} else {
		b.WriteString("\n测速预览指令（M09 候选预览 · 暂未提交）：\n")
		b.WriteString("• /test - 交互式测试预览\n")
		b.WriteString("• /speed - 延迟与下载矩阵候选预览\n")
	}
	if !s.catalog.TopoAnalyzeMismatch && !s.catalog.TopoExplicitDisabled && !s.catalog.AnalyzeExplicitDisabled {
		b.WriteString("• /topo / /analyze - 拓扑候选预览（仅预览，执行属 M17）\n")
	}

	// Dynamically list enabled custom commands from StaticCatalog (never hardcoding names,
	// never exposing private rules, hidden backends, management endpoints, or text_only bodies).
	var (
		enabledCustomTest []migrate.StaticCommand
		enabledTextOnly   []migrate.StaticCommand
	)
	for _, sc := range s.catalog.Commands {
		if !sc.Enabled || sc.DuplicateName || sc.Blocked || sc.NormName == "" {
			continue
		}
		if sc.NormName == "test" || sc.NormName == "speed" || sc.NormName == "topo" || sc.NormName == "analyze" || isBasicBuiltinCommand(sc.NormName) || isDeferredBuiltinName(sc.NormName) {
			continue
		}
		if sc.HasRuleDecl {
			if sc.BoundRuleIsURL || sc.BoundRuleAmbiguous || sc.BoundRuleNotFound || sc.BoundRuleBlocked || sc.BoundTemplateIdx < 0 {
				continue
			}
			if s.catalog.Templates[sc.BoundTemplateIdx].Blocked {
				continue
			}
			enabledCustomTest = append(enabledCustomTest, sc)
		} else {
			enabledTextOnly = append(enabledTextOnly, sc)
		}
	}

	if len(enabledCustomTest) > 0 || len(enabledTextOnly) > 0 {
		b.WriteString("\n已启用配置指令：\n")
		for _, sc := range enabledCustomTest {
			pinTag := ""
			if sc.Pinned {
				pinTag = "（固定菜单项，不代表额外权限）"
			}
			fmt.Fprintf(&b, "• /%s - 自定义模板测试预览%s\n", sc.Name, pinTag)
		}
		for _, sc := range enabledTextOnly {
			fmt.Fprintf(&b, "• /%s - 静态文本说明指令\n", sc.Name)
		}
	}

	// Pick one real, currently enabled runnable syntax example.
	exampleCmd := "/speed"
	if len(enabledCustomTest) > 0 {
		exampleCmd = "/" + enabledCustomTest[0].Name
	}
	fmt.Fprintf(&b, "\n可运行语法示例：%s\n", exampleCmd)

	b.WriteString("\n能力边界说明：\n")
	if execMode {
		b.WriteString("• 当前已开放：基础查询、缺项补齐、受控读取与费用确认、共享调度与进度取消、基础延迟/下载结果 PNG 出图（缺本地有效中文字体或渲染受限时自动降级安全文字）及私聊 /status 任务找回。\n")
		b.WriteString("• 暂未开放：脚本/解锁/AI/完整拓扑与多后端同图对比（v0.3.5）、规则增删与 /re / /invite / /uspeed。\n")
	} else {
		b.WriteString("• 当前已开放：基础查询、M09 指令解析与候选预览、严格仅本人交互面板（翻页/选择/返回/确认预览/取消）。\n")
		b.WriteString("• 暂未开放：实际订阅读取与提交（M13）、基础结果图（M14）、脚本/解锁/AI/完整拓扑（v0.3.5）、规则增删与 /re / /invite / /uspeed。\n")
	}
	if actor.Scope.IsGroup() {
		if s.cfg.IsGroupAllowed(actor.Scope.ChatID) {
			b.WriteString("• 群聊范围：当前测试群仅允许脱敏公共预览，不接收私人规则、回复文档或订阅链接，请私聊发起敏感测试。\n")
		} else {
			b.WriteString("• 群聊范围：群聊测试默认关闭，请切换至本人私聊使用测试预览指令。\n")
		}
	}

	if notes := s.CompatNotes(); len(notes) > 0 {
		b.WriteByte('\n')
		for _, n := range notes {
			b.WriteString(n)
			b.WriteByte('\n')
		}
	}

	return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes)
}

func (s *Service) handleIDCommand(ctx context.Context, actor ExtractedActor) (string, bool, time.Duration) {
	// Live zero-time M07 lookup (never fails /id for guests; ensures live consistency).
	_, _ = s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})

	if actor.Identity.IsPrivateDM() {
		var b strings.Builder
		fmt.Fprintf(&b, "用户 ID：%s\n会话 ID：%s",
			access.FormatTelegramID(actor.Identity.UserID),
			access.FormatTelegramID(actor.Identity.ChatID))
		if threadID := actor.Scope.EffectiveThreadID(); threadID > 0 {
			fmt.Fprintf(&b, "\n话题 ID：%s", access.FormatTelegramID(threadID))
		}
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, b.String(), nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)
	}

	if actor.Scope.IsGroup() {
		var b strings.Builder
		fmt.Fprintf(&b, "群组 ID：%s\n", access.FormatTelegramID(actor.Scope.ChatID))
		if threadID := actor.Scope.EffectiveThreadID(); threadID > 0 {
			fmt.Fprintf(&b, "话题 ID：%s\n", access.FormatTelegramID(threadID))
		}
		b.WriteString("为保护个人隐私，群聊中不公开任何用户的个人 ID。请私聊本机器人发送 /id 查询本人 ID。")
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, b.String(), nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)
	}
	return store.TelegramUpdateOutcomeIgnored, true, 0
}

func (s *Service) handleVersionAboutCommand(ctx context.Context, actor ExtractedActor, normName string) (string, bool, time.Duration) {
	// Live zero-time M07 lookup (available to all personal actors without exposing private info).
	_, _ = s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})

	var b strings.Builder
	if normName == "version" {
		fmt.Fprintf(&b, "KoiGo 版本：%s\n", KoiGoBotAppVersion)
		b.WriteString("协议支持：Miaospeed API v1 / v2（正向 WebSocket；API v3 / 上行测速未开放）\n")
		if s.isExecutionEnabled() {
			b.WriteString("当前阶段：v0.3.4 Telegram Bot 完整闭环（受控执行、基础延迟/下载 PNG 出图与安全文字降级）")
		} else {
			b.WriteString("当前阶段：M12 Telegram Bot 基础接入、候选预览与严格会话控制")
		}
	} else {
		fmt.Fprintf(&b, "关于 KoiGo（%s）\n", KoiGoBotAppVersion)
		b.WriteString("KoiGo 是基于安全最小权限与受控执行设计的多后端测速控制服务。\n")
		b.WriteString("协议支持：Miaospeed API v1 / v2（正向 WebSocket，默认保护内容，禁止隐式认主与跨用户代操作）。\n")
		b.WriteString("开源许可摘要：项目依赖 Go 标准库（BSD-3-Clause）、golang.org/x/image（BSD-3-Clause）、modernc.org/sqlite（BSD-3-Clause）与 gopkg.in/yaml.v3（MIT / Apache-2.0）。")
	}
	_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, b.String(), nil, true, nil)
	return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)
}

func (s *Service) isEnabledUnboundTextOnlyCommand(normName string) bool {
	indices := s.catalog.CommandNameIndex[normName]
	if len(indices) != 1 {
		return false
	}
	sc := s.catalog.Commands[indices[0]]
	if !sc.Enabled || sc.DuplicateName || sc.Blocked || sc.HasRuleDecl {
		return false
	}
	switch sc.NormName {
	case "test", "speed", "topo", "analyze":
		return false
	}
	if isBasicBuiltinCommand(sc.NormName) || isDeferredBuiltinName(sc.NormName) {
		return false
	}
	return true
}

func (s *Service) handleM09Command(ctx context.Context, actor ExtractedActor, msg *Message, ext CommandExtraction) (string, bool, time.Duration) {
	// If `@ownbot?query` was supplied, pass verbatim to M09 Resolver so it rejects cleanly at Step 0
	// without mis-splitting and without touching M07/private rules.
	if ext.Head.HasTargetWithQuery {
		return s.resolveAndRespondM09(ctx, actor, msg.Text, command.ReplyContext{}, nil)
	}

	replyExt := ExtractReplyContextDetailed(msg)

	// Group privacy & allowlist enforcement (§2.3):
	// Group tests default OFF. Even in allowlisted test groups, require live personal M07 authorization
	// and NEVER accept private rules, reply documents, URLs, or uncertain sources in group.
	if actor.Scope.IsGroup() {
		if s.isEnabledUnboundTextOnlyCommand(ext.Head.NormName) {
			// Safe static text_only command does not read M07 or private rules; route via M09 TextReplyContent.
			return s.resolveAndRespondM09(ctx, actor, msg.Text, command.ReplyContext{}, nil)
		}

		if !s.cfg.IsGroupAllowed(actor.Scope.ChatID) {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"群聊测试默认关闭。请切换至本人私聊发送测试指令（本消息内容不会被复制或自动私发）。",
				nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}

		// Allowlisted test group: group allowlist / inviteGroup NEVER grants personal authorization!
		subj, authErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
		if authErr != nil {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"实时授权校验暂不可用，已按默认拒绝处理。",
				nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}
		if !subj.Exists || !subj.EffectiveUse {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"当前个人账号未获得一般使用授权（测试群白名单与邀请群资格均不授予个人测速权限）。",
				nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}

		// Never touch private rules, reply documents, URLs, or uncertain positional sources in group chats.
		if len(replyExt.Context.Candidates) > 0 || replyExt.RejectReason != "" || len(ext.PositionalArgs) > 0 {
			ownerID := subj.OwnerID
			recheck := func(recheckCtx context.Context) bool {
				if !s.cfg.IsGroupAllowed(actor.Scope.ChatID) {
					return false
				}
				reSubj, rErr := s.authorizer.ResolveSubject(recheckCtx, actor.Identity, time.Time{})
				return rErr == nil && reSubj.Exists && reSubj.EffectiveUse && reSubj.OwnerID == ownerID
			}
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"为保护隐私，群聊中不接收私人规则、回复文档、订阅链接或不确定来源的输入，也不展示私人规则列表。请切换至本人私聊重新发送（系统不会复制或自动私发此内容）。",
				nil, true, recheck)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}
	}

	// M13-R01: Invalid reply source reference (cross-author, cross-chat, cross-topic including 0 vs non-0,
	// inaccessible, invalid document, or empty reply) MUST be blocked cleanly and NEVER fall back to
	// positional arguments, private rules, URLs, or other candidates (0 getFile/download/sub/cvt calls).
	if replyExt.RejectReason != "" && !s.isEnabledUnboundTextOnlyCommand(ext.Head.NormName) {
		subj, authErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
		if authErr != nil {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"实时授权校验暂不可用，已按默认拒绝处理。", nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}
		if !subj.Exists || !subj.EffectiveUse {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"指令已阻断，未读取外部来源或创建测速任务：\n• 当前账号未获得有效使用授权（或授权已到期）。", nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}
		ownerID := subj.OwnerID
		recheck := func(recheckCtx context.Context) bool {
			reSubj, rErr := s.authorizer.ResolveSubject(recheckCtx, actor.Identity, time.Time{})
			return rErr == nil && reSubj.Exists && reSubj.EffectiveUse && reSubj.OwnerID == ownerID
		}
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
			"指令已阻断，未读取外部来源或创建测速任务：\n• "+replyExt.RejectText, nil, true, recheck)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
	}

	return s.resolveAndRespondM09(ctx, actor, msg.Text, replyExt.Context, replyExt.Docs)
}

func (s *Service) resolveAndRespondM09(
	ctx context.Context,
	actor ExtractedActor,
	rawText string,
	replyCtx command.ReplyContext,
	replyDocs map[string]Document,
) (string, bool, time.Duration) {
	// ALWAYS pass zero time.Time{} so M07/SQLite evaluates live UTC time inside transactions.
	plan := s.resolver.Resolve(ctx, command.ResolveInput{
		Actor:       actor.Identity,
		RawText:     rawText,
		Reply:       replyCtx,
		BotUsername: s.BotUser().Username,
		Now:         time.Time{},
	})
	defer plan.ClearSensitive()

	switch plan.Status() {
	case command.StatusIgnored:
		return store.TelegramUpdateOutcomeIgnored, true, 0

	case command.StatusTextOnly:
		body, ok := plan.TextReplyContent()
		plan.ClearSensitive()
		if !ok || strings.TrimSpace(body) == "" {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, "该文本指令未配置回复内容。", nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)
		}
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, truncateRunes(body, MaxMessageTextRunes), nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)

	case command.StatusBlocked, command.StatusUnsupported:
		preview := plan.Preview()
		plan.ClearSensitive()
		text := formatSanitizedPlanRejection(preview)
		var recheck func(context.Context) bool
		if preview.Status == command.StatusUnsupported && preview.OwnerID != "" && preview.Capabilities.Previewable {
			ownerID := preview.OwnerID
			recheck = func(recheckCtx context.Context) bool {
				if actor.Scope.IsGroup() && !s.cfg.IsGroupAllowed(actor.Scope.ChatID) {
					return false
				}
				reSubj, rErr := s.authorizer.ResolveSubject(recheckCtx, actor.Identity, time.Time{})
				return rErr == nil && reSubj.Exists && reSubj.EffectiveUse && reSubj.OwnerID == ownerID
			}
		}
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, text, nil, true, recheck)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)

	case command.StatusNeedsSelection, command.StatusCandidateReady:
		preview := plan.Preview()
		plan.ClearSensitive()
		var (
			dedupOutcome string
			err          error
		)
		if s.isExecutionEnabled() {
			_, dedupOutcome, err = s.createM13Session(ctx, actor, rawText, replyCtx, replyDocs, preview)
		} else {
			_, dedupOutcome, err = s.createPreviewSession(ctx, actor, preview)
		}
		if err == nil {
			if dedupOutcome != "" {
				return dedupOutcome, true, 0
			}
			return store.TelegramUpdateOutcomeCompleted, true, 0
		}
		if errors.Is(err, errSendSuppressed) {
			return store.TelegramUpdateOutcomeRejected, true, 0
		}
		if errors.Is(err, ErrServiceClosed) || errors.Is(err, context.Canceled) || s.isShuttingDown() {
			return "", false, 0
		}
		var psErr *panelSendError
		if errors.As(err, &psErr) && psErr != nil {
			s.logf("create session failed: %s", s.redactErr(psErr.err))
			return s.classifySendOutcome(psErr.err, store.TelegramUpdateOutcomeCompleted, psErr.retryAfter)
		}
		// Storage or local failure before send: do not advance cursor prematurely.
		s.logf("create session failed: %s", s.redactErr(err))
		return "", false, 0

	default:
		preview := plan.Preview()
		plan.ClearSensitive()
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope, formatSanitizedPlanRejection(preview), nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
	}
}

func formatSanitizedPlanRejection(preview command.PlanPreview) string {
	return formatSanitizedRejectionWithHeader(preview, "指令已阻断，未读取外部来源或创建测速任务：\n")
}

// formatSanitizedPrepareRejection is used AFTER s.admitter.Prepare has begun/attempted source
// reading (e.g. revocation during subscription fetch), so it accurately reports stopping without
// claiming no external source was read.
func formatSanitizedPrepareRejection(preview command.PlanPreview) string {
	return formatSanitizedRejectionWithHeader(preview, "已停止处理，未创建任务：\n")
}

func formatSanitizedRejectionWithHeader(preview command.PlanPreview, defaultHeader string) string {
	var b strings.Builder
	switch preview.Status {
	case command.StatusUnsupported:
		b.WriteString("当前阶段暂不支持执行该指令或选项：\n")
	default:
		b.WriteString(defaultHeader)
	}

	wrote := 0
	for _, d := range preview.Diagnostics {
		if d.Severity == "blocker" || d.Severity == "unsupported" {
			fmt.Fprintf(&b, "• %s\n", d.Message)
			wrote++
			if wrote >= 5 {
				break
			}
		}
	}
	if wrote == 0 {
		for _, d := range preview.Diagnostics {
			if d.Message != "" {
				fmt.Fprintf(&b, "• %s\n", d.Message)
				wrote++
				if wrote >= 3 {
					break
				}
			}
		}
	}
	if wrote == 0 {
		b.WriteString("• 指令不满足当前授权、配置或语法约束。")
	}
	return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes)
}
