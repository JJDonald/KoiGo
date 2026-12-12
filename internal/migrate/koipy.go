package migrate

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// KoipyDoc is the in-memory read-only IR parsed from a legacy Koipy config.yaml.
// It is strictly isolated from KoiGo's native v0.1/v0.2 config structures.
type KoipyDoc struct {
	Sections      []SectionSummary
	UnknownFields []UnknownEntry

	// Raw top-level section AST nodes (nil when absent).
	AdminNode        *yaml.Node
	UserNode         *yaml.Node
	BotNode          *yaml.Node
	CallbacksNode    *yaml.Node
	ImageNode        *yaml.Node
	LicenseNode      *yaml.Node
	LogLevel         StringField
	NetworkNode      *yaml.Node
	RulesNode        *yaml.Node
	RuntimeNode      *yaml.Node
	ScriptConfigNode *yaml.Node
	SlaveConfigNode  *yaml.Node
	SubconverterNode *yaml.Node
	SubscriptionNode *yaml.Node
	TranslationNode  *yaml.Node
	WebAPINode       *yaml.Node

	// M01 parsed foundational structures shared by M02-M05.
	Admins         []IdentityEntry
	Users          []IdentityEntry
	Bot            BotConfig
	Rules          []RuleConfig
	Runtime        RuntimeConfig
	SlaveConfig    SlaveConfigDoc
	ScriptConfig   ScriptConfigDoc
	Image          ImageConfig
	Translation    TranslationConfig
	Network        NetworkConfig
	Subconverter   SubconverterConfig
	Subscription   SubscriptionConfig
	Callbacks      CallbacksConfig
	WebAPI         WebAPIConfig
	LicensePresent bool
}

// IdentityKind classifies a parsed Koipy admin/user/group entry.
type IdentityKind string

const (
	IdentityInt64UID    IdentityKind = "uid_int64"
	IdentityInt64Group  IdentityKind = "group_int64"
	IdentityUsername    IdentityKind = "username"
	IdentityZero        IdentityKind = "zero"
	IdentityInvalid     IdentityKind = "invalid"
	IdentityNull        IdentityKind = "null"
	IdentityIntOverflow IdentityKind = "overflow"
)

// IdentityEntry holds one parsed admin/user/inviteGroup item in memory.
type IdentityEntry struct {
	Index    int
	Path     string
	Pos      Pos
	Kind     IdentityKind
	IntVal   int64
	RawStr   string // kept in memory only; never echoed
	NormUser string // lowercased username without leading '@'
	Quoted   bool
}

// BotConfig holds parsed `bot` settings and custom commands.
type BotConfig struct {
	Present        bool
	Null           bool
	Pos            Pos
	TokenPresent   bool
	APIIDPresent   bool
	APIHashPresent bool
	Proxy          StringField
	IPv6           BoolField
	StrictMode     BoolField
	AntiGroup      BoolField
	GuestMode      BoolField
	BypassMode     BoolField
	EchoLimit      Int64Field
	CacheTime      Int64Field
	InviteGroups   []IdentityEntry
	InvitePresent  bool
	Commands       []CommandConfig
	CommandsNode   *yaml.Node
}

// CommandConfig holds one `bot.commands` entry.
type CommandConfig struct {
	Index          int
	Path           string
	Pos            Pos
	Name           StringField
	Title          StringField
	Text           StringField
	Rule           StringField
	Enable         BoolField
	Pin            BoolField
	AttachToInvite BoolField
	MapKeyed       bool
}

// RuleConfig holds one parsed `rules` entry.
type RuleConfig struct {
	Index        int
	Path         string
	Pos          Pos
	Name         StringField
	URL          StringField
	Script       StringListField
	SlaveID      StringListField
	Owner        IdentityEntry
	OwnerPresent bool
	OwnerNull    bool
	OwnerPos     Pos
	Runtime      RuntimeConfig
	ShareApprove BoolField
	MapKeyed     bool
}

// RuntimeConfig holds runtime parameters at global, backend, or rule scope.
type RuntimeConfig struct {
	Present          bool
	Null             bool
	Pos              Pos
	PingURL          StringField
	SpeedFiles       StringListField
	DownloadURL      StringField
	SpeedNodes       Int64Field
	SpeedThreads     Int64Field
	Duration         Int64Field
	UserMaxDuration  Int64Field
	AdminMaxDuration Int64Field
	UserMaxThreads   Int64Field
	AdminMaxThreads  Int64Field
	Entrance         StringField
	IPStack          StringField
	Sort             StringField
	IncludeFilter    StringField
	ExcludeFilter    StringField
	Output           StringField
	Realtime         BoolField
	DisableSubCvt    BoolField
	ProtectContent   BoolField
	EnableDNSInject  BoolField
	DNSServers       StringListField
	STUNURL          StringField
	PingAverageOver  Int64Field
	TaskRetry        Int64Field
	TaskTimeout      Int64Field
	EnableUpload     BoolField
}

// SlaveConfigDoc holds `slaveConfig`.
type SlaveConfigDoc struct {
	Present           bool
	Null              bool
	Pos               Pos
	DefaultSlave      StringField
	DefaultInvoker    StringField
	DispatchMode      StringField
	NumSamples        Int64Field
	ShowStatusStyle   StringField
	AutoHideOnFailure BoolField
	ShowID            BoolField
	HealthPresent     bool
	Slaves            []SlaveEntry
}

// SlaveEntry holds one backend under `slaveConfig.slaves`.
type SlaveEntry struct {
	Index          int
	Path           string
	Pos            Pos
	ID             StringField
	Type           StringField
	Address        StringField
	Host           StringField
	Port           Int64Field
	PathField      StringField
	Token          StringField
	BuildToken     StringField
	Invoker        StringField
	APIVersion     Int64Field
	APIVersionRaw  StringField
	TLS            BoolField
	SkipCertVerify BoolField
	CACert         StringField
	ClientCert     StringField
	ClientKey      StringField
	HTTPProxy      StringField
	SOCKS5Proxy    StringField
	Proxy          StringField
	Hidden         BoolField
	Enable         BoolField
	Disabled       BoolField
	UploadCapable  BoolField
	CommentPresent bool
	Option         RuntimeConfig
	MapKeyed       bool
}

// ScriptConfigDoc holds `scriptConfig`.
type ScriptConfigDoc struct {
	Present bool
	Null    bool
	Pos     Pos
	Scripts []ScriptEntry
}

// ScriptEntry holds one script entry under `scriptConfig`.
type ScriptEntry struct {
	Index       int
	Path        string
	Pos         Pos
	Name        StringField
	Engine      StringField
	FilePath    StringField
	InlineCode  StringField
	Rank        Int64Field
	Enable      BoolField
	GeoFlag     BoolField
	Category    StringField
	FromGeoList bool
	MapKeyed    bool
}

// ImageConfig holds `image` theme/font/render/privacy settings.
type ImageConfig struct {
	Present        bool
	Null           bool
	Pos            Pos
	Font           StringField
	EmojiFont      StringField
	WatermarkFont  StringField
	Width          Int64Field
	Height         Int64Field
	FontSize       Int64Field
	MaxNodes       Int64Field
	PixelLimit     Int64Field
	StartColor     StringField
	EndColor       StringField
	Background     StringField
	SpeedUnit      StringField
	UnitBase       StringField
	Nightshift     BoolField
	Alpha          StringField
	Transparent    BoolField
	Realtime       BoolField
	Video          BoolField
	SaveLocal      BoolField
	ProtectContent BoolField
	HideIP         BoolField
	ShowFullIP     BoolField
	ColorEntries   []ColorEntry
}

// ColorEntry captures a named/custom color entry for hex/semantic validation.
type ColorEntry struct {
	Path  string
	Value StringField
}

// TranslationConfig holds `translation` language and custom resource files.
type TranslationConfig struct {
	Present   bool
	Null      bool
	Pos       Pos
	Lang      StringField
	Resources []TranslationResource
}

// TranslationResource holds one dynamic language key mapping in `translation.resources`.
type TranslationResource struct {
	Index      int
	Path       string
	Pos        Pos
	LangKey    string // kept in memory only; never echoed
	KeyQuoted  bool
	KeyWasBool bool
	FilePath   StringField
	InlineMap  bool
}

// NetworkConfig holds `network` settings.
type NetworkConfig struct {
	Present     bool
	Null        bool
	Pos         Pos
	HTTPProxy   StringField
	SOCKS5Proxy StringField
	UserAgent   StringField
	Timeout     Int64Field
	Retry       Int64Field
}

// SubconverterConfig holds `subconverter` settings.
type SubconverterConfig struct {
	Present  bool
	Null     bool
	Pos      Pos
	Enable   BoolField
	Disable  BoolField
	Backend  StringField
	Address  StringField
	Template StringField
	SubStore StringField
	Mode     StringField
}

// SubscriptionConfig holds `subscription` settings including age encryption & Sub-Store refs.
type SubscriptionConfig struct {
	Present           bool
	Null              bool
	Pos               Pos
	UserAgent         StringField
	Proxy             StringField
	CacheTime         Int64Field
	BlacklistCount    int
	SubStorePresent   bool
	SubStorePos       Pos
	AgePresent        bool
	AgeEnable         BoolField
	AgePublicPresent  bool
	AgePrivatePresent bool
	AgePos            Pos
}

// CallbacksConfig holds `callbacks` hook registrations.
type CallbacksConfig struct {
	Present       bool
	Null          bool
	Pos           Pos
	Enable        BoolField
	OnMessage     StringField
	OnPreSend     StringField
	OnResult      StringField
	Timeout       Int64Field
	FailOpen      BoolField
	SendRawConfig BoolField
}

// WebAPIConfig holds `webapi` settings.
type WebAPIConfig struct {
	Present         bool
	Null            bool
	Pos             Pos
	Enable          BoolField
	Host            StringField
	Port            Int64Field
	Password        StringField
	TLSEnable       BoolField
	TLSCert         StringField
	TLSKey          StringField
	AllowOrigins    StringListField
	PortalPresent   bool
	ExternalAuthRef bool
}

type sectionSpec struct {
	name        string
	aliases     []string
	disposition Disposition
	note        string
}

var topLevelSpecs = []sectionSpec{
	{name: "admin", disposition: DispositionNeedsTransform, note: "管理员身份列表，需无损转换为 KoiGo 主体与管理员角色"},
	{name: "user", disposition: DispositionNeedsTransform, note: "普通用户身份列表，需核对去重、群组边界与配额策略"},
	{name: "bot", disposition: DispositionNeedsTransform, note: "Telegram 机器人与自定义指令配置，本阶段仅离线核对不启动 Bot"},
	{name: "callbacks", disposition: DispositionUnverified, note: "外部 HTTP 回调依赖，需另行核实权限与最小字段投影边界"},
	{name: "image", disposition: DispositionNeedsTransform, note: "图片主题、字体与渲染选项，本阶段仅核对静态配置与资源路径"},
	{name: "license", disposition: DispositionIgnored, note: "旧版激活与许可证数据，明确不迁移且不回显"},
	{name: "log-level", aliases: []string{"log_level"}, disposition: DispositionSupported, note: "日志级别配置，可映射到 KoiGo 日志级别"},
	{name: "network", disposition: DispositionNeedsTransform, note: "网络代理与请求参数，需按组件边界拆分核对"},
	{name: "rules", disposition: DispositionNeedsTransform, note: "规则与私人订阅定义，需核对归属、大小写隔离与后端/脚本引用"},
	{name: "runtime", disposition: DispositionNeedsTransform, note: "全局默认运行参数，需区分默认值、用户上限、管理员上限与未支持项"},
	{name: "scriptConfig", disposition: DispositionNeedsTransform, note: "检测脚本与 GEO 项元数据，仅静态登记排序不执行脚本"},
	{name: "slaveConfig", disposition: DispositionSupported, note: "测速后端与调度配置，仅支持正向 Miaospeed API v1/v2"},
	{name: "subconverter", disposition: DispositionUnverified, note: "外部订阅转换器/Sub-Store 配置，本阶段不探测地址"},
	{name: "subscription", disposition: DispositionNeedsTransform, note: "订阅拉取、缓存与加密选项，本阶段不拉取订阅"},
	{name: "translation", disposition: DispositionNeedsTransform, note: "语言键与自定义语言包资源，需按资源根核对文件边界"},
	{name: "webapi", disposition: DispositionUnverified, note: "管理接口与门户入口配置，需核对鉴权、TLS 与外部授权来源"},
}

// ParseKoipyDoc parses a validated YAML root MappingNode into a read-only KoipyDoc IR (M01).
func ParseKoipyDoc(root *yaml.Node, col *Collector) *KoipyDoc {
	doc := &KoipyDoc{
		Sections: make([]SectionSummary, 0, len(topLevelSpecs)),
	}

	knownTop := make(map[string]bool, len(topLevelSpecs)+2)
	for _, spec := range topLevelSpecs {
		knownTop[spec.name] = true
		for _, al := range spec.aliases {
			knownTop[al] = true
		}

		res := LookupAliased(root, "$", "config", spec.name, spec.aliases, false, col)
		present := res.Found
		disp := spec.disposition
		note := spec.note
		if !present {
			note = "未配置（缺省）"
		}
		doc.Sections = append(doc.Sections, SectionSummary{
			Name:        spec.name,
			Present:     present,
			Disposition: disp,
			Note:        note,
		})
		if !present {
			continue
		}

		switch spec.name {
		case "admin":
			doc.AdminNode = res.ValNode
		case "user":
			doc.UserNode = res.ValNode
		case "bot":
			doc.BotNode = res.ValNode
		case "callbacks":
			doc.CallbacksNode = res.ValNode
		case "image":
			doc.ImageNode = res.ValNode
		case "license":
			doc.LicenseNode = res.ValNode
			doc.LicensePresent = !IsNullNode(res.ValNode)
			pos := NodePos(res.KeyNode)
			col.AddAt("license_ignored", SeverityInfo, "config", "license", pos.Line, pos.Column,
				"检测到旧版 license/激活配置段；KoiGo 不迁移旧激活数据，已安全忽略且不输出内容")
		case "log-level":
			doc.LogLevel = ReadStringField(res.ValNode, "config", "log-level", col)
			if doc.LogLevel.Present && !doc.LogLevel.Null && doc.LogLevel.Valid {
				lv := strings.ToLower(strings.TrimSpace(doc.LogLevel.Value))
				switch lv {
				case "debug", "info", "warn", "warning", "error", "fatal", "panic", "trace":
				case "":
					col.AddAt("log_level_empty", SeverityWarning, "config", "log-level", doc.LogLevel.Pos.Line, doc.LogLevel.Pos.Column,
						"log-level 为空字符串，将使用默认日志级别")
				default:
					col.AddAt("log_level_unknown", SeverityWarning, "config", "log-level", doc.LogLevel.Pos.Line, doc.LogLevel.Pos.Column,
						"log-level 取值不在标准日志级别集合内，迁移时需核对")
				}
			}
		case "network":
			doc.NetworkNode = res.ValNode
		case "rules":
			doc.RulesNode = res.ValNode
		case "runtime":
			doc.RuntimeNode = res.ValNode
		case "scriptConfig":
			doc.ScriptConfigNode = res.ValNode
		case "slaveConfig":
			doc.SlaveConfigNode = res.ValNode
		case "subconverter":
			doc.SubconverterNode = res.ValNode
		case "subscription":
			doc.SubscriptionNode = res.ValNode
		case "translation":
			doc.TranslationNode = res.ValNode
		case "webapi":
			doc.WebAPINode = res.ValNode
		}
	}

	// Retain unknown top-level fields in memory; emit warnings or security blockers.
	doc.UnknownFields = append(doc.UnknownFields, CollectUnknownFields(root, "$", "config", knownTop, col)...)

	// Parse each section structurally (preserving presence, null/0/false/empty distinctions,
	// aliases, dynamic keys, slaveid single/list, and unknown subfields).
	doc.Admins = parseIdentityList(doc.AdminNode, "admin", "identity", col)
	doc.Users = parseIdentityList(doc.UserNode, "user", "identity", col)
	doc.Bot = parseBotSection(doc.BotNode, col, &doc.UnknownFields)
	doc.Rules = parseRulesSection(doc.RulesNode, col, &doc.UnknownFields)
	doc.Runtime = parseRuntimeSection(doc.RuntimeNode, "runtime", "runtime", col, &doc.UnknownFields)
	doc.SlaveConfig = parseSlaveConfigSection(doc.SlaveConfigNode, col, &doc.UnknownFields)
	doc.ScriptConfig = parseScriptConfigSection(doc.ScriptConfigNode, col, &doc.UnknownFields)
	doc.Image = parseImageSection(doc.ImageNode, col, &doc.UnknownFields)
	doc.Translation = parseTranslationSection(doc.TranslationNode, col, &doc.UnknownFields)
	doc.Network = parseNetworkSection(doc.NetworkNode, col, &doc.UnknownFields)
	doc.Subconverter = parseSubconverterSection(doc.SubconverterNode, col, &doc.UnknownFields)
	doc.Subscription = parseSubscriptionSection(doc.SubscriptionNode, col, &doc.UnknownFields)
	doc.Callbacks = parseCallbacksSection(doc.CallbacksNode, col, &doc.UnknownFields)
	doc.WebAPI = parseWebAPISection(doc.WebAPINode, col, &doc.UnknownFields)

	return doc
}

func parseIdentityList(n *yaml.Node, path, scope string, col *Collector) []IdentityEntry {
	if n == nil {
		return nil
	}
	n = DerefAlias(n)
	if IsNullNode(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		if n.Kind == yaml.ScalarNode {
			// Accept single scalar gracefully with warning so we still check the identity.
			pos := NodePos(n)
			col.AddAt("identity_list_scalar", SeverityWarning, scope, path, pos.Line, pos.Column,
				"身份列表字段建议使用 YAML 数组而非单值标量")
			return []IdentityEntry{parseIdentityScalar(n, 0, fmt.Sprintf("%s[0]", path), scope, col)}
		}
		pos := NodePos(n)
		col.AddAt("field_type_invalid", SeverityBlocker, scope, path, pos.Line, pos.Column,
			"身份列表字段必须为 YAML 数组")
		return nil
	}
	out := make([]IdentityEntry, 0, len(n.Content))
	for i, elem := range n.Content {
		out = append(out, parseIdentityScalar(elem, i, fmt.Sprintf("%s[%d]", path, i), scope, col))
	}
	return out
}

func parseIdentityScalar(n *yaml.Node, idx int, path, scope string, col *Collector) IdentityEntry {
	n = DerefAlias(n)
	pos := NodePos(n)
	entry := IdentityEntry{Index: idx, Path: path, Pos: pos}
	if IsNullNode(n) {
		entry.Kind = IdentityNull
		col.AddAt("identity_null", SeverityWarning, scope, path, pos.Line, pos.Column,
			"身份条目为 null，无法识别有效主体")
		return entry
	}
	if n.Kind != yaml.ScalarNode {
		entry.Kind = IdentityInvalid
		col.AddAt("identity_invalid_type", SeverityBlocker, scope, path, pos.Line, pos.Column,
			"身份条目必须为整数 UID、负群号或用户名字符串")
		return entry
	}

	entry.Quoted = IsQuotedStyle(n.Style)
	entry.RawStr = n.Value
	trimmed := strings.TrimSpace(n.Value)
	if trimmed == "" {
		entry.Kind = IdentityInvalid
		col.AddAt("identity_empty", SeverityBlocker, scope, path, pos.Line, pos.Column,
			"身份条目为空字符串，无法识别有效主体")
		return entry
	}

	// Reject YAML float truncation for numeric identities.
	if !entry.Quoted && n.Tag == "!!float" {
		entry.Kind = IdentityInvalid
		col.AddAt("identity_float_precision_loss", SeverityBlocker, scope, path, pos.Line, pos.Column,
			"数字身份被解析为浮点数，存在精度丢失风险，拒绝接受")
		return entry
	}

	// Reject YAML bool as identity unless quoted.
	if !entry.Quoted && n.Tag == "!!bool" {
		entry.Kind = IdentityInvalid
		col.AddAt("identity_invalid_type", SeverityBlocker, scope, path, pos.Line, pos.Column,
			"身份条目解析为布尔值，请使用引号或有效数字/用户名")
		return entry
	}

	// Check if purely signed integer digits (unquoted int or quoted numeric ID).
	if isSignedDigits(trimmed) {
		iv, err := parseStrictInt64(trimmed)
		if err != nil {
			entry.Kind = IdentityIntOverflow
			col.AddAt("identity_int64_overflow", SeverityBlocker, scope, path, pos.Line, pos.Column,
				"数字身份超出有符号 64 位整数范围，拒绝截断")
			return entry
		}
		entry.IntVal = iv
		switch {
		case iv > 0:
			entry.Kind = IdentityInt64UID
		case iv < 0:
			entry.Kind = IdentityInt64Group
		default:
			entry.Kind = IdentityZero
			col.AddAt("identity_zero", SeverityBlocker, scope, path, pos.Line, pos.Column,
				"数字身份为 0，不是合法 Telegram UID 或群组 ID")
		}
		return entry
	}

	// Username string (optionally starting with '@').
	u := strings.TrimPrefix(trimmed, "@")
	if u == "" {
		entry.Kind = IdentityInvalid
		col.AddAt("identity_empty", SeverityBlocker, scope, path, pos.Line, pos.Column,
			"用户名身份缺少有效字符")
		return entry
	}
	entry.Kind = IdentityUsername
	entry.NormUser = strings.ToLower(u)
	return entry
}

func isSignedDigits(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' || s[0] == '+' {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseStrictInt64(s string) (int64, error) {
	if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	var neg bool
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	// Parse digit by digit to avoid any accidental base interpretation.
	var acc uint64
	const maxPos = uint64(1<<63 - 1)
	const maxNeg = uint64(1 << 63)
	limit := maxPos
	if neg {
		limit = maxNeg
	}
	for i := 0; i < len(s); i++ {
		d := uint64(s[i] - '0')
		if acc > (limit-d)/10 {
			return 0, fmt.Errorf("int64 overflow")
		}
		acc = acc*10 + d
	}
	if neg {
		if acc == maxNeg {
			return -1 << 63, nil
		}
		return -int64(acc), nil
	}
	return int64(acc), nil
}

func parseBotSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) BotConfig {
	var cfg BotConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityWarning, "command", "bot", cfg.Pos.Line, cfg.Pos.Column,
			"bot 配置段应为映射对象")
		return cfg
	}

	known := map[string]bool{
		"bot_token": true, "botToken": true, "token": true,
		"api_id": true, "apiId": true, "apiID": true,
		"api_hash": true, "apiHash": true,
		"proxy": true, "httpProxy": true, "http_proxy": true,
		"ipv6": true, "IPv6": true,
		"strictMode": true, "strict_mode": true,
		"antiGroup": true, "anti_group": true, "antigroup": true,
		"guestMode": true, "guest_mode": true,
		"bypass": true, "bypassMode": true, "bypass_mode": true,
		"echoLimit": true, "echo_limit": true,
		"cacheTime": true, "cache_time": true,
		"inviteGroup": true, "invite_group": true, "inviteGroups": true, "invite_groups": true,
		"commands":  true,
		"parseMode": true, "parse_mode": true,
		"resetCommands": true, "reset_commands": true,
		"scriptText": true, "script_text": true,
		"bar": true, "bleft": true, "bright": true, "bspace": true, "bitem": true,
	}

	if r := LookupAliased(n, "bot", "command", "bot_token", []string{"botToken", "token"}, true, col); r.Found && !IsNullNode(r.ValNode) {
		cfg.TokenPresent = true
	}
	if r := LookupAliased(n, "bot", "command", "api_id", []string{"apiId", "apiID"}, false, col); r.Found && !IsNullNode(r.ValNode) {
		cfg.APIIDPresent = true
	}
	if r := LookupAliased(n, "bot", "command", "api_hash", []string{"apiHash"}, true, col); r.Found && !IsNullNode(r.ValNode) {
		cfg.APIHashPresent = true
	}
	if r := LookupAliased(n, "bot", "command", "proxy", []string{"httpProxy", "http_proxy"}, false, col); r.Found {
		cfg.Proxy = ReadStringField(r.ValNode, "command", "bot.proxy", col)
	}
	if r := LookupAliased(n, "bot", "command", "ipv6", []string{"IPv6"}, false, col); r.Found {
		cfg.IPv6 = ReadBoolField(r.ValNode, "command", "bot.ipv6", false, col)
	}
	if r := LookupAliased(n, "bot", "identity", "strictMode", []string{"strict_mode"}, true, col); r.Found {
		cfg.StrictMode = ReadBoolField(r.ValNode, "identity", "bot.strictMode", true, col)
	}
	if r := LookupAliased(n, "bot", "identity", "antiGroup", []string{"anti_group", "antigroup"}, true, col); r.Found {
		cfg.AntiGroup = ReadBoolField(r.ValNode, "identity", "bot.antiGroup", true, col)
	}
	if r := LookupAliased(n, "bot", "command", "guestMode", []string{"guest_mode"}, false, col); r.Found {
		v := DerefAlias(r.ValNode)
		if v != nil && v.Kind == yaml.MappingNode {
			if en, enVal, ok := FindMapValue(v, "enable"); ok {
				_ = en
				cfg.GuestMode = ReadBoolField(enVal, "command", "bot.guestMode.enable", false, col)
			} else {
				cfg.GuestMode = BoolField{FieldState: FieldState{Present: true, Pos: NodePos(v)}, Value: true, Valid: true}
			}
		} else {
			cfg.GuestMode = ReadBoolField(r.ValNode, "command", "bot.guestMode", false, col)
		}
	}
	if r := LookupAliased(n, "bot", "command", "bypass", []string{"bypassMode", "bypass_mode"}, false, col); r.Found {
		v := DerefAlias(r.ValNode)
		if v != nil && v.Kind == yaml.MappingNode {
			if _, enVal, ok := FindMapValue(v, "enable"); ok {
				cfg.BypassMode = ReadBoolField(enVal, "command", "bot.bypass.enable", false, col)
			} else {
				cfg.BypassMode = BoolField{FieldState: FieldState{Present: true, Pos: NodePos(v)}, Value: true, Valid: true}
			}
		} else {
			cfg.BypassMode = ReadBoolField(r.ValNode, "command", "bot.bypass", false, col)
		}
	}
	if r := LookupAliased(n, "bot", "command", "echoLimit", []string{"echo_limit"}, false, col); r.Found {
		cfg.EchoLimit = ReadInt64Field(r.ValNode, "command", "bot.echoLimit", col)
	}
	if r := LookupAliased(n, "bot", "command", "cacheTime", []string{"cache_time"}, false, col); r.Found {
		cfg.CacheTime = ReadInt64Field(r.ValNode, "command", "bot.cacheTime", col)
	}
	if r := LookupAliased(n, "bot", "identity", "inviteGroup", []string{"invite_group", "inviteGroups", "invite_groups"}, true, col); r.Found {
		cfg.InvitePresent = true
		cfg.InviteGroups = parseIdentityList(r.ValNode, "bot.inviteGroup", "identity", col)
	}
	if _, cmdVal, ok := FindMapValue(n, "commands"); ok {
		cfg.CommandsNode = cmdVal
		cfg.Commands = parseCommands(cmdVal, col, unknowns)
	}

	*unknowns = append(*unknowns, CollectUnknownFields(n, "bot", "command", known, col)...)
	return cfg
}

func parseCommands(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) []CommandConfig {
	if n == nil {
		return nil
	}
	n = DerefAlias(n)
	if IsNullNode(n) {
		return nil
	}
	knownCmd := map[string]bool{
		"name": true, "title": true, "text": true, "rule": true,
		"enable": true, "pin": true,
		"attachToInvite": true, "attach_to_invite": true,
	}

	parseOne := func(idx int, m *yaml.Node, mapKeyNode *yaml.Node) CommandConfig {
		cPath := fmt.Sprintf("bot.commands[%d]", idx)
		m = DerefAlias(m)
		pos := NodePos(m)
		if mapKeyNode != nil {
			pos = NodePos(mapKeyNode)
		}
		cmd := CommandConfig{
			Index:    idx,
			Path:     cPath,
			Pos:      pos,
			MapKeyed: mapKeyNode != nil,
		}
		if mapKeyNode != nil {
			cmd.Name = ReadStringField(mapKeyNode, "command", cPath+".name", col)
		}
		if IsNullNode(m) {
			return cmd
		}
		if m.Kind != yaml.MappingNode {
			col.AddAt("field_type_invalid", SeverityWarning, "command", cPath, pos.Line, pos.Column,
				"自定义指令条目必须为映射对象")
			return cmd
		}
		if _, v, ok := FindMapValue(m, "name"); ok {
			cmd.Name = ReadStringField(v, "command", cPath+".name", col)
		}
		if _, v, ok := FindMapValue(m, "title"); ok {
			cmd.Title = ReadStringField(v, "command", cPath+".title", col)
		}
		if _, v, ok := FindMapValue(m, "text"); ok {
			cmd.Text = ReadStringField(v, "command", cPath+".text", col)
		}
		if _, v, ok := FindMapValue(m, "rule"); ok {
			cmd.Rule = ReadStringField(v, "command", cPath+".rule", col)
		}
		if _, v, ok := FindMapValue(m, "enable"); ok {
			cmd.Enable = ReadBoolField(v, "command", cPath+".enable", false, col)
		}
		if _, v, ok := FindMapValue(m, "pin"); ok {
			cmd.Pin = ReadBoolField(v, "command", cPath+".pin", false, col)
		}
		if r := LookupAliased(m, cPath, "command", "attachToInvite", []string{"attach_to_invite"}, false, col); r.Found {
			cmd.AttachToInvite = ReadBoolField(r.ValNode, "command", cPath+".attachToInvite", false, col)
		}
		*unknowns = append(*unknowns, CollectUnknownFields(m, cPath, "command", knownCmd, col)...)
		return cmd
	}

	switch n.Kind {
	case yaml.SequenceNode:
		out := make([]CommandConfig, 0, len(n.Content))
		for i, elem := range n.Content {
			out = append(out, parseOne(i, elem, nil))
		}
		return out
	case yaml.MappingNode:
		entries := MappingEntries(n)
		out := make([]CommandConfig, 0, len(entries))
		for _, e := range entries {
			out = append(out, parseOne(e.Index, e.Val, e.Key))
		}
		return out
	default:
		pos := NodePos(n)
		col.AddAt("field_type_invalid", SeverityWarning, "command", "bot.commands", pos.Line, pos.Column,
			"bot.commands 应为 YAML 数组或映射")
		return nil
	}
}

func parseRulesSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) []RuleConfig {
	if n == nil {
		return nil
	}
	n = DerefAlias(n)
	if IsNullNode(n) {
		return nil
	}

	knownRule := map[string]bool{
		"name": true, "url": true, "script": true, "scripts": true,
		"slaveid": true, "slaveId": true, "slave_id": true,
		"owner": true, "runtime": true,
		"allowSharedCommand": true, "allow_shared_command": true,
	}

	parseOne := func(idx int, m *yaml.Node, mapKeyNode *yaml.Node) RuleConfig {
		rPath := fmt.Sprintf("rules[%d]", idx)
		m = DerefAlias(m)
		pos := NodePos(m)
		if mapKeyNode != nil {
			pos = NodePos(mapKeyNode)
		}
		rule := RuleConfig{
			Index:    idx,
			Path:     rPath,
			Pos:      pos,
			MapKeyed: mapKeyNode != nil,
		}
		if mapKeyNode != nil {
			rule.Name = ReadStringField(mapKeyNode, "rule", rPath+".name", col)
		}
		if IsNullNode(m) {
			return rule
		}
		if m.Kind != yaml.MappingNode {
			col.AddAt("field_type_invalid", SeverityWarning, "rule", rPath, pos.Line, pos.Column,
				"规则条目必须为映射对象")
			return rule
		}
		if _, v, ok := FindMapValue(m, "name"); ok {
			rule.Name = ReadStringField(v, "rule", rPath+".name", col)
		}
		if _, v, ok := FindMapValue(m, "url"); ok {
			rule.URL = ReadStringField(v, "rule", rPath+".url", col)
		}
		if r := LookupAliased(m, rPath, "rule", "script", []string{"scripts"}, false, col); r.Found {
			rule.Script = ReadStringOrListField(r.ValNode, "rule", rPath+".script", col)
		}
		if r := LookupAliased(m, rPath, "rule", "slaveid", []string{"slaveId", "slave_id"}, false, col); r.Found {
			rule.SlaveID = ReadStringOrListField(r.ValNode, "rule", rPath+".slaveid", col)
		}
		if k, v, ok := FindMapValue(m, "owner"); ok {
			rule.OwnerPresent = true
			rule.OwnerPos = NodePos(k)
			if IsNullNode(v) {
				rule.OwnerNull = true
			} else {
				rule.Owner = parseIdentityScalar(v, 0, rPath+".owner", "rule", col)
			}
		}
		if _, v, ok := FindMapValue(m, "runtime"); ok {
			rule.Runtime = parseRuntimeSection(v, rPath+".runtime", "runtime", col, unknowns)
		}
		if r := LookupAliased(m, rPath, "rule", "allowSharedCommand", []string{"allow_shared_command"}, true, col); r.Found {
			rule.ShareApprove = ReadBoolField(r.ValNode, "rule", rPath+".allowSharedCommand", true, col)
		}
		*unknowns = append(*unknowns, CollectUnknownFields(m, rPath, "rule", knownRule, col)...)
		return rule
	}

	switch n.Kind {
	case yaml.SequenceNode:
		out := make([]RuleConfig, 0, len(n.Content))
		for i, elem := range n.Content {
			out = append(out, parseOne(i, elem, nil))
		}
		return out
	case yaml.MappingNode:
		entries := MappingEntries(n)
		out := make([]RuleConfig, 0, len(entries))
		for _, e := range entries {
			out = append(out, parseOne(e.Index, e.Val, e.Key))
		}
		return out
	default:
		pos := NodePos(n)
		col.AddAt("field_type_invalid", SeverityWarning, "rule", "rules", pos.Line, pos.Column,
			"rules 配置段应为 YAML 数组或映射")
		return nil
	}
}

func parseRuntimeSection(n *yaml.Node, path, scope string, col *Collector, unknowns *[]UnknownEntry) RuntimeConfig {
	var cfg RuntimeConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityWarning, scope, path, cfg.Pos.Line, cfg.Pos.Column,
			"runtime 运行参数段应为映射对象")
		return cfg
	}

	known := map[string]bool{
		"pingURL": true, "pingUrl": true, "ping_url": true, "pingAddress": true, "ping_address": true,
		"speedFiles": true, "speed_files": true,
		"downloadURL": true, "downloadUrl": true, "download_url": true,
		"speedNodes": true, "speed_nodes": true,
		"speedThreads": true, "speed_threads": true, "downloadThreading": true, "download_threading": true, "threads": true,
		"duration": true, "downloadDuration": true, "download_duration": true,
		"maxDuration": true, "userMaxDuration": true, "user_max_duration": true,
		"adminMaxDuration": true, "admin_max_duration": true,
		"maxThreads": true, "userMaxThreads": true, "user_max_threads": true,
		"adminMaxThreads": true, "admin_max_threads": true,
		"entrance": true, "ipstack": true, "ipStack": true, "ip_stack": true,
		"sort":          true,
		"includeFilter": true, "include_filter": true,
		"excludeFilter": true, "exclude_filter": true,
		"output": true, "realtime": true,
		"disableSubCvt": true, "disable_sub_cvt": true, "disableSubcvt": true,
		"protectContent": true, "protect_content": true,
		"enableDNSInject": true, "enable_dns_inject": true,
		"dnsServers": true, "dns_servers": true, "dns": true,
		"stunURL": true, "stunUrl": true, "stun_url": true,
		"pingAverageOver": true, "ping_average_over": true,
		"taskRetry": true, "task_retry": true, "retry": true,
		"taskTimeout": true, "task_timeout": true, "task_timeout_ms": true, "timeout": true,
		"enableUpload": true, "enable_upload": true, "upload": true,
	}

	if r := LookupAliased(n, path, scope, "pingURL", []string{"pingUrl", "ping_url", "pingAddress", "ping_address"}, false, col); r.Found {
		cfg.PingURL = ReadStringField(r.ValNode, scope, path+".pingURL", col)
	}
	if r := LookupAliased(n, path, scope, "speedFiles", []string{"speed_files"}, false, col); r.Found {
		cfg.SpeedFiles = ReadStringOrListField(r.ValNode, scope, path+".speedFiles", col)
	}
	if r := LookupAliased(n, path, scope, "downloadURL", []string{"downloadUrl", "download_url"}, false, col); r.Found {
		cfg.DownloadURL = ReadStringField(r.ValNode, scope, path+".downloadURL", col)
	}
	if r := LookupAliased(n, path, scope, "speedNodes", []string{"speed_nodes"}, false, col); r.Found {
		cfg.SpeedNodes = ReadInt64Field(r.ValNode, scope, path+".speedNodes", col)
	}
	if r := LookupAliased(n, path, scope, "speedThreads", []string{"speed_threads", "downloadThreading", "download_threading", "threads"}, false, col); r.Found {
		cfg.SpeedThreads = ReadInt64Field(r.ValNode, scope, path+".speedThreads", col)
	}
	if r := LookupAliased(n, path, scope, "duration", []string{"downloadDuration", "download_duration"}, false, col); r.Found {
		cfg.Duration = ReadInt64Field(r.ValNode, scope, path+".duration", col)
	}
	if r := LookupAliased(n, path, scope, "userMaxDuration", []string{"user_max_duration", "maxDuration"}, true, col); r.Found {
		cfg.UserMaxDuration = ReadInt64Field(r.ValNode, scope, path+".userMaxDuration", col)
	}
	if r := LookupAliased(n, path, scope, "adminMaxDuration", []string{"admin_max_duration"}, true, col); r.Found {
		cfg.AdminMaxDuration = ReadInt64Field(r.ValNode, scope, path+".adminMaxDuration", col)
	}
	if r := LookupAliased(n, path, scope, "userMaxThreads", []string{"user_max_threads", "maxThreads"}, true, col); r.Found {
		cfg.UserMaxThreads = ReadInt64Field(r.ValNode, scope, path+".userMaxThreads", col)
	}
	if r := LookupAliased(n, path, scope, "adminMaxThreads", []string{"admin_max_threads"}, true, col); r.Found {
		cfg.AdminMaxThreads = ReadInt64Field(r.ValNode, scope, path+".adminMaxThreads", col)
	}
	if _, v, ok := FindMapValue(n, "entrance"); ok {
		cfg.Entrance = ReadStringField(v, scope, path+".entrance", col)
	}
	if r := LookupAliased(n, path, scope, "ipstack", []string{"ipStack", "ip_stack"}, false, col); r.Found {
		cfg.IPStack = ReadStringField(r.ValNode, scope, path+".ipstack", col)
	}
	if _, v, ok := FindMapValue(n, "sort"); ok {
		cfg.Sort = ReadStringField(v, scope, path+".sort", col)
	}
	if r := LookupAliased(n, path, scope, "includeFilter", []string{"include_filter"}, false, col); r.Found {
		cfg.IncludeFilter = ReadStringField(r.ValNode, scope, path+".includeFilter", col)
	}
	if r := LookupAliased(n, path, scope, "excludeFilter", []string{"exclude_filter"}, false, col); r.Found {
		cfg.ExcludeFilter = ReadStringField(r.ValNode, scope, path+".excludeFilter", col)
	}
	if _, v, ok := FindMapValue(n, "output"); ok {
		cfg.Output = ReadStringField(v, scope, path+".output", col)
	}
	if _, v, ok := FindMapValue(n, "realtime"); ok {
		cfg.Realtime = ReadBoolField(v, scope, path+".realtime", false, col)
	}
	if r := LookupAliased(n, path, scope, "disableSubCvt", []string{"disable_sub_cvt", "disableSubcvt"}, false, col); r.Found {
		cfg.DisableSubCvt = ReadBoolField(r.ValNode, scope, path+".disableSubCvt", false, col)
	}
	if r := LookupAliased(n, path, scope, "protectContent", []string{"protect_content"}, false, col); r.Found {
		cfg.ProtectContent = ReadBoolField(r.ValNode, scope, path+".protectContent", false, col)
	}
	if r := LookupAliased(n, path, scope, "enableDNSInject", []string{"enable_dns_inject"}, false, col); r.Found {
		cfg.EnableDNSInject = ReadBoolField(r.ValNode, scope, path+".enableDNSInject", false, col)
	}
	if r := LookupAliased(n, path, scope, "dnsServers", []string{"dns_servers", "dns"}, false, col); r.Found {
		cfg.DNSServers = ReadStringOrListField(r.ValNode, scope, path+".dnsServers", col)
	}
	if r := LookupAliased(n, path, scope, "stunURL", []string{"stunUrl", "stun_url"}, false, col); r.Found {
		cfg.STUNURL = ReadStringField(r.ValNode, scope, path+".stunURL", col)
	}
	if r := LookupAliased(n, path, scope, "pingAverageOver", []string{"ping_average_over"}, false, col); r.Found {
		cfg.PingAverageOver = ReadInt64Field(r.ValNode, scope, path+".pingAverageOver", col)
	}
	if r := LookupAliased(n, path, scope, "taskRetry", []string{"task_retry", "retry"}, false, col); r.Found {
		cfg.TaskRetry = ReadInt64Field(r.ValNode, scope, path+".taskRetry", col)
	}
	if r := LookupAliased(n, path, scope, "taskTimeout", []string{"task_timeout", "task_timeout_ms", "timeout"}, false, col); r.Found {
		cfg.TaskTimeout = ReadInt64Field(r.ValNode, scope, path+".taskTimeout", col)
	}
	if r := LookupAliased(n, path, scope, "enableUpload", []string{"enable_upload", "upload"}, true, col); r.Found {
		cfg.EnableUpload = ReadBoolField(r.ValNode, scope, path+".enableUpload", true, col)
	}

	*unknowns = append(*unknowns, CollectUnknownFields(n, path, scope, known, col)...)
	return cfg
}

func parseSlaveConfigSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) SlaveConfigDoc {
	var cfg SlaveConfigDoc
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityBlocker, "backend", "slaveConfig", cfg.Pos.Line, cfg.Pos.Column,
			"slaveConfig 配置段应为映射对象")
		return cfg
	}

	known := map[string]bool{
		"slaves":       true,
		"defaultSlave": true, "default_slave": true,
		"defaultInvoker": true, "default_invoker": true, "invoker": true,
		"dispatch": true, "dispatchMode": true, "dispatch_mode": true, "scheduleMode": true, "schedule_mode": true, "multiSlaveMode": true, "mode": true,
		"health":     true,
		"numSamples": true, "num_samples": true,
		"showStatusStyle": true, "show_status_style": true,
		"autoHideOnFailure": true, "auto_hide_on_failure": true,
		"showID": true, "showId": true, "show_id": true,
		"geoClustering": true, "geo_clustering": true,
	}

	if r := LookupAliased(n, "slaveConfig", "backend", "defaultSlave", []string{"default_slave"}, false, col); r.Found {
		cfg.DefaultSlave = ReadStringField(r.ValNode, "backend", "slaveConfig.defaultSlave", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "defaultInvoker", []string{"default_invoker", "invoker"}, false, col); r.Found {
		cfg.DefaultInvoker = ReadStringField(r.ValNode, "backend", "slaveConfig.defaultInvoker", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "dispatchMode", []string{"dispatch", "dispatch_mode", "scheduleMode", "schedule_mode", "multiSlaveMode", "mode"}, false, col); r.Found {
		cfg.DispatchMode = ReadStringField(r.ValNode, "backend", "slaveConfig.dispatchMode", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "numSamples", []string{"num_samples"}, false, col); r.Found {
		cfg.HealthPresent = true
		cfg.NumSamples = ReadInt64Field(r.ValNode, "backend", "slaveConfig.numSamples", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "showStatusStyle", []string{"show_status_style"}, false, col); r.Found {
		cfg.HealthPresent = true
		cfg.ShowStatusStyle = ReadStringField(r.ValNode, "backend", "slaveConfig.showStatusStyle", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "autoHideOnFailure", []string{"auto_hide_on_failure"}, false, col); r.Found {
		cfg.HealthPresent = true
		cfg.AutoHideOnFailure = ReadBoolField(r.ValNode, "backend", "slaveConfig.autoHideOnFailure", false, col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "showID", []string{"showId", "show_id"}, false, col); r.Found {
		cfg.HealthPresent = true
		cfg.ShowID = ReadBoolField(r.ValNode, "backend", "slaveConfig.showID", false, col)
	}
	if _, hv, ok := FindMapValue(n, "health"); ok {
		hv = DerefAlias(hv)
		if !IsNullNode(hv) && hv.Kind == yaml.MappingNode {
			cfg.HealthPresent = true
			knownHealth := map[string]bool{
				"numSamples": true, "num_samples": true,
				"showStatusStyle": true, "show_status_style": true,
				"autoHideOnFailure": true, "auto_hide_on_failure": true,
				"showID": true, "showId": true, "show_id": true,
			}
			if r := LookupAliased(hv, "slaveConfig.health", "backend", "numSamples", []string{"num_samples"}, false, col); r.Found {
				cfg.NumSamples = ReadInt64Field(r.ValNode, "backend", "slaveConfig.health.numSamples", col)
			}
			if r := LookupAliased(hv, "slaveConfig.health", "backend", "showStatusStyle", []string{"show_status_style"}, false, col); r.Found {
				cfg.ShowStatusStyle = ReadStringField(r.ValNode, "backend", "slaveConfig.health.showStatusStyle", col)
			}
			if r := LookupAliased(hv, "slaveConfig.health", "backend", "autoHideOnFailure", []string{"auto_hide_on_failure"}, false, col); r.Found {
				cfg.AutoHideOnFailure = ReadBoolField(r.ValNode, "backend", "slaveConfig.health.autoHideOnFailure", false, col)
			}
			if r := LookupAliased(hv, "slaveConfig.health", "backend", "showID", []string{"showId", "show_id"}, false, col); r.Found {
				cfg.ShowID = ReadBoolField(r.ValNode, "backend", "slaveConfig.health.showID", false, col)
			}
			*unknowns = append(*unknowns, CollectUnknownFields(hv, "slaveConfig.health", "backend", knownHealth, col)...)
		}
	}

	if _, sv, ok := FindMapValue(n, "slaves"); ok {
		cfg.Slaves = parseSlavesList(sv, col, unknowns)
	}

	*unknowns = append(*unknowns, CollectUnknownFields(n, "slaveConfig", "backend", known, col)...)
	return cfg
}

func parseSlavesList(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) []SlaveEntry {
	if n == nil {
		return nil
	}
	n = DerefAlias(n)
	if IsNullNode(n) {
		return nil
	}

	knownSlave := map[string]bool{
		"id": true, "name": true, "comment": true, "remark": true,
		"type": true, "mode": true, "protocol": true,
		"address": true, "addr": true, "host": true, "port": true,
		"path":  true,
		"token": true, "buildtoken": true, "buildToken": true, "build_token": true,
		"invoker":    true,
		"apiVersion": true, "api_version": true, "version": true,
		"tls":            true,
		"skipCertVerify": true, "skip_cert_verify": true, "insecure": true, "insecureSkipVerify": true, "insecure_skip_verify": true,
		"ca": true, "caCert": true, "caCertPath": true, "ca_cert": true, "ca_cert_path": true,
		"clientCert": true, "client_cert": true, "clientCertPath": true, "client_cert_path": true, "cert": true,
		"clientKey": true, "client_key": true, "clientKeyPath": true, "client_key_path": true, "key": true,
		"proxy": true, "httpProxy": true, "http_proxy": true, "socks5Proxy": true, "socks5_proxy": true,
		"hidden": true, "enable": true, "disabled": true,
		"upload": true, "uploadCapable": true, "upload_capable": true, "enableUpload": true, "enable_upload": true,
		"option": true, "options": true, "runtime": true,
		"downloadURL": true, "downloadUrl": true, "download_url": true,
	}

	parseOne := func(idx int, m *yaml.Node, mapKeyNode *yaml.Node) SlaveEntry {
		sPath := fmt.Sprintf("slaveConfig.slaves[%d]", idx)
		m = DerefAlias(m)
		pos := NodePos(m)
		if mapKeyNode != nil {
			pos = NodePos(mapKeyNode)
		}
		se := SlaveEntry{
			Index:    idx,
			Path:     sPath,
			Pos:      pos,
			MapKeyed: mapKeyNode != nil,
		}
		if mapKeyNode != nil {
			se.ID = ReadStringField(mapKeyNode, "backend", sPath+".id", col)
		}
		if IsNullNode(m) {
			return se
		}
		if m.Kind != yaml.MappingNode {
			col.AddAt("field_type_invalid", SeverityBlocker, "backend", sPath, pos.Line, pos.Column,
				"后端配置条目必须为映射对象")
			return se
		}
		if _, v, ok := FindMapValue(m, "id"); ok {
			se.ID = ReadStringField(v, "backend", sPath+".id", col)
		}
		if _, v, ok := FindMapValue(m, "comment"); ok && !IsNullNode(v) {
			se.CommentPresent = true
		}
		if _, v, ok := FindMapValue(m, "remark"); ok && !IsNullNode(v) {
			se.CommentPresent = true
		}
		if r := LookupAliased(m, sPath, "backend", "type", []string{"mode", "protocol"}, false, col); r.Found {
			se.Type = ReadStringField(r.ValNode, "backend", sPath+".type", col)
		}
		if r := LookupAliased(m, sPath, "backend", "address", []string{"addr"}, false, col); r.Found {
			se.Address = ReadStringField(r.ValNode, "backend", sPath+".address", col)
		}
		if _, v, ok := FindMapValue(m, "host"); ok {
			se.Host = ReadStringField(v, "backend", sPath+".host", col)
		}
		if _, v, ok := FindMapValue(m, "port"); ok {
			se.Port = ReadInt64Field(v, "backend", sPath+".port", col)
		}
		if _, v, ok := FindMapValue(m, "path"); ok {
			se.PathField = ReadStringField(v, "backend", sPath+".path", col)
		}
		if _, v, ok := FindMapValue(m, "token"); ok {
			se.Token = ReadStringField(v, "backend", sPath+".token", col)
		}
		if r := LookupAliased(m, sPath, "backend", "buildtoken", []string{"buildToken", "build_token"}, true, col); r.Found {
			se.BuildToken = ReadStringField(r.ValNode, "backend", sPath+".buildtoken", col)
		}
		if _, v, ok := FindMapValue(m, "invoker"); ok {
			se.Invoker = ReadStringField(v, "backend", sPath+".invoker", col)
		}
		if r := LookupAliased(m, sPath, "backend", "apiVersion", []string{"api_version", "version"}, true, col); r.Found {
			v := DerefAlias(r.ValNode)
			if v != nil && v.Kind == yaml.ScalarNode && !IsNullNode(v) {
				if isSignedDigits(strings.TrimSpace(v.Value)) {
					se.APIVersion = ReadInt64Field(v, "backend", sPath+".apiVersion", col)
				} else {
					se.APIVersionRaw = ReadStringField(v, "backend", sPath+".apiVersion", col)
				}
			} else if IsNullNode(v) {
				se.APIVersion = Int64Field{FieldState: FieldState{Present: true, Null: true, Pos: NodePos(v)}, Valid: true}
			}
		}
		if _, v, ok := FindMapValue(m, "tls"); ok {
			v = DerefAlias(v)
			if v != nil && v.Kind == yaml.MappingNode {
				knownTLS := map[string]bool{
					"enable": true, "enabled": true,
					"skipCertVerify": true, "skip_cert_verify": true, "insecure": true, "insecureSkipVerify": true,
					"ca": true, "caCert": true, "ca_cert": true, "caCertPath": true, "ca_cert_path": true,
					"clientCert": true, "client_cert": true, "cert": true,
					"clientKey": true, "client_key": true, "key": true,
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "enable", []string{"enabled"}, true, col); r.Found {
					se.TLS = ReadBoolField(r.ValNode, "backend", sPath+".tls.enable", true, col)
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "skipCertVerify", []string{"skip_cert_verify", "insecure", "insecureSkipVerify"}, true, col); r.Found {
					se.SkipCertVerify = ReadBoolField(r.ValNode, "backend", sPath+".tls.skipCertVerify", true, col)
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "ca", []string{"caCert", "ca_cert", "caCertPath", "ca_cert_path"}, true, col); r.Found {
					se.CACert = ReadStringField(r.ValNode, "backend", sPath+".tls.ca", col)
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "clientCert", []string{"client_cert", "cert"}, true, col); r.Found {
					se.ClientCert = ReadStringField(r.ValNode, "backend", sPath+".tls.clientCert", col)
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "clientKey", []string{"client_key", "key"}, true, col); r.Found {
					se.ClientKey = ReadStringField(r.ValNode, "backend", sPath+".tls.clientKey", col)
				}
				*unknowns = append(*unknowns, CollectUnknownFields(v, sPath+".tls", "backend", knownTLS, col)...)
			} else {
				se.TLS = ReadBoolField(v, "backend", sPath+".tls", true, col)
			}
		}
		if r := LookupAliased(m, sPath, "backend", "skipCertVerify", []string{"skip_cert_verify", "insecure", "insecureSkipVerify", "insecure_skip_verify"}, true, col); r.Found {
			se.SkipCertVerify = ReadBoolField(r.ValNode, "backend", sPath+".skipCertVerify", true, col)
		}
		if r := LookupAliased(m, sPath, "backend", "ca", []string{"caCert", "caCertPath", "ca_cert", "ca_cert_path"}, true, col); r.Found {
			se.CACert = ReadStringField(r.ValNode, "backend", sPath+".ca", col)
		}
		if r := LookupAliased(m, sPath, "backend", "clientCert", []string{"client_cert", "clientCertPath", "client_cert_path", "cert"}, true, col); r.Found {
			se.ClientCert = ReadStringField(r.ValNode, "backend", sPath+".clientCert", col)
		}
		if r := LookupAliased(m, sPath, "backend", "clientKey", []string{"client_key", "clientKeyPath", "client_key_path", "key"}, true, col); r.Found {
			se.ClientKey = ReadStringField(r.ValNode, "backend", sPath+".clientKey", col)
		}
		if _, v, ok := FindMapValue(m, "proxy"); ok {
			se.Proxy = ReadStringField(v, "backend", sPath+".proxy", col)
		}
		if r := LookupAliased(m, sPath, "backend", "httpProxy", []string{"http_proxy"}, false, col); r.Found {
			se.HTTPProxy = ReadStringField(r.ValNode, "backend", sPath+".httpProxy", col)
		}
		if r := LookupAliased(m, sPath, "backend", "socks5Proxy", []string{"socks5_proxy"}, false, col); r.Found {
			se.SOCKS5Proxy = ReadStringField(r.ValNode, "backend", sPath+".socks5Proxy", col)
		}
		if _, v, ok := FindMapValue(m, "hidden"); ok {
			se.Hidden = ReadBoolField(v, "backend", sPath+".hidden", false, col)
		}
		if _, v, ok := FindMapValue(m, "enable"); ok {
			se.Enable = ReadBoolField(v, "backend", sPath+".enable", false, col)
		}
		if _, v, ok := FindMapValue(m, "disabled"); ok {
			se.Disabled = ReadBoolField(v, "backend", sPath+".disabled", false, col)
		}
		if r := LookupAliased(m, sPath, "backend", "upload", []string{"uploadCapable", "upload_capable", "enableUpload", "enable_upload"}, true, col); r.Found {
			se.UploadCapable = ReadBoolField(r.ValNode, "backend", sPath+".upload", true, col)
		}
		if r := LookupAliased(m, sPath, "backend", "option", []string{"options", "runtime"}, false, col); r.Found {
			se.Option = parseRuntimeSection(r.ValNode, sPath+".option", "runtime", col, unknowns)
		}
		if r := LookupAliased(m, sPath, "backend", "downloadURL", []string{"downloadUrl", "download_url"}, false, col); r.Found {
			dl := ReadStringField(r.ValNode, "runtime", sPath+".downloadURL", col)
			if !se.Option.DownloadURL.Present {
				se.Option.DownloadURL = dl
			} else if se.Option.DownloadURL.Value != dl.Value {
				col.AddAt("alias_conflict", SeverityWarning, "runtime", sPath+".downloadURL", dl.Pos.Line, dl.Pos.Column,
					"后端顶层与 option 中的 downloadURL 取值冲突，需人工确认唯一生效值")
			}
		}

		*unknowns = append(*unknowns, CollectUnknownFields(m, sPath, "backend", knownSlave, col)...)
		return se
	}

	switch n.Kind {
	case yaml.SequenceNode:
		out := make([]SlaveEntry, 0, len(n.Content))
		for i, elem := range n.Content {
			out = append(out, parseOne(i, elem, nil))
		}
		return out
	case yaml.MappingNode:
		entries := MappingEntries(n)
		out := make([]SlaveEntry, 0, len(entries))
		for _, e := range entries {
			out = append(out, parseOne(e.Index, e.Val, e.Key))
		}
		return out
	default:
		pos := NodePos(n)
		col.AddAt("field_type_invalid", SeverityBlocker, "backend", "slaveConfig.slaves", pos.Line, pos.Column,
			"slaveConfig.slaves 应为 YAML 数组或映射")
		return nil
	}
}

func parseScriptConfigSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) ScriptConfigDoc {
	var cfg ScriptConfigDoc
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}

	parseEntry := func(idx int, basePath string, m *yaml.Node, mapKey *yaml.Node, fromGeo bool) ScriptEntry {
		sPath := fmt.Sprintf("%s[%d]", basePath, idx)
		m = DerefAlias(m)
		pos := NodePos(m)
		if mapKey != nil {
			pos = NodePos(mapKey)
		}
		se := ScriptEntry{
			Index:       idx,
			Path:        sPath,
			Pos:         pos,
			FromGeoList: fromGeo,
			MapKeyed:    mapKey != nil,
		}
		if mapKey != nil {
			se.Name = ReadStringField(mapKey, "script", sPath+".name", col)
		}
		if IsNullNode(m) {
			return se
		}
		if m.Kind != yaml.MappingNode {
			col.AddAt("field_type_invalid", SeverityBlocker, "script", sPath, pos.Line, pos.Column,
				"脚本配置条目必须为映射对象")
			return se
		}
		knownScript := map[string]bool{
			"name": true, "id": true,
			"type": true, "kind": true, "engine": true, "runtime": true,
			"path": true, "file": true, "scriptPath": true, "script_path": true,
			"content": true, "code": true, "inline": true, "script": true,
			"rank": true, "order": true,
			"enable": true, "enabled": true,
			"geo": true, "isGeo": true, "is_geo": true, "category": true,
		}
		if r := LookupAliased(m, sPath, "script", "name", []string{"id"}, false, col); r.Found {
			se.Name = ReadStringField(r.ValNode, "script", sPath+".name", col)
		}
		if r := LookupAliased(m, sPath, "script", "type", []string{"kind", "engine", "runtime"}, false, col); r.Found {
			se.Engine = ReadStringField(r.ValNode, "script", sPath+".type", col)
		}
		if r := LookupAliased(m, sPath, "script", "path", []string{"file", "scriptPath", "script_path"}, false, col); r.Found {
			se.FilePath = ReadStringField(r.ValNode, "script", sPath+".path", col)
		}
		if r := LookupAliased(m, sPath, "script", "content", []string{"code", "inline", "script"}, false, col); r.Found {
			se.InlineCode = ReadStringField(r.ValNode, "script", sPath+".content", col)
		}
		if r := LookupAliased(m, sPath, "script", "rank", []string{"order"}, false, col); r.Found {
			se.Rank = ReadInt64Field(r.ValNode, "script", sPath+".rank", col)
		}
		if r := LookupAliased(m, sPath, "script", "enable", []string{"enabled"}, false, col); r.Found {
			se.Enable = ReadBoolField(r.ValNode, "script", sPath+".enable", false, col)
		}
		if r := LookupAliased(m, sPath, "script", "geo", []string{"isGeo", "is_geo"}, false, col); r.Found {
			se.GeoFlag = ReadBoolField(r.ValNode, "script", sPath+".geo", false, col)
		}
		if _, v, ok := FindMapValue(m, "category"); ok {
			se.Category = ReadStringField(v, "script", sPath+".category", col)
		}
		*unknowns = append(*unknowns, CollectUnknownFields(m, sPath, "script", knownScript, col)...)
		return se
	}

	appendCollection := func(coll *yaml.Node, basePath string, fromGeo bool) {
		coll = DerefAlias(coll)
		if IsNullNode(coll) {
			return
		}
		switch coll.Kind {
		case yaml.SequenceNode:
			for i, elem := range coll.Content {
				cfg.Scripts = append(cfg.Scripts, parseEntry(i, basePath, elem, nil, fromGeo))
			}
		case yaml.MappingNode:
			for _, e := range MappingEntries(coll) {
				cfg.Scripts = append(cfg.Scripts, parseEntry(e.Index, basePath, e.Val, e.Key, fromGeo))
			}
		default:
			pos := NodePos(coll)
			col.AddAt("field_type_invalid", SeverityWarning, "script", basePath, pos.Line, pos.Column,
				"脚本列表字段应为 YAML 数组或映射")
		}
	}

	switch n.Kind {
	case yaml.SequenceNode:
		appendCollection(n, "scriptConfig", false)
	case yaml.MappingNode:
		knownTop := map[string]bool{
			"scripts": true, "items": true, "addons": true,
			"geo": true, "geoip": true,
			"enable": true,
		}
		if r := LookupAliased(n, "scriptConfig", "script", "scripts", []string{"items", "addons"}, false, col); r.Found {
			appendCollection(r.ValNode, "scriptConfig.scripts", false)
		}
		if r := LookupAliased(n, "scriptConfig", "script", "geoip", []string{"geo"}, false, col); r.Found {
			appendCollection(r.ValNode, "scriptConfig.geoip", true)
		}
		*unknowns = append(*unknowns, CollectUnknownFields(n, "scriptConfig", "script", knownTop, col)...)
	default:
		col.AddAt("field_type_invalid", SeverityWarning, "script", "scriptConfig", cfg.Pos.Line, cfg.Pos.Column,
			"scriptConfig 配置段应为 YAML 映射或数组")
	}

	return cfg
}

func parseImageSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) ImageConfig {
	var cfg ImageConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityWarning, "theme", "image", cfg.Pos.Line, cfg.Pos.Column,
			"image 配置段应为映射对象")
		return cfg
	}

	known := map[string]bool{
		"font": true, "fontPath": true, "font_path": true,
		"emojiFont": true, "emoji_font": true,
		"width": true, "height": true, "fontSize": true, "font_size": true,
		"maxNodes": true, "max_nodes": true, "pixelLimit": true, "pixel_limit": true,
		"start_color": true, "start-color": true, "startColor": true,
		"end_color": true, "end-color": true, "endColor": true,
		"background": true, "bgColor": true, "bg_color": true,
		"color": true, "colors": true, "theme": true, "watermark": true,
		"speedUnit": true, "speed_unit": true, "unit": true,
		"unitBase": true, "unit_base": true,
		"nightshift": true, "nightShift": true, "night_shift": true,
		"alpha": true, "transparent": true,
		"realtime": true, "video": true,
		"saveLocal": true, "save_local": true,
		"protectContent": true, "protect_content": true,
		"hideIP": true, "hide_ip": true, "maskIP": true, "mask_ip": true,
		"showFullIP": true, "show_full_ip": true,
		"title": true, "logo": true, "compress": true, "emoji": true, "gradient": true,
	}

	if r := LookupAliased(n, "image", "resource", "font", []string{"fontPath", "font_path"}, false, col); r.Found {
		cfg.Font = ReadStringField(r.ValNode, "resource", "image.font", col)
	}
	if r := LookupAliased(n, "image", "resource", "emojiFont", []string{"emoji_font"}, false, col); r.Found {
		cfg.EmojiFont = ReadStringField(r.ValNode, "resource", "image.emojiFont", col)
	}
	if _, v, ok := FindMapValue(n, "width"); ok {
		cfg.Width = ReadInt64Field(v, "theme", "image.width", col)
	}
	if _, v, ok := FindMapValue(n, "height"); ok {
		cfg.Height = ReadInt64Field(v, "theme", "image.height", col)
	}
	if r := LookupAliased(n, "image", "theme", "fontSize", []string{"font_size"}, false, col); r.Found {
		cfg.FontSize = ReadInt64Field(r.ValNode, "theme", "image.fontSize", col)
	}
	if r := LookupAliased(n, "image", "theme", "maxNodes", []string{"max_nodes"}, false, col); r.Found {
		cfg.MaxNodes = ReadInt64Field(r.ValNode, "theme", "image.maxNodes", col)
	}
	if r := LookupAliased(n, "image", "theme", "pixelLimit", []string{"pixel_limit"}, false, col); r.Found {
		cfg.PixelLimit = ReadInt64Field(r.ValNode, "theme", "image.pixelLimit", col)
	}
	if r := LookupAliased(n, "image", "theme", "start_color", []string{"start-color", "startColor"}, false, col); r.Found {
		cfg.StartColor = ReadStringField(r.ValNode, "theme", "image.start_color", col)
		cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: "image.start_color", Value: cfg.StartColor})
	}
	if r := LookupAliased(n, "image", "theme", "end_color", []string{"end-color", "endColor"}, false, col); r.Found {
		cfg.EndColor = ReadStringField(r.ValNode, "theme", "image.end_color", col)
		cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: "image.end_color", Value: cfg.EndColor})
	}
	if r := LookupAliased(n, "image", "theme", "background", []string{"bgColor", "bg_color"}, false, col); r.Found {
		cfg.Background = ReadStringField(r.ValNode, "theme", "image.background", col)
		cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: "image.background", Value: cfg.Background})
	}
	if r := LookupAliased(n, "image", "theme", "speedUnit", []string{"speed_unit", "unit"}, false, col); r.Found {
		cfg.SpeedUnit = ReadStringField(r.ValNode, "theme", "image.speedUnit", col)
	}
	if r := LookupAliased(n, "image", "theme", "unitBase", []string{"unit_base"}, false, col); r.Found {
		cfg.UnitBase = ReadStringField(r.ValNode, "theme", "image.unitBase", col)
	}
	if r := LookupAliased(n, "image", "theme", "nightshift", []string{"nightShift", "night_shift"}, false, col); r.Found {
		cfg.Nightshift = ReadBoolField(r.ValNode, "theme", "image.nightshift", false, col)
	}
	if _, v, ok := FindMapValue(n, "alpha"); ok {
		cfg.Alpha = ReadStringField(v, "theme", "image.alpha", col)
	}
	if _, v, ok := FindMapValue(n, "transparent"); ok {
		cfg.Transparent = ReadBoolField(v, "theme", "image.transparent", false, col)
	}
	if _, v, ok := FindMapValue(n, "realtime"); ok {
		cfg.Realtime = ReadBoolField(v, "theme", "image.realtime", false, col)
	}
	if _, v, ok := FindMapValue(n, "video"); ok {
		cfg.Video = ReadBoolField(v, "theme", "image.video", false, col)
	}
	if r := LookupAliased(n, "image", "theme", "saveLocal", []string{"save_local"}, false, col); r.Found {
		cfg.SaveLocal = ReadBoolField(r.ValNode, "theme", "image.saveLocal", false, col)
	}
	if r := LookupAliased(n, "image", "theme", "protectContent", []string{"protect_content"}, false, col); r.Found {
		cfg.ProtectContent = ReadBoolField(r.ValNode, "theme", "image.protectContent", false, col)
	}
	if r := LookupAliased(n, "image", "theme", "hideIP", []string{"hide_ip", "maskIP", "mask_ip"}, true, col); r.Found {
		cfg.HideIP = ReadBoolField(r.ValNode, "theme", "image.hideIP", true, col)
	}
	if r := LookupAliased(n, "image", "theme", "showFullIP", []string{"show_full_ip"}, true, col); r.Found {
		cfg.ShowFullIP = ReadBoolField(r.ValNode, "theme", "image.showFullIP", true, col)
	}
	if _, wm, ok := FindMapValue(n, "watermark"); ok {
		wm = DerefAlias(wm)
		if !IsNullNode(wm) && wm.Kind == yaml.MappingNode {
			if r := LookupAliased(wm, "image.watermark", "resource", "font", []string{"fontPath", "font_path"}, false, col); r.Found {
				cfg.WatermarkFont = ReadStringField(r.ValNode, "resource", "image.watermark.font", col)
			}
			if _, cv, ok := FindMapValue(wm, "color"); ok {
				sf := ReadStringField(cv, "theme", "image.watermark.color", col)
				cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: "image.watermark.color", Value: sf})
			}
		}
	}
	if r := LookupAliased(n, "image", "theme", "color", []string{"colors"}, false, col); r.Found {
		cm := DerefAlias(r.ValNode)
		if !IsNullNode(cm) && cm.Kind == yaml.MappingNode {
			// Check nested end_color/end-color and start_color/start-color aliases inside image.color.
			if er := LookupAliased(cm, "image.color", "theme", "end_color", []string{"end-color", "endColor"}, false, col); er.Found {
				sf := ReadStringField(er.ValNode, "theme", "image.color.end_color", col)
				cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: "image.color.end_color", Value: sf})
			}
			if sr := LookupAliased(cm, "image.color", "theme", "start_color", []string{"start-color", "startColor"}, false, col); sr.Found {
				sf := ReadStringField(sr.ValNode, "theme", "image.color.start_color", col)
				cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: "image.color.start_color", Value: sf})
			}
			for _, e := range MappingEntries(cm) {
				if e.Key == nil {
					continue
				}
				k := e.Key.Value
				if k == "end_color" || k == "end-color" || k == "endColor" || k == "start_color" || k == "start-color" || k == "startColor" {
					continue
				}
				v := DerefAlias(e.Val)
				if v != nil && v.Kind == yaml.ScalarNode && !IsNullNode(v) {
					sf := ReadStringField(v, "theme", fmt.Sprintf("image.color[%d]", e.Index), col)
					cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: fmt.Sprintf("image.color[%d]", e.Index), Value: sf})
				}
			}
		}
	}
	if _, th, ok := FindMapValue(n, "theme"); ok {
		th = DerefAlias(th)
		if !IsNullNode(th) && th.Kind == yaml.MappingNode {
			if er := LookupAliased(th, "image.theme", "theme", "end_color", []string{"end-color", "endColor"}, false, col); er.Found {
				sf := ReadStringField(er.ValNode, "theme", "image.theme.end_color", col)
				cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: "image.theme.end_color", Value: sf})
			}
			if sr := LookupAliased(th, "image.theme", "theme", "start_color", []string{"start-color", "startColor"}, false, col); sr.Found {
				sf := ReadStringField(sr.ValNode, "theme", "image.theme.start_color", col)
				cfg.ColorEntries = append(cfg.ColorEntries, ColorEntry{Path: "image.theme.start_color", Value: sf})
			}
		}
	}

	*unknowns = append(*unknowns, CollectUnknownFields(n, "image", "theme", known, col)...)
	return cfg
}

func parseTranslationSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) TranslationConfig {
	var cfg TranslationConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityWarning, "translation", "translation", cfg.Pos.Line, cfg.Pos.Column,
			"translation 配置段应为映射对象")
		return cfg
	}

	known := map[string]bool{
		"lang": true, "language": true,
		"resources": true, "files": true,
	}

	if r := LookupAliased(n, "translation", "translation", "lang", []string{"language"}, false, col); r.Found {
		cfg.Lang = ReadStringField(r.ValNode, "translation", "translation.lang", col)
	}
	if r := LookupAliased(n, "translation", "translation", "resources", []string{"files"}, false, col); r.Found {
		rm := DerefAlias(r.ValNode)
		if !IsNullNode(rm) {
			if rm.Kind != yaml.MappingNode {
				pos := NodePos(rm)
				col.AddAt("field_type_invalid", SeverityWarning, "translation", "translation.resources", pos.Line, pos.Column,
					"translation.resources 应为语言代码到资源路径的映射")
			} else {
				for _, e := range MappingEntries(rm) {
					if e.Key == nil {
						continue
					}
					rPath := fmt.Sprintf("translation.resources[%d]", e.Index)
					tr := TranslationResource{
						Index:      e.Index,
						Path:       rPath,
						Pos:        NodePos(e.Key),
						LangKey:    e.Key.Value,
						KeyQuoted:  IsQuotedStyle(e.Key.Style),
						KeyWasBool: !IsQuotedStyle(e.Key.Style) && e.Key.Tag == "!!bool",
					}
					if tr.KeyWasBool {
						col.AddAt("translation_lang_key_bool", SeverityWarning, "translation", rPath, tr.Pos.Line, tr.Pos.Column,
							"语言键未加引号且被解析为布尔值，请使用引号包裹语言代码")
					}
					v := DerefAlias(e.Val)
					if v != nil && v.Kind == yaml.MappingNode {
						tr.InlineMap = true
					} else {
						tr.FilePath = ReadStringField(v, "translation", rPath, col)
					}
					cfg.Resources = append(cfg.Resources, tr)
				}
			}
		}
	}

	*unknowns = append(*unknowns, CollectUnknownFields(n, "translation", "translation", known, col)...)
	return cfg
}

func parseNetworkSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) NetworkConfig {
	var cfg NetworkConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityWarning, "config", "network", cfg.Pos.Line, cfg.Pos.Column,
			"network 配置段应为映射对象")
		return cfg
	}
	known := map[string]bool{
		"httpProxy": true, "http_proxy": true, "proxy": true,
		"socks5Proxy": true, "socks5_proxy": true,
		"userAgent": true, "user_agent": true, "ua": true,
		"timeout": true, "retry": true,
	}
	if r := LookupAliased(n, "network", "config", "httpProxy", []string{"http_proxy", "proxy"}, false, col); r.Found {
		cfg.HTTPProxy = ReadStringField(r.ValNode, "config", "network.httpProxy", col)
	}
	if r := LookupAliased(n, "network", "config", "socks5Proxy", []string{"socks5_proxy"}, false, col); r.Found {
		cfg.SOCKS5Proxy = ReadStringField(r.ValNode, "config", "network.socks5Proxy", col)
	}
	if r := LookupAliased(n, "network", "config", "userAgent", []string{"user_agent", "ua"}, false, col); r.Found {
		cfg.UserAgent = ReadStringField(r.ValNode, "config", "network.userAgent", col)
	}
	if _, v, ok := FindMapValue(n, "timeout"); ok {
		cfg.Timeout = ReadInt64Field(v, "config", "network.timeout", col)
	}
	if _, v, ok := FindMapValue(n, "retry"); ok {
		cfg.Retry = ReadInt64Field(v, "config", "network.retry", col)
	}
	*unknowns = append(*unknowns, CollectUnknownFields(n, "network", "config", known, col)...)
	return cfg
}

func parseSubconverterSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) SubconverterConfig {
	var cfg SubconverterConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityWarning, "external", "subconverter", cfg.Pos.Line, cfg.Pos.Column,
			"subconverter 配置段应为映射对象")
		return cfg
	}
	known := map[string]bool{
		"enable": true, "enabled": true, "disable": true, "disabled": true,
		"backend": true, "type": true, "mode": true,
		"address": true, "url": true, "host": true,
		"template": true, "remoteConfig": true, "remote_config": true,
		"substore": true, "subStore": true, "sub_store": true,
		"params": true, "defaultParams": true, "default_params": true,
	}
	if r := LookupAliased(n, "subconverter", "external", "enable", []string{"enabled"}, false, col); r.Found {
		cfg.Enable = ReadBoolField(r.ValNode, "external", "subconverter.enable", false, col)
	}
	if r := LookupAliased(n, "subconverter", "external", "disable", []string{"disabled"}, false, col); r.Found {
		cfg.Disable = ReadBoolField(r.ValNode, "external", "subconverter.disable", false, col)
	}
	if r := LookupAliased(n, "subconverter", "external", "backend", []string{"type", "mode"}, false, col); r.Found {
		cfg.Backend = ReadStringField(r.ValNode, "external", "subconverter.backend", col)
	}
	if r := LookupAliased(n, "subconverter", "external", "address", []string{"url", "host"}, false, col); r.Found {
		cfg.Address = ReadStringField(r.ValNode, "external", "subconverter.address", col)
	}
	if r := LookupAliased(n, "subconverter", "external", "template", []string{"remoteConfig", "remote_config"}, false, col); r.Found {
		cfg.Template = ReadStringField(r.ValNode, "external", "subconverter.template", col)
	}
	if r := LookupAliased(n, "subconverter", "external", "substore", []string{"subStore", "sub_store"}, false, col); r.Found {
		v := DerefAlias(r.ValNode)
		if v != nil && v.Kind == yaml.ScalarNode {
			cfg.SubStore = ReadStringField(v, "external", "subconverter.substore", col)
		} else if v != nil && !IsNullNode(v) {
			cfg.SubStore = StringField{FieldState: FieldState{Present: true, Pos: NodePos(v)}, Value: "<mapping>", Valid: true}
		}
	}
	*unknowns = append(*unknowns, CollectUnknownFields(n, "subconverter", "external", known, col)...)
	return cfg
}

func parseSubscriptionSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) SubscriptionConfig {
	var cfg SubscriptionConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityWarning, "external", "subscription", cfg.Pos.Line, cfg.Pos.Column,
			"subscription 配置段应为映射对象")
		return cfg
	}
	known := map[string]bool{
		"userAgent": true, "user_agent": true, "ua": true,
		"proxy": true, "httpProxy": true, "http_proxy": true,
		"cacheTime": true, "cache_time": true,
		"blacklist": true, "domainBlacklist": true, "domain_blacklist": true,
		"substore": true, "subStore": true, "sub_store": true, "fixedSubStore": true, "fixed_substore": true,
		"age": true,
	}
	if r := LookupAliased(n, "subscription", "external", "userAgent", []string{"user_agent", "ua"}, false, col); r.Found {
		cfg.UserAgent = ReadStringField(r.ValNode, "external", "subscription.userAgent", col)
	}
	if r := LookupAliased(n, "subscription", "external", "proxy", []string{"httpProxy", "http_proxy"}, false, col); r.Found {
		cfg.Proxy = ReadStringField(r.ValNode, "external", "subscription.proxy", col)
	}
	if r := LookupAliased(n, "subscription", "external", "cacheTime", []string{"cache_time"}, false, col); r.Found {
		cfg.CacheTime = ReadInt64Field(r.ValNode, "external", "subscription.cacheTime", col)
	}
	if r := LookupAliased(n, "subscription", "external", "blacklist", []string{"domainBlacklist", "domain_blacklist"}, true, col); r.Found {
		bl := DerefAlias(r.ValNode)
		if bl != nil && bl.Kind == yaml.SequenceNode {
			cfg.BlacklistCount = len(bl.Content)
		}
	}
	if r := LookupAliased(n, "subscription", "external", "substore", []string{"subStore", "sub_store", "fixedSubStore", "fixed_substore"}, false, col); r.Found {
		if !IsNullNode(r.ValNode) {
			cfg.SubStorePresent = true
			cfg.SubStorePos = NodePos(r.KeyNode)
		}
	}
	if k, av, ok := FindMapValue(n, "age"); ok {
		av = DerefAlias(av)
		if !IsNullNode(av) {
			cfg.AgePresent = true
			cfg.AgePos = NodePos(k)
			if av.Kind == yaml.MappingNode {
				knownAge := map[string]bool{
					"enable": true, "enabled": true,
					"publicKey": true, "public_key": true, "recipient": true,
					"privateKey": true, "private_key": true, "identity": true,
				}
				if er := LookupAliased(av, "subscription.age", "external", "enable", []string{"enabled"}, false, col); er.Found {
					cfg.AgeEnable = ReadBoolField(er.ValNode, "external", "subscription.age.enable", false, col)
				}
				if pr := LookupAliased(av, "subscription.age", "external", "publicKey", []string{"public_key", "recipient"}, false, col); pr.Found && !IsNullNode(pr.ValNode) {
					cfg.AgePublicPresent = true
				}
				if kr := LookupAliased(av, "subscription.age", "external", "privateKey", []string{"private_key", "identity"}, true, col); kr.Found && !IsNullNode(kr.ValNode) {
					cfg.AgePrivatePresent = true
				}
				*unknowns = append(*unknowns, CollectUnknownFields(av, "subscription.age", "external", knownAge, col)...)
			}
		}
	}
	*unknowns = append(*unknowns, CollectUnknownFields(n, "subscription", "external", known, col)...)
	return cfg
}

func parseCallbacksSection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) CallbacksConfig {
	var cfg CallbacksConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityBlocker, "callbacks", "callbacks", cfg.Pos.Line, cfg.Pos.Column,
			"callbacks 配置段应为映射对象")
		return cfg
	}
	known := map[string]bool{
		"enable": true, "enabled": true,
		"onMessage": true, "on_message": true,
		"onPreSend": true, "on_pre_send": true,
		"onResult": true, "on_result": true,
		"timeout":  true,
		"failOpen": true, "fail_open": true,
		"sendRawConfig": true, "send_raw_config": true,
	}
	if r := LookupAliased(n, "callbacks", "callbacks", "enable", []string{"enabled"}, true, col); r.Found {
		cfg.Enable = ReadBoolField(r.ValNode, "callbacks", "callbacks.enable", true, col)
	}
	if r := LookupAliased(n, "callbacks", "callbacks", "onMessage", []string{"on_message"}, true, col); r.Found {
		cfg.OnMessage = ReadStringField(r.ValNode, "callbacks", "callbacks.onMessage", col)
	}
	if r := LookupAliased(n, "callbacks", "callbacks", "onPreSend", []string{"on_pre_send"}, true, col); r.Found {
		cfg.OnPreSend = ReadStringField(r.ValNode, "callbacks", "callbacks.onPreSend", col)
	}
	if r := LookupAliased(n, "callbacks", "callbacks", "onResult", []string{"on_result"}, true, col); r.Found {
		cfg.OnResult = ReadStringField(r.ValNode, "callbacks", "callbacks.onResult", col)
	}
	if _, v, ok := FindMapValue(n, "timeout"); ok {
		cfg.Timeout = ReadInt64Field(v, "callbacks", "callbacks.timeout", col)
	}
	if r := LookupAliased(n, "callbacks", "callbacks", "failOpen", []string{"fail_open"}, true, col); r.Found {
		cfg.FailOpen = ReadBoolField(r.ValNode, "callbacks", "callbacks.failOpen", true, col)
	}
	if r := LookupAliased(n, "callbacks", "callbacks", "sendRawConfig", []string{"send_raw_config"}, true, col); r.Found {
		cfg.SendRawConfig = ReadBoolField(r.ValNode, "callbacks", "callbacks.sendRawConfig", true, col)
	}
	*unknowns = append(*unknowns, CollectUnknownFields(n, "callbacks", "callbacks", known, col)...)
	return cfg
}

func parseWebAPISection(n *yaml.Node, col *Collector, unknowns *[]UnknownEntry) WebAPIConfig {
	var cfg WebAPIConfig
	if n == nil {
		return cfg
	}
	n = DerefAlias(n)
	cfg.Present = true
	cfg.Pos = NodePos(n)
	if IsNullNode(n) {
		cfg.Null = true
		return cfg
	}
	if n.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityBlocker, "webapi", "webapi", cfg.Pos.Line, cfg.Pos.Column,
			"webapi 配置段应为映射对象")
		return cfg
	}
	known := map[string]bool{
		"enable": true, "enabled": true,
		"host": true, "addr": true, "address": true, "listen": true,
		"port":     true,
		"password": true, "accessPassword": true, "access_password": true,
		"tls":  true,
		"cert": true, "tlsCert": true, "tls_cert": true,
		"key": true, "tlsKey": true, "tls_key": true,
		"allowOrigins": true, "allow_origins": true, "cors": true,
		"portal": true, "externalAuth": true, "external_auth": true,
	}
	if r := LookupAliased(n, "webapi", "webapi", "enable", []string{"enabled"}, true, col); r.Found {
		cfg.Enable = ReadBoolField(r.ValNode, "webapi", "webapi.enable", true, col)
	}
	if r := LookupAliased(n, "webapi", "webapi", "host", []string{"addr", "address", "listen"}, false, col); r.Found {
		cfg.Host = ReadStringField(r.ValNode, "webapi", "webapi.host", col)
	}
	if _, v, ok := FindMapValue(n, "port"); ok {
		cfg.Port = ReadInt64Field(v, "webapi", "webapi.port", col)
	}
	if r := LookupAliased(n, "webapi", "webapi", "password", []string{"accessPassword", "access_password"}, true, col); r.Found {
		cfg.Password = ReadStringField(r.ValNode, "webapi", "webapi.password", col)
	}
	if _, v, ok := FindMapValue(n, "tls"); ok {
		v = DerefAlias(v)
		if v != nil && v.Kind == yaml.MappingNode {
			knownTLS := map[string]bool{"enable": true, "enabled": true, "cert": true, "key": true}
			if er := LookupAliased(v, "webapi.tls", "webapi", "enable", []string{"enabled"}, true, col); er.Found {
				cfg.TLSEnable = ReadBoolField(er.ValNode, "webapi", "webapi.tls.enable", true, col)
			}
			if _, cv, ok := FindMapValue(v, "cert"); ok {
				cfg.TLSCert = ReadStringField(cv, "webapi", "webapi.tls.cert", col)
			}
			if _, kv, ok := FindMapValue(v, "key"); ok {
				cfg.TLSKey = ReadStringField(kv, "webapi", "webapi.tls.key", col)
			}
			*unknowns = append(*unknowns, CollectUnknownFields(v, "webapi.tls", "webapi", knownTLS, col)...)
		} else {
			cfg.TLSEnable = ReadBoolField(v, "webapi", "webapi.tls", true, col)
		}
	}
	if r := LookupAliased(n, "webapi", "webapi", "cert", []string{"tlsCert", "tls_cert"}, true, col); r.Found && !cfg.TLSCert.Present {
		cfg.TLSCert = ReadStringField(r.ValNode, "webapi", "webapi.cert", col)
	}
	if r := LookupAliased(n, "webapi", "webapi", "key", []string{"tlsKey", "tls_key"}, true, col); r.Found && !cfg.TLSKey.Present {
		cfg.TLSKey = ReadStringField(r.ValNode, "webapi", "webapi.key", col)
	}
	if r := LookupAliased(n, "webapi", "webapi", "allowOrigins", []string{"allow_origins", "cors"}, true, col); r.Found {
		cfg.AllowOrigins = ReadStringOrListField(r.ValNode, "webapi", "webapi.allowOrigins", col)
	}
	if _, pv, ok := FindMapValue(n, "portal"); ok && !IsNullNode(pv) {
		cfg.PortalPresent = true
	}
	if r := LookupAliased(n, "webapi", "webapi", "externalAuth", []string{"external_auth"}, true, col); r.Found && !IsNullNode(r.ValNode) {
		cfg.ExternalAuthRef = true
	}
	*unknowns = append(*unknowns, CollectUnknownFields(n, "webapi", "webapi", known, col)...)
	return cfg
}
