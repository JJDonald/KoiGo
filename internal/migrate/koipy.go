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

	// Parsed foundational structures shared by M02-M05.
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

// BotConfig holds parsed `bot` settings and custom commands using Koipy native field names.
type BotConfig struct {
	Present               bool
	Null                  bool
	Pos                   Pos
	TokenPresent          bool
	TokenNonEmpty         bool
	TokenPos              Pos
	BotIdentityDerivable  bool // true iff bot-token has structural `<positive_int64>:<secret>` form (never echoed)
	APIIDPresent          bool
	APIIDNonEmpty         bool
	APIIDPos              Pos
	APIHashPresent        bool
	APIHashNonEmpty       bool
	APIHashPos            Pos
	Proxy                 StringField
	IPv6                  BoolField
	StrictMode            BoolField
	AntiGroup             BoolField
	GuestMode             BoolField
	BypassMode            BoolField
	ParseMode             StringField
	AutoResetCommands     BoolField
	EchoLimit             Float64Field
	CacheTime             Int64Field
	DeprecatedTextFields  []Pos
	InviteGroups          []IdentityEntry
	InvitePresent         bool
	InviteBlacklistURL    StringListField
	InviteBlacklistDomain StringListField
	Commands              []CommandConfig
	CommandsNode          *yaml.Node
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

// RuntimeConfig holds runtime parameters at global, backend option, or rule scope.
type RuntimeConfig struct {
	Present          bool
	Null             bool
	InvalidType      bool
	Pos              Pos
	APIVersion       Int64Field
	APIVersionRaw    StringField
	PingURL          StringField
	SpeedFiles       StringListField
	DownloadURL      StringField
	UploadURL        StringField
	UploadDuration   Int64Field
	UploadThreading  Int64Field
	SpeedNodes       Int64Field
	SpeedThreads     Int64Field
	Duration         Int64Field
	UserMaxDuration  Int64Field
	AdminMaxDuration Int64Field
	UserMaxThreads   Int64Field
	AdminMaxThreads  Int64Field
	Entrance         StringField
	EntranceBool     BoolField
	IPStack          StringField
	IPStackBool      BoolField
	LocalIP          BoolField
	NoSpeed          BoolField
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
	GeoClustering    BoolField
	UseClashPing     BoolField
}

// SlaveConfigDoc holds `slaveConfig` including native `speedScheduling`, `healthCheck`, and `buildtoken`.
type SlaveConfigDoc struct {
	Present           bool
	Null              bool
	Pos               Pos
	DefaultSlave      StringField
	DefaultInvoker    StringField
	SpeedScheduling   StringField
	BuildToken        StringField
	GeoClustering     BoolField
	NumSamples        Int64Field
	ShowStatusStyle   StringField
	AutoHideOnFailure BoolField
	ShowID            BoolField
	HealthPresent     bool
	HealthPos         Pos
	Slaves            []SlaveEntry
}

// SlaveEntry holds one backend under `slaveConfig.slaves` using Koipy native fields.
type SlaveEntry struct {
	Index           int
	Path            string
	Pos             Pos
	ID              StringField
	Type            StringField
	Address         StringField
	Host            StringField
	Port            Int64Field
	PathField       StringField
	Token           StringField
	BuildToken      StringField
	Invoker         StringField
	APIVersion      Int64Field  // effective merged API version (preferring option.apiVersion, conflict-checked)
	APIVersionRaw   StringField // non-integer API version text
	APIVersionPath  string
	TLS             BoolField
	SkipCertVerify  BoolField
	MTLS            BoolField
	CACert          StringField
	ClientCert      StringField
	ClientKey       StringField
	Reverse         BoolField
	ReverseTLS      BoolField
	ReverseListen   StringField
	ReverseCertFile StringField
	ReverseKeyFile  StringField
	HTTPProxy       StringField
	SOCKS5Proxy     StringField
	Proxy           StringField
	Hidden          BoolField
	Enable          BoolField
	Disabled        BoolField
	UploadCapable   BoolField
	CommentPresent  bool
	Option          RuntimeConfig
	MapKeyed        bool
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
	Index         int
	Path          string
	Pos           Pos
	Name          StringField
	Engine        StringField
	FilePath      StringField // explicit `path`/`file`
	Content       StringField // Koipy native `content` (can hold either file path or inline JS)
	Rank          Int64Field
	TimeoutMillis Int64Field
	Enable        BoolField
	GeoFlag       BoolField
	Category      StringField
	FromGeoList   bool
	MapKeyed      bool
}

// WatermarkConfig holds `image.watermark`.
type WatermarkConfig struct {
	Present bool
	Null    bool
	Pos     Pos
	Enable  BoolField
	Text    StringField
	Color   StringField
	Alpha   Float64Field
	Angle   Float64Field
	Font    StringField
	Size    Int64Field
	Shadow  BoolField
}

// EmojiConfig holds `image.emoji`.
type EmojiConfig struct {
	Present bool
	Null    bool
	Pos     Pos
	Enable  BoolField
	Source  StringField
}

// StructuredColorItem represents either a scalar color or a Koipy structured color entry
// (`{name, label, value, alpha, end_color/end-color}`) in `image.color` or `image.color.{delay,speed,...}[]`.
type StructuredColorItem struct {
	Path       string
	Pos        Pos
	IsScalar   bool
	Value      StringField
	StartColor StringField
	EndColor   StringField
	Alpha      Float64Field
}

// ImageConfig holds `image` theme/font/render/privacy settings using Koipy native field names.
type ImageConfig struct {
	Present             bool
	Null                bool
	Pos                 Pos
	Font                StringField
	EmojiFont           StringField
	Logo                StringField
	LogoEnable          BoolField
	Watermark           WatermarkConfig
	Emoji               EmojiConfig
	TitlePresent        bool
	Width               Int64Field
	Height              Int64Field
	FontSize            Int64Field
	MaxNodes            Int64Field
	PixelLimit          Int64Field
	PixelThreshold      StringField
	StartColor          StringField
	EndColor            StringField
	Background          StringField
	SpeedFormat         StringField
	UnitBase            StringField
	EndColorsSwitch     BoolField
	SpeedEndColorSwitch BoolField
	ShowUnsafeTips      BoolField
	Invert              BoolField
	Quant               BoolField
	CompressPresent     bool
	NonCommercial       BoolField
	GridPresent         bool
	Alpha               Float64Field
	Transparent         BoolField
	Realtime            BoolField
	Video               BoolField
	SaveLocal           BoolField
	ProtectContent      BoolField
	HideIP              BoolField
	ShowFullIP          BoolField
	ColorItems          []StructuredColorItem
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

// SubconverterConfig holds `subconverter` settings using Koipy native fields.
type SubconverterConfig struct {
	Present            bool
	Null               bool
	Pos                Pos
	Enable             BoolField
	Disable            BoolField
	Mode               StringField
	Host               StringField
	Port               Int64Field
	Address            StringField
	Template           StringField
	TemplateBackend    StringField
	RemoteConfig       StringField
	SubStore           StringField
	DefaultsPresent    bool
	CustomTemplateVars int
}

// SubscriptionConfig holds `subscription` settings including native age encryption & Sub-Store refs.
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
	AgePublicNonEmpty bool
	AgeSecretPresent  bool
	AgeSecretNonEmpty bool
	AgePublicHeader   StringField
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

// WebAPIConfig holds `webapi` settings using Koipy native `address`, `tlsCertFile`, `tlsKeyFile`.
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
	{name: "runtime", disposition: DispositionNeedsTransform, note: "全局默认运行参数，需区分规则值、后端默认值与策略上限"},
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
				case "debug", "info", "warn", "warning", "error", "critical", "fatal", "panic", "trace", "disable":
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

	// Parse each section structurally preserving presence, aliases, and unknown subfields.
	doc.Admins = parseIdentityList(doc.AdminNode, "admin", "identity", col)
	doc.Users = parseIdentityList(doc.UserNode, "user", "identity", col)
	doc.Bot = parseBotSection(doc.BotNode, col, &doc.UnknownFields)
	doc.Rules = parseRulesSection(doc.RulesNode, col, &doc.UnknownFields)
	doc.Runtime = parseRuntimeSection(doc.RuntimeNode, "runtime", "runtime", false, col, &doc.UnknownFields)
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

	if !entry.Quoted && n.Tag == "!!float" {
		entry.Kind = IdentityInvalid
		col.AddAt("identity_float_precision_loss", SeverityBlocker, scope, path, pos.Line, pos.Column,
			"数字身份被解析为浮点数，存在精度丢失风险，拒绝接受")
		return entry
	}
	if !entry.Quoted && n.Tag == "!!bool" {
		entry.Kind = IdentityInvalid
		col.AddAt("identity_invalid_type", SeverityBlocker, scope, path, pos.Line, pos.Column,
			"身份条目解析为布尔值，请使用引号或有效数字/用户名")
		return entry
	}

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

// isDerivableBotToken checks structurally whether a raw Telegram bot token carries a
// positive int64 bot ID prefix (`<digits>:<secret>`) without ever returning or echoing the ID/token.
func isDerivableBotToken(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	colon := strings.IndexByte(trimmed, ':')
	if colon <= 0 || colon >= len(trimmed)-1 {
		return false
	}
	prefix := trimmed[:colon]
	secret := strings.TrimSpace(trimmed[colon+1:])
	if secret == "" || !isSignedDigits(prefix) || strings.HasPrefix(prefix, "-") || strings.HasPrefix(prefix, "+") {
		return false
	}
	id, err := parseStrictInt64(prefix)
	return err == nil && id > 0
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
		"bot-token": true, "bot_token": true, "botToken": true, "token": true,
		"api-id": true, "api_id": true, "apiId": true, "apiID": true,
		"api-hash": true, "api_hash": true, "apiHash": true,
		"proxy": true, "httpProxy": true, "http_proxy": true,
		"ipv6": true, "IPv6": true,
		"strictMode": true, "strict_mode": true,
		"antiGroup": true, "anti_group": true, "antigroup": true,
		"guestMode": true, "guest_mode": true,
		"bypassMode": true, "bypass": true, "bypass_mode": true,
		"echoLimit": true, "echo_limit": true,
		"cacheTime": true, "cache_time": true,
		"inviteGroup": true, "invite_group": true, "inviteGroups": true, "invite_groups": true,
		"inviteBlacklistURL": true, "invite_blacklist_url": true,
		"inviteBlacklistDomain": true, "invite_blacklist_domain": true,
		"commands":  true,
		"parseMode": true, "parse_mode": true,
		"autoResetCommands": true, "resetCommands": true, "reset_commands": true, "auto_reset_commands": true,
		"scriptText": true, "script_text": true, "analyzeText": true, "speedText": true,
		"bar": true, "bleft": true, "bright": true, "bspace": true, "bitem": true, "space": true,
	}

	if r := LookupAliased(n, "bot", "command", "bot-token", []string{"bot_token", "botToken", "token"}, true, col); r.Found {
		cfg.TokenPresent = true
		cfg.TokenPos = NodePos(r.KeyNode)
		sf := ReadStringField(r.ValNode, "command", "bot.bot-token", col)
		if sf.Present && !sf.Null && sf.Valid && strings.TrimSpace(sf.Value) != "" {
			cfg.TokenNonEmpty = true
			cfg.BotIdentityDerivable = isDerivableBotToken(sf.Value)
			if !cfg.BotIdentityDerivable {
				col.AddAt("bot_token_format_unverified", SeverityInfo, "command", "bot.bot-token", sf.Pos.Line, sf.Pos.Column,
					"bot-token 非标准数字前缀格式，无法据此静态判断旧 Bot 身份是否可派生（令牌已脱敏）")
			}
		} else {
			col.AddAt("bot_token_empty", SeverityInfo, "command", "bot.bot-token", cfg.TokenPos.Line, cfg.TokenPos.Column,
				"bot.bot-token 为空或 null；本阶段不登录 Telegram，但也无法据此派生缺省后端 invoker")
		}
	}
	if r := LookupAliased(n, "bot", "command", "api-id", []string{"api_id", "apiId", "apiID"}, false, col); r.Found {
		cfg.APIIDPresent = true
		cfg.APIIDPos = NodePos(r.KeyNode)
		if !IsNullNode(r.ValNode) {
			sf := ReadStringField(r.ValNode, "command", "bot.api-id", col)
			if sf.Present && !sf.Null && sf.Valid && strings.TrimSpace(sf.Value) != "" {
				cfg.APIIDNonEmpty = true
			}
		}
	}
	if r := LookupAliased(n, "bot", "command", "api-hash", []string{"api_hash", "apiHash"}, true, col); r.Found {
		cfg.APIHashPresent = true
		cfg.APIHashPos = NodePos(r.KeyNode)
		if !IsNullNode(r.ValNode) {
			sf := ReadStringField(r.ValNode, "command", "bot.api-hash", col)
			if sf.Present && !sf.Null && sf.Valid && strings.TrimSpace(sf.Value) != "" {
				cfg.APIHashNonEmpty = true
			}
		}
	}
	if cfg.APIIDNonEmpty != cfg.APIHashNonEmpty {
		pos := cfg.APIIDPos
		if cfg.APIHashNonEmpty {
			pos = cfg.APIHashPos
		}
		col.AddAt("bot_api_credentials_incomplete", SeverityWarning, "command", "bot.api-id", pos.Line, pos.Column,
			"bot.api-id 与 bot.api-hash 仅配置了其中一项；自定义 Telegram API 凭据需成对配置，或均留空使用默认值")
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
	if r := LookupAliased(n, "bot", "command", "parseMode", []string{"parse_mode"}, false, col); r.Found {
		cfg.ParseMode = ReadStringField(r.ValNode, "command", "bot.parseMode", col)
		if cfg.ParseMode.Present && !cfg.ParseMode.Null && cfg.ParseMode.Valid && strings.TrimSpace(cfg.ParseMode.Value) != "" {
			switch strings.ToUpper(strings.TrimSpace(cfg.ParseMode.Value)) {
			case "DEFAULT", "MARKDOWN", "HTML", "DISABLED":
			default:
				col.AddAt("bot_parse_mode_unknown", SeverityWarning, "command", "bot.parseMode",
					cfg.ParseMode.Pos.Line, cfg.ParseMode.Pos.Column,
					"bot.parseMode 不在已知值（DEFAULT/MARKDOWN/HTML/DISABLED）集合内")
			}
		}
	}
	if r := LookupAliased(n, "bot", "command", "autoResetCommands", []string{"resetCommands", "reset_commands", "auto_reset_commands"}, false, col); r.Found {
		cfg.AutoResetCommands = ReadBoolField(r.ValNode, "command", "bot.autoResetCommands", false, col)
		if cfg.AutoResetCommands.Present && !cfg.AutoResetCommands.Null && cfg.AutoResetCommands.Valid && cfg.AutoResetCommands.Value {
			col.AddAt("bot_auto_reset_commands_enabled", SeverityInfo, "command", "bot.autoResetCommands",
				cfg.AutoResetCommands.Pos.Line, cfg.AutoResetCommands.Pos.Column,
				"bot.autoResetCommands 为 true（仅启动时重置 Telegram 前端菜单，不支持热重载）")
		}
	}
	if r := LookupAliased(n, "bot", "command", "guestMode", []string{"guest_mode"}, false, col); r.Found {
		v := DerefAlias(r.ValNode)
		if v != nil && v.Kind == yaml.MappingNode {
			knownGuest := map[string]bool{"enable": true, "enabled": true}
			if er := LookupAliased(v, "bot.guestMode", "command", "enable", []string{"enabled"}, false, col); er.Found {
				cfg.GuestMode = ReadBoolField(er.ValNode, "command", "bot.guestMode.enable", false, col)
			} else {
				cfg.GuestMode = BoolField{FieldState: FieldState{Present: true, Pos: NodePos(v)}, Value: true, Valid: true}
			}
			*unknowns = append(*unknowns, CollectUnknownFields(v, "bot.guestMode", "command", knownGuest, col)...)
		} else {
			cfg.GuestMode = ReadBoolField(r.ValNode, "command", "bot.guestMode", false, col)
		}
	}
	if r := LookupAliased(n, "bot", "command", "bypassMode", []string{"bypass", "bypass_mode"}, false, col); r.Found {
		v := DerefAlias(r.ValNode)
		if v != nil && v.Kind == yaml.MappingNode {
			knownBypass := map[string]bool{"enable": true, "enabled": true}
			if er := LookupAliased(v, "bot.bypassMode", "command", "enable", []string{"enabled"}, false, col); er.Found {
				cfg.BypassMode = ReadBoolField(er.ValNode, "command", "bot.bypassMode.enable", false, col)
			} else {
				cfg.BypassMode = BoolField{FieldState: FieldState{Present: true, Pos: NodePos(v)}, Value: true, Valid: true}
			}
			*unknowns = append(*unknowns, CollectUnknownFields(v, "bot.bypassMode", "command", knownBypass, col)...)
		} else {
			cfg.BypassMode = ReadBoolField(r.ValNode, "command", "bot.bypassMode", false, col)
		}
	}
	if r := LookupAliased(n, "bot", "command", "echoLimit", []string{"echo_limit"}, false, col); r.Found {
		cfg.EchoLimit = ReadFloat64Field(r.ValNode, "command", "bot.echoLimit", col)
		if cfg.EchoLimit.Present && !cfg.EchoLimit.Null && cfg.EchoLimit.Valid && cfg.EchoLimit.Value < 0 {
			col.AddAt("bot_echo_limit_disabled", SeverityInfo, "command", "bot.echoLimit",
				cfg.EchoLimit.Pos.Line, cfg.EchoLimit.Pos.Column,
				"bot.echoLimit 为负数，表示关闭消息频率限制")
		}
	}
	if r := LookupAliased(n, "bot", "command", "cacheTime", []string{"cache_time"}, false, col); r.Found {
		cfg.CacheTime = ReadInt64Field(r.ValNode, "command", "bot.cacheTime", col)
	}
	if r := LookupAliased(n, "bot", "identity", "inviteGroup", []string{"invite_group", "inviteGroups", "invite_groups"}, true, col); r.Found {
		cfg.InvitePresent = true
		cfg.InviteGroups = parseIdentityList(r.ValNode, "bot.inviteGroup", "identity", col)
	}
	if r := LookupAliased(n, "bot", "external", "inviteBlacklistURL", []string{"invite_blacklist_url"}, true, col); r.Found {
		cfg.InviteBlacklistURL = ReadStringOrListField(r.ValNode, "external", "bot.inviteBlacklistURL", col)
		if countNonEmptyStrings(cfg.InviteBlacklistURL) > 0 {
			col.AddAt("bot_invite_blacklist_configured", SeverityInfo, "external", "bot.inviteBlacklistURL",
				cfg.InviteBlacklistURL.Pos.Line, cfg.InviteBlacklistURL.Pos.Column,
				"检测到邀请 URL 黑名单配置（目标地址已脱敏）；离线预检不拉取远程黑名单")
		}
	}
	if r := LookupAliased(n, "bot", "external", "inviteBlacklistDomain", []string{"invite_blacklist_domain"}, true, col); r.Found {
		cfg.InviteBlacklistDomain = ReadStringOrListField(r.ValNode, "external", "bot.inviteBlacklistDomain", col)
		if countNonEmptyStrings(cfg.InviteBlacklistDomain) > 0 {
			col.AddAt("bot_invite_blacklist_configured", SeverityInfo, "external", "bot.inviteBlacklistDomain",
				cfg.InviteBlacklistDomain.Pos.Line, cfg.InviteBlacklistDomain.Pos.Column,
				"检测到邀请域名黑名单配置（目标地址已脱敏）；离线预检不拉取远程黑名单")
		}
	}
	if _, cmdVal, ok := FindMapValue(n, "commands"); ok {
		cfg.CommandsNode = cmdVal
		cfg.Commands = parseCommands(cmdVal, col, unknowns)
	}

	// Detect deprecated Koipy v1.9.6 inline text/progress-bar keys (moved to language packs).
	for _, legacyKey := range []string{"bar", "bleft", "bright", "bspace", "bitem", "space", "scriptText", "script_text", "analyzeText", "speedText"} {
		if k, v, ok := FindMapValue(n, legacyKey); ok && !IsNullNode(v) {
			pos := NodePos(k)
			cfg.DeprecatedTextFields = append(cfg.DeprecatedTextFields, pos)
			col.AddAt("bot_legacy_text_field_deprecated", SeverityInfo, "command", "bot."+legacyKey, pos.Line, pos.Column,
				"检测到 Koipy 旧版界面文案配置字段，已在后续版本迁至语言包文件，不作为有效运行策略")
		}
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
			rule.Runtime = parseRuntimeSection(v, rPath+".runtime", "runtime", false, col, unknowns)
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

// parseRuntimeSection parses global `runtime`, `rules[i].runtime`, or `slaveConfig.slaves[i].option`
// (when isSlaveOption is true, Koipy native option fields such as `apiVersion`, `dnsServer`,
// `uploadURL`, `uploadDuration`, `uploadThreading`, `downloadDuration`, `downloadThreading`,
// `pingAddress` are first-class canonical keys).
func parseRuntimeSection(n *yaml.Node, path, scope string, isSlaveOption bool, col *Collector, unknowns *[]UnknownEntry) RuntimeConfig {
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
		cfg.InvalidType = true
		col.AddAt("field_type_invalid", SeverityWarning, scope, path, cfg.Pos.Line, cfg.Pos.Column,
			"运行参数或后端选项段应为映射对象")
		return cfg
	}

	known := map[string]bool{
		"pingAddress": true, "pingURL": true, "pingUrl": true, "ping_url": true, "ping_address": true,
		"speedFiles": true, "speed_files": true,
		"downloadURL": true, "downloadUrl": true, "download_url": true,
		"uploadURL": true, "uploadUrl": true, "upload_url": true,
		"uploadDuration": true, "upload_duration": true,
		"uploadThreading": true, "upload_threading": true,
		"speedNodes": true, "speed_nodes": true,
		"downloadThreading": true, "speedThreads": true, "speed_threads": true, "download_threading": true, "threads": true,
		"downloadDuration": true, "duration": true, "download_duration": true,
		"maxDuration": true, "userMaxDuration": true, "user_max_duration": true,
		"adminMaxDuration": true, "admin_max_duration": true,
		"maxThreads": true, "userMaxThreads": true, "user_max_threads": true,
		"adminMaxThreads": true, "admin_max_threads": true,
		"entrance": true, "ipstack": true, "ipStack": true, "ip_stack": true,
		"localip": true, "localIP": true, "local_ip": true,
		"nospeed": true, "noSpeed": true, "no_speed": true,
		"sort":          true,
		"includeFilter": true, "include_filter": true,
		"excludeFilter": true, "exclude_filter": true,
		"output": true, "realtime": true,
		"disableSubCvt": true, "disable_sub_cvt": true, "disableSubcvt": true,
		"protectContent": true, "protect_content": true,
		"enableDNSInject": true, "enable_dns_inject": true,
		"dnsServer": true, "dnsServers": true, "dns_servers": true, "dns_server": true, "dns": true,
		"stunURL": true, "stunUrl": true, "stun_url": true,
		"pingAverageOver": true, "ping_average_over": true,
		"taskRetry": true, "task_retry": true, "retry": true,
		"taskTimeout": true, "task_timeout": true, "task_timeout_ms": true, "timeout": true,
		"enableUpload": true, "enable_upload": true, "upload": true,
		"geoClustering": true, "geo_clustering": true,
		"useClashPing": true, "use_clash_ping": true,
	}
	if isSlaveOption {
		known["apiVersion"] = true
		known["api_version"] = true
		known["version"] = true
		if r := LookupAliased(n, path, "backend", "apiVersion", []string{"api_version", "version"}, true, col); r.Found {
			v := DerefAlias(r.ValNode)
			if v != nil && v.Kind == yaml.ScalarNode && !IsNullNode(v) {
				if isSignedDigits(strings.TrimSpace(v.Value)) {
					cfg.APIVersion = ReadInt64Field(v, "backend", path+".apiVersion", col)
				} else {
					cfg.APIVersionRaw = ReadStringField(v, "backend", path+".apiVersion", col)
				}
			} else if IsNullNode(v) {
				cfg.APIVersion = Int64Field{FieldState: FieldState{Present: true, Null: true, Pos: NodePos(v)}, Valid: true}
			}
		}
	}

	if r := LookupAliased(n, path, scope, "pingURL", []string{"pingAddress", "pingUrl", "ping_url", "ping_address"}, false, col); r.Found {
		cfg.PingURL = ReadStringField(r.ValNode, scope, path+".pingURL", col)
	}
	if r := LookupAliased(n, path, scope, "speedFiles", []string{"speed_files"}, false, col); r.Found {
		cfg.SpeedFiles = ReadStringOrListField(r.ValNode, scope, path+".speedFiles", col)
	}
	if r := LookupAliased(n, path, scope, "downloadURL", []string{"downloadUrl", "download_url"}, false, col); r.Found {
		cfg.DownloadURL = ReadStringField(r.ValNode, scope, path+".downloadURL", col)
	}
	if r := LookupAliased(n, path, scope, "uploadURL", []string{"uploadUrl", "upload_url"}, false, col); r.Found {
		cfg.UploadURL = ReadStringField(r.ValNode, scope, path+".uploadURL", col)
	}
	if r := LookupAliased(n, path, scope, "uploadDuration", []string{"upload_duration"}, false, col); r.Found {
		cfg.UploadDuration = ReadInt64Field(r.ValNode, scope, path+".uploadDuration", col)
	}
	if r := LookupAliased(n, path, scope, "uploadThreading", []string{"upload_threading"}, false, col); r.Found {
		cfg.UploadThreading = ReadInt64Field(r.ValNode, scope, path+".uploadThreading", col)
	}
	if r := LookupAliased(n, path, scope, "speedNodes", []string{"speed_nodes"}, false, col); r.Found {
		cfg.SpeedNodes = ReadInt64Field(r.ValNode, scope, path+".speedNodes", col)
	}
	if r := LookupAliased(n, path, scope, "speedThreads", []string{"downloadThreading", "speed_threads", "download_threading", "threads"}, false, col); r.Found {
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
		v = DerefAlias(v)
		if v != nil && v.Kind == yaml.ScalarNode && !IsQuotedStyle(v.Style) && v.Tag == "!!bool" {
			cfg.EntranceBool = ReadBoolField(v, scope, path+".entrance", false, col)
		} else {
			cfg.Entrance = ReadStringField(v, scope, path+".entrance", col)
		}
	}
	if r := LookupAliased(n, path, scope, "ipstack", []string{"ipStack", "ip_stack"}, false, col); r.Found {
		v := DerefAlias(r.ValNode)
		if v != nil && v.Kind == yaml.ScalarNode && !IsQuotedStyle(v.Style) && v.Tag == "!!bool" {
			cfg.IPStackBool = ReadBoolField(v, scope, path+".ipstack", false, col)
		} else {
			cfg.IPStack = ReadStringField(v, scope, path+".ipstack", col)
		}
	}
	if r := LookupAliased(n, path, scope, "localip", []string{"localIP", "local_ip"}, false, col); r.Found {
		cfg.LocalIP = ReadBoolField(r.ValNode, scope, path+".localip", false, col)
	}
	if r := LookupAliased(n, path, scope, "nospeed", []string{"noSpeed", "no_speed"}, false, col); r.Found {
		cfg.NoSpeed = ReadBoolField(r.ValNode, scope, path+".nospeed", false, col)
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
	// Koipy native option DNS field is `dnsServer`; accept `dnsServers`/`dns` aliases with conflict detection.
	if r := LookupAliased(n, path, scope, "dnsServer", []string{"dnsServers", "dns_server", "dns_servers", "dns"}, false, col); r.Found {
		cfg.DNSServers = ReadStringOrListField(r.ValNode, scope, path+".dnsServer", col)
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
	if r := LookupAliased(n, path, scope, "geoClustering", []string{"geo_clustering"}, false, col); r.Found {
		cfg.GeoClustering = ReadBoolField(r.ValNode, scope, path+".geoClustering", false, col)
	}
	if r := LookupAliased(n, path, scope, "useClashPing", []string{"use_clash_ping"}, false, col); r.Found {
		cfg.UseClashPing = ReadBoolField(r.ValNode, scope, path+".useClashPing", false, col)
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
		"buildtoken": true, "buildToken": true, "build_token": true,
		"speedScheduling": true, "dispatchMode": true, "dispatch": true, "dispatch_mode": true,
		"scheduleMode": true, "schedule_mode": true, "multiSlaveMode": true, "mode": true,
		"healthCheck": true, "health": true,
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
	if r := LookupAliased(n, "slaveConfig", "backend", "buildtoken", []string{"buildToken", "build_token"}, true, col); r.Found {
		cfg.BuildToken = ReadStringField(r.ValNode, "backend", "slaveConfig.buildtoken", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "speedScheduling",
		[]string{"dispatchMode", "dispatch", "dispatch_mode", "scheduleMode", "schedule_mode", "multiSlaveMode", "mode"}, false, col); r.Found {
		cfg.SpeedScheduling = ReadStringField(r.ValNode, "backend", "slaveConfig.speedScheduling", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "geoClustering", []string{"geo_clustering"}, false, col); r.Found {
		cfg.GeoClustering = ReadBoolField(r.ValNode, "backend", "slaveConfig.geoClustering", false, col)
	}

	// Parse flat health fields first, then native `healthCheck` (or alias `health`) with conflict check.
	if r := LookupAliased(n, "slaveConfig", "backend", "numSamples", []string{"num_samples"}, false, col); r.Found {
		cfg.HealthPresent = true
		cfg.HealthPos = NodePos(r.KeyNode)
		cfg.NumSamples = ReadInt64Field(r.ValNode, "backend", "slaveConfig.numSamples", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "showStatusStyle", []string{"show_status_style"}, false, col); r.Found {
		cfg.HealthPresent = true
		cfg.HealthPos = NodePos(r.KeyNode)
		cfg.ShowStatusStyle = ReadStringField(r.ValNode, "backend", "slaveConfig.showStatusStyle", col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "autoHideOnFailure", []string{"auto_hide_on_failure"}, false, col); r.Found {
		cfg.HealthPresent = true
		cfg.HealthPos = NodePos(r.KeyNode)
		cfg.AutoHideOnFailure = ReadBoolField(r.ValNode, "backend", "slaveConfig.autoHideOnFailure", false, col)
	}
	if r := LookupAliased(n, "slaveConfig", "backend", "showID", []string{"showId", "show_id"}, false, col); r.Found {
		cfg.HealthPresent = true
		cfg.HealthPos = NodePos(r.KeyNode)
		cfg.ShowID = ReadBoolField(r.ValNode, "backend", "slaveConfig.showID", false, col)
	}

	if hr := LookupAliased(n, "slaveConfig", "backend", "healthCheck", []string{"health"}, false, col); hr.Found {
		hv := DerefAlias(hr.ValNode)
		if !IsNullNode(hv) {
			if hv.Kind != yaml.MappingNode {
				col.AddAt("field_type_invalid", SeverityWarning, "backend", "slaveConfig.healthCheck",
					hv.Line, hv.Column, "slaveConfig.healthCheck 应为映射对象")
			} else {
				cfg.HealthPresent = true
				cfg.HealthPos = NodePos(hr.KeyNode)
				knownHealth := map[string]bool{
					"numSamples": true, "num_samples": true,
					"showStatusStyle": true, "show_status_style": true,
					"autoHideOnFailure": true, "auto_hide_on_failure": true,
					"showID": true, "showId": true, "show_id": true,
				}
				if r := LookupAliased(hv, "slaveConfig.healthCheck", "backend", "numSamples", []string{"num_samples"}, false, col); r.Found {
					ns := ReadInt64Field(r.ValNode, "backend", "slaveConfig.healthCheck.numSamples", col)
					if cfg.NumSamples.Present && !cfg.NumSamples.Null && ns.Present && !ns.Null && cfg.NumSamples.Value != ns.Value {
						col.AddAt("alias_conflict", SeverityWarning, "backend", "slaveConfig.healthCheck.numSamples",
							ns.Pos.Line, ns.Pos.Column, "平铺 numSamples 与 healthCheck.numSamples 取值冲突")
					}
					cfg.NumSamples = ns
				}
				if r := LookupAliased(hv, "slaveConfig.healthCheck", "backend", "showStatusStyle", []string{"show_status_style"}, false, col); r.Found {
					ss := ReadStringField(r.ValNode, "backend", "slaveConfig.healthCheck.showStatusStyle", col)
					if cfg.ShowStatusStyle.Present && !cfg.ShowStatusStyle.Null && ss.Present && !ss.Null && cfg.ShowStatusStyle.Value != ss.Value {
						col.AddAt("alias_conflict", SeverityWarning, "backend", "slaveConfig.healthCheck.showStatusStyle",
							ss.Pos.Line, ss.Pos.Column, "平铺 showStatusStyle 与 healthCheck.showStatusStyle 取值冲突")
					}
					cfg.ShowStatusStyle = ss
				}
				if r := LookupAliased(hv, "slaveConfig.healthCheck", "backend", "autoHideOnFailure", []string{"auto_hide_on_failure"}, false, col); r.Found {
					ah := ReadBoolField(r.ValNode, "backend", "slaveConfig.healthCheck.autoHideOnFailure", false, col)
					if cfg.AutoHideOnFailure.Present && !cfg.AutoHideOnFailure.Null && ah.Present && !ah.Null && cfg.AutoHideOnFailure.Value != ah.Value {
						col.AddAt("alias_conflict", SeverityWarning, "backend", "slaveConfig.healthCheck.autoHideOnFailure",
							ah.Pos.Line, ah.Pos.Column, "平铺 autoHideOnFailure 与 healthCheck.autoHideOnFailure 取值冲突")
					}
					cfg.AutoHideOnFailure = ah
				}
				if r := LookupAliased(hv, "slaveConfig.healthCheck", "backend", "showID", []string{"showId", "show_id"}, false, col); r.Found {
					si := ReadBoolField(r.ValNode, "backend", "slaveConfig.healthCheck.showID", false, col)
					if cfg.ShowID.Present && !cfg.ShowID.Null && si.Present && !si.Null && cfg.ShowID.Value != si.Value {
						col.AddAt("alias_conflict", SeverityWarning, "backend", "slaveConfig.healthCheck.showID",
							si.Pos.Line, si.Pos.Column, "平铺 showID 与 healthCheck.showID 取值冲突")
					}
					cfg.ShowID = si
				}
				*unknowns = append(*unknowns, CollectUnknownFields(hv, "slaveConfig.healthCheck", "backend", knownHealth, col)...)
			}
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
		"mtls": true, "mTLS": true, "enableMTLS": true,
		"caCertFile": true, "ca": true, "caCert": true, "caCertPath": true, "ca_cert": true, "ca_cert_path": true,
		"clientCertFile": true, "clientCert": true, "client_cert": true, "clientCertPath": true, "client_cert_path": true, "cert": true,
		"clientKeyFile": true, "clientKey": true, "client_key": true, "clientKeyPath": true, "client_key_path": true, "key": true,
		"reverse": true, "reverseTLS": true, "reverse_tls": true,
		"reverseListen": true, "reverse_listen": true,
		"reverseCertFile": true, "reverse_cert_file": true,
		"reverseKeyFile": true, "reverse_key_file": true,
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
			Index:          idx,
			Path:           sPath,
			Pos:            pos,
			APIVersionPath: sPath + ".option.apiVersion",
			MapKeyed:       mapKeyNode != nil,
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

		// Top-level apiVersion (extension alias); merged with native `option.apiVersion` below with strict conflict check.
		var topAPIVer Int64Field
		var topAPIRaw StringField
		if r := LookupAliased(m, sPath, "backend", "apiVersion", []string{"api_version", "version"}, true, col); r.Found {
			v := DerefAlias(r.ValNode)
			if v != nil && v.Kind == yaml.ScalarNode && !IsNullNode(v) {
				if isSignedDigits(strings.TrimSpace(v.Value)) {
					topAPIVer = ReadInt64Field(v, "backend", sPath+".apiVersion", col)
				} else {
					topAPIRaw = ReadStringField(v, "backend", sPath+".apiVersion", col)
				}
			} else if IsNullNode(v) {
				topAPIVer = Int64Field{FieldState: FieldState{Present: true, Null: true, Pos: NodePos(v)}, Valid: true}
			}
		}

		if _, v, ok := FindMapValue(m, "tls"); ok {
			v = DerefAlias(v)
			if v != nil && v.Kind == yaml.MappingNode {
				knownTLS := map[string]bool{
					"enable": true, "enabled": true,
					"skipCertVerify": true, "skip_cert_verify": true, "insecure": true, "insecureSkipVerify": true,
					"caCertFile": true, "ca": true, "caCert": true, "ca_cert": true, "caCertPath": true, "ca_cert_path": true,
					"clientCertFile": true, "clientCert": true, "client_cert": true, "cert": true,
					"clientKeyFile": true, "clientKey": true, "client_key": true, "key": true,
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "enable", []string{"enabled"}, true, col); r.Found {
					se.TLS = ReadBoolField(r.ValNode, "backend", sPath+".tls.enable", true, col)
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "skipCertVerify", []string{"skip_cert_verify", "insecure", "insecureSkipVerify"}, true, col); r.Found {
					se.SkipCertVerify = ReadBoolField(r.ValNode, "backend", sPath+".tls.skipCertVerify", true, col)
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "caCertFile", []string{"ca", "caCert", "ca_cert", "caCertPath", "ca_cert_path"}, true, col); r.Found {
					se.CACert = ReadStringField(r.ValNode, "backend", sPath+".tls.caCertFile", col)
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "clientCertFile", []string{"clientCert", "client_cert", "cert"}, true, col); r.Found {
					se.ClientCert = ReadStringField(r.ValNode, "backend", sPath+".tls.clientCertFile", col)
				}
				if r := LookupAliased(v, sPath+".tls", "backend", "clientKeyFile", []string{"clientKey", "client_key", "key"}, true, col); r.Found {
					se.ClientKey = ReadStringField(r.ValNode, "backend", sPath+".tls.clientKeyFile", col)
				}
				*unknowns = append(*unknowns, CollectUnknownFields(v, sPath+".tls", "backend", knownTLS, col)...)
			} else {
				se.TLS = ReadBoolField(v, "backend", sPath+".tls", true, col)
			}
		}
		if r := LookupAliased(m, sPath, "backend", "skipCertVerify", []string{"skip_cert_verify", "insecure", "insecureSkipVerify", "insecure_skip_verify"}, true, col); r.Found {
			se.SkipCertVerify = ReadBoolField(r.ValNode, "backend", sPath+".skipCertVerify", true, col)
		}
		if r := LookupAliased(m, sPath, "backend", "mtls", []string{"mTLS", "enableMTLS"}, true, col); r.Found {
			se.MTLS = ReadBoolField(r.ValNode, "backend", sPath+".mtls", true, col)
		}
		if r := LookupAliased(m, sPath, "backend", "caCertFile", []string{"ca", "caCert", "caCertPath", "ca_cert", "ca_cert_path"}, true, col); r.Found {
			ca := ReadStringField(r.ValNode, "backend", sPath+".caCertFile", col)
			if se.CACert.Present && !se.CACert.Null && ca.Present && !ca.Null && se.CACert.Value != ca.Value {
				col.AddAt("alias_conflict", SeverityBlocker, "backend", sPath+".caCertFile", ca.Pos.Line, ca.Pos.Column,
					"后端 tls.caCertFile 与顶层 caCertFile 取值冲突")
			}
			se.CACert = ca
		}
		if r := LookupAliased(m, sPath, "backend", "clientCertFile", []string{"clientCert", "client_cert", "clientCertPath", "client_cert_path", "cert"}, true, col); r.Found {
			cc := ReadStringField(r.ValNode, "backend", sPath+".clientCertFile", col)
			if se.ClientCert.Present && !se.ClientCert.Null && cc.Present && !cc.Null && se.ClientCert.Value != cc.Value {
				col.AddAt("alias_conflict", SeverityBlocker, "backend", sPath+".clientCertFile", cc.Pos.Line, cc.Pos.Column,
					"后端 tls.clientCertFile 与顶层 clientCertFile 取值冲突")
			}
			se.ClientCert = cc
		}
		if r := LookupAliased(m, sPath, "backend", "clientKeyFile", []string{"clientKey", "client_key", "clientKeyPath", "client_key_path", "key"}, true, col); r.Found {
			ck := ReadStringField(r.ValNode, "backend", sPath+".clientKeyFile", col)
			if se.ClientKey.Present && !se.ClientKey.Null && ck.Present && !ck.Null && se.ClientKey.Value != ck.Value {
				col.AddAt("alias_conflict", SeverityBlocker, "backend", sPath+".clientKeyFile", ck.Pos.Line, ck.Pos.Column,
					"后端 tls.clientKeyFile 与顶层 clientKeyFile 取值冲突")
			}
			se.ClientKey = ck
		}

		// Koipy native reverse connection fields.
		if _, v, ok := FindMapValue(m, "reverse"); ok {
			se.Reverse = ReadBoolField(v, "backend", sPath+".reverse", true, col)
		}
		if r := LookupAliased(m, sPath, "backend", "reverseTLS", []string{"reverse_tls"}, true, col); r.Found {
			se.ReverseTLS = ReadBoolField(r.ValNode, "backend", sPath+".reverseTLS", true, col)
		}
		if r := LookupAliased(m, sPath, "backend", "reverseListen", []string{"reverse_listen"}, false, col); r.Found {
			se.ReverseListen = ReadStringField(r.ValNode, "backend", sPath+".reverseListen", col)
		}
		if r := LookupAliased(m, sPath, "backend", "reverseCertFile", []string{"reverse_cert_file"}, true, col); r.Found {
			se.ReverseCertFile = ReadStringField(r.ValNode, "backend", sPath+".reverseCertFile", col)
		}
		if r := LookupAliased(m, sPath, "backend", "reverseKeyFile", []string{"reverse_key_file"}, true, col); r.Found {
			se.ReverseKeyFile = ReadStringField(r.ValNode, "backend", sPath+".reverseKeyFile", col)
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
			se.Option = parseRuntimeSection(r.ValNode, sPath+".option", "runtime", true, col, unknowns)
		}

		// Merge native `option.apiVersion` and top-level `apiVersion`; report conflict if both set differently.
		optHasAPI := (se.Option.APIVersion.Present && !se.Option.APIVersion.Null) || (se.Option.APIVersionRaw.Present && !se.Option.APIVersionRaw.Null)
		topHasAPI := (topAPIVer.Present && !topAPIVer.Null) || (topAPIRaw.Present && !topAPIRaw.Null)
		switch {
		case optHasAPI && topHasAPI:
			same := se.Option.APIVersion.Present && topAPIVer.Present && se.Option.APIVersion.Valid && topAPIVer.Valid && se.Option.APIVersion.Value == topAPIVer.Value
			if !same && se.Option.APIVersionRaw.Present && topAPIRaw.Present && se.Option.APIVersionRaw.Value == topAPIRaw.Value {
				same = true
			}
			if !same {
				col.AddAt("alias_conflict", SeverityBlocker, "backend", sPath+".option.apiVersion",
					se.Option.APIVersion.Pos.Line, se.Option.APIVersion.Pos.Column,
					"后端顶层 apiVersion 与 option.apiVersion 取值冲突，必须人工确认唯一生效版本")
			} else {
				col.AddAt("alias_duplicate_same_value", SeverityInfo, "backend", sPath+".option.apiVersion",
					topAPIVer.Pos.Line, topAPIVer.Pos.Column,
					"后端顶层 apiVersion 与 option.apiVersion 重复声明但取值一致，建议保留原生 option.apiVersion")
			}
			se.APIVersion = se.Option.APIVersion
			se.APIVersionRaw = se.Option.APIVersionRaw
			se.APIVersionPath = sPath + ".option.apiVersion"
		case optHasAPI:
			se.APIVersion = se.Option.APIVersion
			se.APIVersionRaw = se.Option.APIVersionRaw
			se.APIVersionPath = sPath + ".option.apiVersion"
		case topHasAPI:
			se.APIVersion = topAPIVer
			se.APIVersionRaw = topAPIRaw
			se.APIVersionPath = sPath + ".apiVersion"
		}

		if r := LookupAliased(m, sPath, "backend", "downloadURL", []string{"downloadUrl", "download_url"}, false, col); r.Found {
			dl := ReadStringField(r.ValNode, "runtime", sPath+".downloadURL", col)
			if !se.Option.DownloadURL.Present || se.Option.DownloadURL.Null {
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
			"timeout": true, "timeoutMs": true, "timeoutMillis": true, "timeout_ms": true,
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
			se.Content = ReadStringField(r.ValNode, "script", sPath+".content", col)
		}
		if r := LookupAliased(m, sPath, "script", "rank", []string{"order"}, false, col); r.Found {
			se.Rank = ReadInt64Field(r.ValNode, "script", sPath+".rank", col)
		}
		if r := LookupAliased(m, sPath, "script", "timeout", []string{"timeoutMs", "timeoutMillis", "timeout_ms"}, false, col); r.Found {
			se.TimeoutMillis = ReadInt64Field(r.ValNode, "script", sPath+".timeout", col)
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
		"pixelThreshold": true, "pixel_threshold": true,
		"start_color": true, "start-color": true, "startColor": true,
		"end_color": true, "end-color": true, "endColor": true,
		"background": true, "bgColor": true, "bg_color": true,
		"color": true, "colors": true, "theme": true, "watermark": true,
		"speedFormat": true, "speed_format": true, "speedUnit": true, "speed_unit": true, "unit": true,
		"unitBase": true, "unit_base": true,
		"endColorsSwitch": true, "end_colors_switch": true,
		"speedEndColorSwitch": true, "speed_end_color_switch": true,
		"showUnsafeTips": true, "show_unsafe_tips": true,
		"invert": true, "nightshift": true, "nightShift": true, "night_shift": true,
		"quant": true, "quantize": true, "compress": true,
		"nonCommercial": true, "non_commercial": true,
		"alpha": true, "transparent": true,
		"realtime": true, "video": true,
		"save": true, "saveLocal": true, "save_local": true,
		"protectContent": true, "protect_content": true,
		"hideIP": true, "hide_ip": true, "maskIP": true, "mask_ip": true,
		"showFullIP": true, "show_full_ip": true,
		"title": true, "logo": true, "emoji": true, "gradient": true, "grid": true,
	}

	if r := LookupAliased(n, "image", "resource", "font", []string{"fontPath", "font_path"}, false, col); r.Found {
		cfg.Font = ReadStringField(r.ValNode, "resource", "image.font", col)
	}
	if r := LookupAliased(n, "image", "resource", "emojiFont", []string{"emoji_font"}, false, col); r.Found {
		cfg.EmojiFont = ReadStringField(r.ValNode, "resource", "image.emojiFont", col)
	}
	if _, v, ok := FindMapValue(n, "logo"); ok {
		v = DerefAlias(v)
		if !IsNullNode(v) {
			if v.Kind == yaml.MappingNode {
				knownLogo := map[string]bool{"enable": true, "enabled": true, "path": true, "file": true, "url": true}
				if er := LookupAliased(v, "image.logo", "theme", "enable", []string{"enabled"}, false, col); er.Found {
					cfg.LogoEnable = ReadBoolField(er.ValNode, "theme", "image.logo.enable", false, col)
				}
				if pr := LookupAliased(v, "image.logo", "resource", "path", []string{"file"}, false, col); pr.Found {
					cfg.Logo = ReadStringField(pr.ValNode, "resource", "image.logo.path", col)
				}
				*unknowns = append(*unknowns, CollectUnknownFields(v, "image.logo", "theme", knownLogo, col)...)
			} else if v.Kind == yaml.ScalarNode && !IsQuotedStyle(v.Style) && v.Tag == "!!bool" {
				cfg.LogoEnable = ReadBoolField(v, "theme", "image.logo", false, col)
			} else {
				cfg.Logo = ReadStringField(v, "resource", "image.logo", col)
			}
		}
	}
	if _, v, ok := FindMapValue(n, "title"); ok && !IsNullNode(v) {
		cfg.TitlePresent = true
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
	if r := LookupAliased(n, "image", "theme", "pixelThreshold", []string{"pixel_threshold"}, false, col); r.Found {
		cfg.PixelThreshold = ReadStringField(r.ValNode, "theme", "image.pixelThreshold", col)
	}
	if r := LookupAliased(n, "image", "theme", "start_color", []string{"start-color", "startColor"}, false, col); r.Found {
		cfg.StartColor = ReadStringField(r.ValNode, "theme", "image.start_color", col)
		cfg.ColorItems = append(cfg.ColorItems, StructuredColorItem{Path: "image.start_color", Pos: cfg.StartColor.Pos, IsScalar: true, Value: cfg.StartColor})
	}
	if r := LookupAliased(n, "image", "theme", "end_color", []string{"end-color", "endColor"}, false, col); r.Found {
		cfg.EndColor = ReadStringField(r.ValNode, "theme", "image.end_color", col)
		cfg.ColorItems = append(cfg.ColorItems, StructuredColorItem{Path: "image.end_color", Pos: cfg.EndColor.Pos, IsScalar: true, Value: cfg.EndColor})
	}
	if r := LookupAliased(n, "image", "theme", "background", []string{"bgColor", "bg_color"}, false, col); r.Found {
		bv := DerefAlias(r.ValNode)
		if !IsNullNode(bv) && bv.Kind == yaml.MappingNode {
			parseTypedImageColorContainer(bv, "image.background", 0, &cfg.ColorItems, col, unknowns)
		} else {
			cfg.Background = ReadStringField(r.ValNode, "theme", "image.background", col)
			cfg.ColorItems = append(cfg.ColorItems, StructuredColorItem{Path: "image.background", Pos: cfg.Background.Pos, IsScalar: true, Value: cfg.Background})
		}
	}
	if r := LookupAliased(n, "image", "theme", "speedFormat", []string{"speed_format", "speedUnit", "speed_unit", "unit"}, false, col); r.Found {
		cfg.SpeedFormat = ReadStringField(r.ValNode, "theme", "image.speedFormat", col)
	}
	if r := LookupAliased(n, "image", "theme", "unitBase", []string{"unit_base"}, false, col); r.Found {
		cfg.UnitBase = ReadStringField(r.ValNode, "theme", "image.unitBase", col)
	}
	if r := LookupAliased(n, "image", "theme", "endColorsSwitch", []string{"end_colors_switch"}, false, col); r.Found {
		cfg.EndColorsSwitch = ReadBoolField(r.ValNode, "theme", "image.endColorsSwitch", false, col)
	}
	if r := LookupAliased(n, "image", "theme", "speedEndColorSwitch", []string{"speed_end_color_switch"}, false, col); r.Found {
		cfg.SpeedEndColorSwitch = ReadBoolField(r.ValNode, "theme", "image.speedEndColorSwitch", false, col)
	}
	if r := LookupAliased(n, "image", "theme", "showUnsafeTips", []string{"show_unsafe_tips"}, false, col); r.Found {
		cfg.ShowUnsafeTips = ReadBoolField(r.ValNode, "theme", "image.showUnsafeTips", false, col)
		if cfg.ShowUnsafeTips.Present && !cfg.ShowUnsafeTips.Null && cfg.ShowUnsafeTips.Valid && !cfg.ShowUnsafeTips.Value {
			col.AddAt("image_show_unsafe_tips_disabled", SeverityWarning, "theme", "image.showUnsafeTips",
				cfg.ShowUnsafeTips.Pos.Line, cfg.ShowUnsafeTips.Pos.Column,
				"image.showUnsafeTips 为 false，关闭了明文/跳过证书校验后端页脚风险提示")
		}
	}
	if r := LookupAliased(n, "image", "theme", "invert", []string{"nightshift", "nightShift", "night_shift"}, false, col); r.Found {
		cfg.Invert = ReadBoolField(r.ValNode, "theme", "image.invert", false, col)
	}
	if r := LookupAliased(n, "image", "theme", "quant", []string{"quantize"}, false, col); r.Found {
		qv := DerefAlias(r.ValNode)
		if qv != nil && qv.Kind == yaml.ScalarNode && qv.Tag == "!!int" {
			_ = ReadInt64Field(qv, "theme", "image.quant", col)
		} else {
			cfg.Quant = ReadBoolField(r.ValNode, "theme", "image.quant", false, col)
		}
	}
	if _, v, ok := FindMapValue(n, "compress"); ok && !IsNullNode(v) {
		cfg.CompressPresent = true
	}
	if _, v, ok := FindMapValue(n, "grid"); ok && !IsNullNode(v) {
		cfg.GridPresent = true
	}
	if r := LookupAliased(n, "image", "theme", "nonCommercial", []string{"non_commercial"}, false, col); r.Found {
		cfg.NonCommercial = ReadBoolField(r.ValNode, "theme", "image.nonCommercial", false, col)
	}
	if _, v, ok := FindMapValue(n, "alpha"); ok {
		cfg.Alpha = ReadFloat64Field(v, "theme", "image.alpha", col)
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
	if r := LookupAliased(n, "image", "theme", "saveLocal", []string{"save", "save_local"}, false, col); r.Found {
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

	// Structured watermark configuration.
	if _, wm, ok := FindMapValue(n, "watermark"); ok {
		wm = DerefAlias(wm)
		cfg.Watermark.Present = true
		cfg.Watermark.Pos = NodePos(wm)
		if IsNullNode(wm) {
			cfg.Watermark.Null = true
		} else if wm.Kind == yaml.MappingNode {
			knownWM := map[string]bool{
				"enable": true, "enabled": true,
				"text": true, "color": true, "alpha": true, "angle": true,
				"font": true, "fontPath": true, "font_path": true,
				"size": true, "shadow": true,
				"row-spacing": true, "row_spacing": true, "rowSpacing": true,
				"start-y": true, "start_y": true, "startY": true,
				"trace": true,
			}
			if r := LookupAliased(wm, "image.watermark", "theme", "enable", []string{"enabled"}, false, col); r.Found {
				cfg.Watermark.Enable = ReadBoolField(r.ValNode, "theme", "image.watermark.enable", false, col)
			}
			if _, v, ok := FindMapValue(wm, "text"); ok {
				cfg.Watermark.Text = ReadStringField(v, "theme", "image.watermark.text", col)
			}
			if _, v, ok := FindMapValue(wm, "color"); ok {
				parseStructuredColorObject(v, "image.watermark.color", &cfg.ColorItems, col, unknowns)
			}
			if _, v, ok := FindMapValue(wm, "alpha"); ok {
				cfg.Watermark.Alpha = ReadFloat64Field(v, "theme", "image.watermark.alpha", col)
			}
			if _, v, ok := FindMapValue(wm, "angle"); ok {
				cfg.Watermark.Angle = ReadFloat64Field(v, "theme", "image.watermark.angle", col)
			}
			if r := LookupAliased(wm, "image.watermark", "resource", "font", []string{"fontPath", "font_path"}, false, col); r.Found {
				cfg.Watermark.Font = ReadStringField(r.ValNode, "resource", "image.watermark.font", col)
			}
			if _, v, ok := FindMapValue(wm, "size"); ok {
				cfg.Watermark.Size = ReadInt64Field(v, "theme", "image.watermark.size", col)
			}
			if _, v, ok := FindMapValue(wm, "shadow"); ok {
				cfg.Watermark.Shadow = ReadBoolField(v, "theme", "image.watermark.shadow", false, col)
			}
			if r := LookupAliased(wm, "image.watermark", "theme", "row-spacing", []string{"row_spacing", "rowSpacing"}, false, col); r.Found {
				_ = ReadInt64Field(r.ValNode, "theme", "image.watermark.row-spacing", col)
			}
			if r := LookupAliased(wm, "image.watermark", "theme", "start-y", []string{"start_y", "startY"}, false, col); r.Found {
				_ = ReadInt64Field(r.ValNode, "theme", "image.watermark.start-y", col)
			}
			if _, v, ok := FindMapValue(wm, "trace"); ok {
				tr := ReadBoolField(v, "theme", "image.watermark.trace", false, col)
				if tr.Present && !tr.Null && tr.Valid && tr.Value {
					col.AddAt("image_watermark_trace_enabled", SeverityInfo, "theme", "image.watermark.trace",
						tr.Pos.Line, tr.Pos.Column,
						"image.watermark.trace 为 true（将在图片中记录发起人 UID 追踪标识），迁移时请核对隐私策略")
				}
			}
			*unknowns = append(*unknowns, CollectUnknownFields(wm, "image.watermark", "theme", knownWM, col)...)
		} else {
			col.AddAt("field_type_invalid", SeverityWarning, "theme", "image.watermark", wm.Line, wm.Column,
				"image.watermark 应为映射对象")
		}
	}

	// Structured emoji configuration.
	if _, em, ok := FindMapValue(n, "emoji"); ok {
		em = DerefAlias(em)
		cfg.Emoji.Present = true
		cfg.Emoji.Pos = NodePos(em)
		if IsNullNode(em) {
			cfg.Emoji.Null = true
		} else if em.Kind == yaml.MappingNode {
			knownEmoji := map[string]bool{"enable": true, "enabled": true, "source": true}
			if r := LookupAliased(em, "image.emoji", "theme", "enable", []string{"enabled"}, false, col); r.Found {
				cfg.Emoji.Enable = ReadBoolField(r.ValNode, "theme", "image.emoji.enable", false, col)
			}
			if _, v, ok := FindMapValue(em, "source"); ok {
				cfg.Emoji.Source = ReadStringField(v, "theme", "image.emoji.source", col)
			}
			*unknowns = append(*unknowns, CollectUnknownFields(em, "image.emoji", "theme", knownEmoji, col)...)
		} else {
			cfg.Emoji.Enable = ReadBoolField(em, "theme", "image.emoji", false, col)
		}
	}

	// Typed `image.color` / `image.theme` parsing (distinguishing value/end_color vs name/alpha/label and iterating arrays).
	if r := LookupAliased(n, "image", "theme", "color", []string{"colors"}, false, col); r.Found {
		cm := DerefAlias(r.ValNode)
		if !IsNullNode(cm) {
			if cm.Kind == yaml.MappingNode {
				parseTypedImageColorContainer(cm, "image.color", 0, &cfg.ColorItems, col, unknowns)
			} else {
				col.AddAt("field_type_invalid", SeverityWarning, "theme", "image.color", cm.Line, cm.Column,
					"image.color 应为映射对象")
			}
		}
	}
	if _, th, ok := FindMapValue(n, "theme"); ok {
		th = DerefAlias(th)
		if !IsNullNode(th) && th.Kind == yaml.MappingNode {
			parseTypedImageColorContainer(th, "image.theme", 0, &cfg.ColorItems, col, unknowns)
		}
	}

	*unknowns = append(*unknowns, CollectUnknownFields(n, "image", "theme", known, col)...)
	return cfg
}

func isKnownImageColorGroupKey(key string) bool {
	switch key {
	case "delay", "speed", "yes", "no", "warn", "na", "fail", "wait", "outwall",
		"inbound", "outbound", "script", "scriptTitle", "speedTitle", "topoTitle",
		"iprisk", "ipriskHigh", "ipriskLow", "ipriskMedium", "ipriskVeryHigh",
		"outColor", "xline", "yline", "font",
		"background", "grid", "text", "title", "border", "line":
		return true
	}
	return false
}

func isColorEntryStructMap(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	for _, k := range []string{"value", "end_color", "end-color", "endColor", "start_color", "start-color", "startColor"} {
		if _, _, ok := FindMapValue(m, k); ok {
			return true
		}
	}
	_, hasAlpha, okA := FindMapValue(m, "alpha")
	_ = hasAlpha
	_, _, okL := FindMapValue(m, "label")
	_, _, okN := FindMapValue(m, "name")
	return okA && (okL || okN)
}

func parseStructuredColorObject(m *yaml.Node, path string, out *[]StructuredColorItem, col *Collector, unknowns *[]UnknownEntry) {
	m = DerefAlias(m)
	if IsNullNode(m) {
		return
	}
	if m.Kind == yaml.ScalarNode {
		sf := ReadStringField(m, "theme", path, col)
		*out = append(*out, StructuredColorItem{Path: path, Pos: sf.Pos, IsScalar: true, Value: sf})
		return
	}
	if m.Kind != yaml.MappingNode {
		col.AddAt("field_type_invalid", SeverityWarning, "theme", path, m.Line, m.Column,
			"颜色配置项应为色值字符串或结构化颜色映射")
		return
	}

	knownEntry := map[string]bool{
		"value": true, "alpha": true, "label": true, "name": true,
		"end_color": true, "end-color": true, "endColor": true,
		"start_color": true, "start-color": true, "startColor": true,
	}

	item := StructuredColorItem{
		Path: path,
		Pos:  NodePos(m),
	}
	if _, v, ok := FindMapValue(m, "value"); ok {
		item.Value = ReadStringField(v, "theme", path+".value", col)
	}
	if r := LookupAliased(m, path, "theme", "end_color", []string{"end-color", "endColor"}, false, col); r.Found {
		item.EndColor = ReadStringField(r.ValNode, "theme", path+".end_color", col)
	}
	if r := LookupAliased(m, path, "theme", "start_color", []string{"start-color", "startColor"}, false, col); r.Found {
		item.StartColor = ReadStringField(r.ValNode, "theme", path+".start_color", col)
	}
	if _, v, ok := FindMapValue(m, "alpha"); ok {
		item.Alpha = ReadFloat64Field(v, "theme", path+".alpha", col)
	}
	// `label` (numeric or string threshold) and `name` (display label) are valid metadata fields, NOT colors.
	*out = append(*out, item)
	*unknowns = append(*unknowns, CollectUnknownFields(m, path, "theme", knownEntry, col)...)
}

func parseTypedImageColorContainer(m *yaml.Node, basePath string, depth int, out *[]StructuredColorItem, col *Collector, unknowns *[]UnknownEntry) {
	if m == nil || m.Kind != yaml.MappingNode || depth > 4 {
		return
	}
	// Check top-level end_color/end-color and start_color/start-color aliases directly on this container.
	if er := LookupAliased(m, basePath, "theme", "end_color", []string{"end-color", "endColor"}, false, col); er.Found {
		sf := ReadStringField(er.ValNode, "theme", basePath+".end_color", col)
		*out = append(*out, StructuredColorItem{Path: basePath + ".end_color", Pos: sf.Pos, IsScalar: true, Value: sf})
	}
	if sr := LookupAliased(m, basePath, "theme", "start_color", []string{"start-color", "startColor"}, false, col); sr.Found {
		sf := ReadStringField(sr.ValNode, "theme", basePath+".start_color", col)
		*out = append(*out, StructuredColorItem{Path: basePath + ".start_color", Pos: sf.Pos, IsScalar: true, Value: sf})
	}

	for _, e := range MappingEntries(m) {
		if e.Key == nil {
			continue
		}
		k := e.Key.Value
		if k == "end_color" || k == "end-color" || k == "endColor" || k == "start_color" || k == "start-color" || k == "startColor" {
			continue
		}
		var entryPath string
		if isKnownImageColorGroupKey(k) {
			entryPath = basePath + "." + k
		} else {
			entryPath = fmt.Sprintf("%s[%d]", basePath, e.Index)
		}

		v := DerefAlias(e.Val)
		if IsNullNode(v) {
			continue
		}
		switch v.Kind {
		case yaml.ScalarNode:
			sf := ReadStringField(v, "theme", entryPath, col)
			*out = append(*out, StructuredColorItem{Path: entryPath, Pos: sf.Pos, IsScalar: true, Value: sf})
		case yaml.SequenceNode:
			for j, elem := range v.Content {
				parseStructuredColorObject(elem, fmt.Sprintf("%s[%d]", entryPath, j), out, col, unknowns)
			}
		case yaml.MappingNode:
			if isColorEntryStructMap(v) {
				parseStructuredColorObject(v, entryPath, out, col, unknowns)
			} else {
				parseTypedImageColorContainer(v, entryPath, depth+1, out, col, unknowns)
			}
		}
	}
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
		"mode": true, "backend": true, "type": true,
		"host": true, "port": true, "address": true, "url": true,
		"target":   true,
		"template": true, "remoteConfig": true, "remote_config": true,
		"substore": true, "subStore": true, "sub_store": true,
		"defaults": true, "params": true, "defaultParams": true, "default_params": true,
	}
	if r := LookupAliased(n, "subconverter", "external", "enable", []string{"enabled"}, false, col); r.Found {
		cfg.Enable = ReadBoolField(r.ValNode, "external", "subconverter.enable", false, col)
	}
	if r := LookupAliased(n, "subconverter", "external", "disable", []string{"disabled"}, false, col); r.Found {
		cfg.Disable = ReadBoolField(r.ValNode, "external", "subconverter.disable", false, col)
	}
	if r := LookupAliased(n, "subconverter", "external", "mode", []string{"backend", "type"}, false, col); r.Found {
		cfg.Mode = ReadStringField(r.ValNode, "external", "subconverter.mode", col)
	}
	if _, v, ok := FindMapValue(n, "host"); ok {
		cfg.Host = ReadStringField(v, "external", "subconverter.host", col)
	}
	if _, v, ok := FindMapValue(n, "port"); ok {
		cfg.Port = ReadInt64Field(v, "external", "subconverter.port", col)
	}
	if r := LookupAliased(n, "subconverter", "external", "address", []string{"url"}, false, col); r.Found {
		cfg.Address = ReadStringField(r.ValNode, "external", "subconverter.address", col)
	}
	if r := LookupAliased(n, "subconverter", "external", "remoteConfig", []string{"remote_config"}, false, col); r.Found {
		cfg.RemoteConfig = ReadStringField(r.ValNode, "external", "subconverter.remoteConfig", col)
	}
	if _, v, ok := FindMapValue(n, "template"); ok {
		v = DerefAlias(v)
		if !IsNullNode(v) {
			if v.Kind == yaml.MappingNode {
				knownTpl := map[string]bool{"backend": true, "url": true, "substore": true, "subconverter": true}
				if br := LookupAliased(v, "subconverter.template", "external", "backend", []string{"url"}, false, col); br.Found {
					cfg.TemplateBackend = ReadStringField(br.ValNode, "external", "subconverter.template.backend", col)
				}
				*unknowns = append(*unknowns, CollectUnknownFields(v, "subconverter.template", "external", knownTpl, col)...)
			} else {
				cfg.Template = ReadStringField(v, "external", "subconverter.template", col)
			}
		}
	}
	if r := LookupAliased(n, "subconverter", "external", "defaults", []string{"params", "defaultParams", "default_params"}, false, col); r.Found {
		dv := DerefAlias(r.ValNode)
		if !IsNullNode(dv) {
			cfg.DefaultsPresent = true
			if dv.Kind == yaml.MappingNode {
				// Koipy `subconverter.defaults` documents standard keys (`host`/`port`/`scheme`/`target` etc.)
				// PLUS arbitrary user-defined `$Key` template variables (e.g. `ua`). Keep any security-like
				// unknown key blocked; treat benign non-security template variables as documented placeholders.
				knownDef := map[string]bool{
					"host": true, "port": true, "scheme": true, "target": true, "ua": true,
					"include": true, "exclude": true,
					"udp": true, "tfo": true, "scv": true, "emoji": true, "tls13": true,
					"append_type": true, "remoteConfig": true, "config": true, "new_name": true,
					"list": true, "sort": true, "insert": true, "expand": true, "classic": true,
					"filename": true, "interval": true, "strict": true, "fakeSub": true,
				}
				secIdx := 0
				for _, e := range MappingEntries(dv) {
					if e.Key == nil || knownDef[e.Key.Value] {
						continue
					}
					if IsSecurityOrPermissionField("external", e.Key.Value) {
						pos := NodePos(e.Key)
						uPath := fmt.Sprintf("subconverter.defaults.__unknown[%d]", secIdx)
						secIdx++
						*unknowns = append(*unknowns, UnknownEntry{
							Scope: "external", ParentPath: "subconverter.defaults", Index: secIdx - 1,
							Pos: pos, Security: true, rawKey: e.Key.Value, rawNode: e.Val,
						})
						col.AddAt("unknown_security_or_permission_field", SeverityBlocker, "external", uPath, pos.Line, pos.Column,
							"检测到无法解释的权限或安全策略未知字段，已保留在内存并阻断对应范围（原始键名与值已脱敏）")
					} else {
						cfg.CustomTemplateVars++
					}
				}
				if cfg.CustomTemplateVars > 0 {
					col.AddAt("subconverter_custom_template_vars", SeverityInfo, "external", "subconverter.defaults",
						dv.Line, dv.Column,
						fmt.Sprintf("subconverter.defaults 包含 %d 个自定义模板占位变量（键与值已脱敏）", cfg.CustomTemplateVars))
				}
			}
		}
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
		"cacheTime": true, "cache_time": true, "cache": true,
		"blacklist": true, "domainBlacklist": true, "domain_blacklist": true, "urlBlacklist": true, "url_blacklist": true,
		"substore": true, "subStore": true, "sub_store": true, "fixedSubStore": true, "fixed_substore": true,
		"age": true, "timeout": true, "maxSize": true, "max_size": true,
	}
	if r := LookupAliased(n, "subscription", "external", "userAgent", []string{"user_agent", "ua"}, false, col); r.Found {
		cfg.UserAgent = ReadStringField(r.ValNode, "external", "subscription.userAgent", col)
	}
	if r := LookupAliased(n, "subscription", "external", "proxy", []string{"httpProxy", "http_proxy"}, false, col); r.Found {
		cfg.Proxy = ReadStringField(r.ValNode, "external", "subscription.proxy", col)
	}
	if r := LookupAliased(n, "subscription", "external", "cacheTime", []string{"cache_time", "cache"}, false, col); r.Found {
		v := DerefAlias(r.ValNode)
		if v != nil && v.Kind == yaml.ScalarNode {
			cfg.CacheTime = ReadInt64Field(v, "external", "subscription.cacheTime", col)
		}
	}
	if r := LookupAliased(n, "subscription", "external", "blacklist", []string{"domainBlacklist", "domain_blacklist", "urlBlacklist", "url_blacklist"}, true, col); r.Found {
		bl := DerefAlias(r.ValNode)
		if bl != nil && bl.Kind == yaml.SequenceNode {
			cfg.BlacklistCount = len(bl.Content)
		}
	}
	if r := LookupAliased(n, "subscription", "external", "substore", []string{"subStore", "sub_store", "fixedSubStore", "fixed_substore"}, false, col); r.Found {
		v := DerefAlias(r.ValNode)
		if !IsNullNode(v) {
			if v.Kind == yaml.ScalarNode && strings.TrimSpace(v.Value) == "" {
				// Empty scalar placeholder is not an active external Sub-Store reference.
			} else {
				cfg.SubStorePresent = true
				cfg.SubStorePos = NodePos(r.KeyNode)
			}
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
					"secretKey": true, "privateKey": true, "private_key": true, "secret_key": true, "identity": true,
					"publicKeyHeader": true, "public_key_header": true,
				}
				if er := LookupAliased(av, "subscription.age", "external", "enable", []string{"enabled"}, false, col); er.Found {
					cfg.AgeEnable = ReadBoolField(er.ValNode, "external", "subscription.age.enable", false, col)
				}
				if pr := LookupAliased(av, "subscription.age", "external", "publicKey", []string{"public_key", "recipient"}, false, col); pr.Found {
					cfg.AgePublicPresent = true
					sf := ReadStringField(pr.ValNode, "external", "subscription.age.publicKey", col)
					if sf.Present && !sf.Null && sf.Valid && strings.TrimSpace(sf.Value) != "" {
						cfg.AgePublicNonEmpty = true
					}
				}
				if kr := LookupAliased(av, "subscription.age", "external", "secretKey", []string{"privateKey", "private_key", "secret_key", "identity"}, true, col); kr.Found {
					cfg.AgeSecretPresent = true
					sf := ReadStringField(kr.ValNode, "external", "subscription.age.secretKey", col)
					if sf.Present && !sf.Null && sf.Valid && strings.TrimSpace(sf.Value) != "" {
						cfg.AgeSecretNonEmpty = true
					}
				}
				if hr := LookupAliased(av, "subscription.age", "external", "publicKeyHeader", []string{"public_key_header"}, false, col); hr.Found {
					cfg.AgePublicHeader = ReadStringField(hr.ValNode, "external", "subscription.age.publicKeyHeader", col)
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
		"address": true, "host": true, "addr": true, "listen": true,
		"port":     true,
		"password": true, "accessPassword": true, "access_password": true,
		"tls":         true,
		"tlsCertFile": true, "cert": true, "tlsCert": true, "tls_cert": true, "tls_cert_file": true,
		"tlsKeyFile": true, "key": true, "tlsKey": true, "tls_key": true, "tls_key_file": true,
		"allowOrigins": true, "allow_origins": true, "cors": true,
		"portal": true, "externalAuth": true, "external_auth": true,
	}
	if r := LookupAliased(n, "webapi", "webapi", "enable", []string{"enabled"}, true, col); r.Found {
		cfg.Enable = ReadBoolField(r.ValNode, "webapi", "webapi.enable", true, col)
	}
	if r := LookupAliased(n, "webapi", "webapi", "address", []string{"host", "addr", "listen"}, false, col); r.Found {
		cfg.Host = ReadStringField(r.ValNode, "webapi", "webapi.address", col)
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
			knownTLS := map[string]bool{
				"enable": true, "enabled": true,
				"tlsCertFile": true, "cert": true, "tlsKeyFile": true, "key": true,
			}
			if er := LookupAliased(v, "webapi.tls", "webapi", "enable", []string{"enabled"}, true, col); er.Found {
				cfg.TLSEnable = ReadBoolField(er.ValNode, "webapi", "webapi.tls.enable", true, col)
			}
			if cr := LookupAliased(v, "webapi.tls", "webapi", "tlsCertFile", []string{"cert"}, true, col); cr.Found {
				cfg.TLSCert = ReadStringField(cr.ValNode, "webapi", "webapi.tls.tlsCertFile", col)
			}
			if kr := LookupAliased(v, "webapi.tls", "webapi", "tlsKeyFile", []string{"key"}, true, col); kr.Found {
				cfg.TLSKey = ReadStringField(kr.ValNode, "webapi", "webapi.tls.tlsKeyFile", col)
			}
			*unknowns = append(*unknowns, CollectUnknownFields(v, "webapi.tls", "webapi", knownTLS, col)...)
		} else {
			cfg.TLSEnable = ReadBoolField(v, "webapi", "webapi.tls", true, col)
		}
	}
	if r := LookupAliased(n, "webapi", "webapi", "tlsCertFile", []string{"cert", "tlsCert", "tls_cert", "tls_cert_file"}, true, col); r.Found {
		cf := ReadStringField(r.ValNode, "webapi", "webapi.tlsCertFile", col)
		if cfg.TLSCert.Present && !cfg.TLSCert.Null && cf.Present && !cf.Null && cfg.TLSCert.Value != cf.Value {
			col.AddAt("alias_conflict", SeverityBlocker, "webapi", "webapi.tlsCertFile", cf.Pos.Line, cf.Pos.Column,
				"webapi.tls 与顶层 tlsCertFile 取值冲突")
		}
		cfg.TLSCert = cf
	}
	if r := LookupAliased(n, "webapi", "webapi", "tlsKeyFile", []string{"key", "tlsKey", "tls_key", "tls_key_file"}, true, col); r.Found {
		kf := ReadStringField(r.ValNode, "webapi", "webapi.tlsKeyFile", col)
		if cfg.TLSKey.Present && !cfg.TLSKey.Null && kf.Present && !kf.Null && cfg.TLSKey.Value != kf.Value {
			col.AddAt("alias_conflict", SeverityBlocker, "webapi", "webapi.tlsKeyFile", kf.Pos.Line, kf.Pos.Column,
				"webapi.tls 与顶层 tlsKeyFile 取值冲突")
		}
		cfg.TLSKey = kf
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
