package migrate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// MaxConfigFileBytes caps the size of an input Koipy YAML file to prevent DoS.
	MaxConfigFileBytes int64 = 16 << 20 // 16 MiB
	// MaxAliasDepth caps recursive YAML alias traversal.
	MaxAliasDepth = 16
	// MaxASTNodes caps total visited AST nodes including alias expansions.
	MaxASTNodes = 200000
)

var yamlLineRegex = regexp.MustCompile(`line\s+(\d+)`)

// Pos represents a 1-based source location in a YAML file.
type Pos struct {
	Line   int
	Column int
}

// NodePos extracts 1-based line and column from a yaml.Node.
func NodePos(n *yaml.Node) Pos {
	if n == nil {
		return Pos{}
	}
	return Pos{Line: n.Line, Column: n.Column}
}

// DerefAlias resolves a YAML alias node safely up to MaxAliasDepth.
func DerefAlias(n *yaml.Node) *yaml.Node {
	depth := 0
	for n != nil && n.Kind == yaml.AliasNode && depth < MaxAliasDepth {
		n = n.Alias
		depth++
	}
	return n
}

// IsNullNode reports whether n represents an explicit YAML null/empty scalar.
func IsNullNode(n *yaml.Node) bool {
	n = DerefAlias(n)
	if n == nil {
		return true
	}
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}

// IsQuotedStyle reports whether a YAML scalar was explicitly quoted.
func IsQuotedStyle(style yaml.Style) bool {
	return style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
}

// FieldState captures field presence, explicit null, and source coordinates.
type FieldState struct {
	Present bool
	Null    bool
	Pos     Pos
}

// StringField preserves presence, explicit null, quoting, and raw value (kept in memory only).
type StringField struct {
	FieldState
	Value  string
	Quoted bool
	Valid  bool
}

// BoolField preserves presence, explicit null, and strict boolean value (distinguishing false vs absent).
type BoolField struct {
	FieldState
	Value bool
	Valid bool
}

// Int64Field preserves presence, explicit null, and lossless signed 64-bit integer value.
type Int64Field struct {
	FieldState
	Value int64
	Valid bool
}

// Float64Field preserves presence, explicit null, and numeric float/int value (e.g. echoLimit: 0.8).
type Float64Field struct {
	FieldState
	Value float64
	Valid bool
}

// StringListItem represents a single entry in an ordered string list with its source location.
type StringListItem struct {
	Value  string
	Null   bool
	Quoted bool
	Pos    Pos
}

// StringListField preserves presence, explicit null, single-value vs list form, and order.
type StringListField struct {
	FieldState
	WasScalar bool
	Items     []StringListItem
	Valid     bool
}

// UnknownEntry keeps an unrecognized field in memory without ever printing its key or value.
type UnknownEntry struct {
	Scope      string
	ParentPath string
	Index      int
	Pos        Pos
	Security   bool
	rawKey     string
	rawNode    *yaml.Node
}

// ReadConfigSnapshot reads a YAML file strictly read-only into an immutable byte slice,
// enforcing regular-file and MaxConfigFileBytes checks without leaking file contents or paths.
func ReadConfigSnapshot(path string, col *Collector) ([]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		col.Add("config_unreadable", SeverityError, "config", "--config",
			"无法以只读方式打开指定配置文件（文件不存在、权限不足或路径无效）")
		return nil, false
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		col.Add("config_unreadable", SeverityError, "config", "--config",
			"无法读取指定配置文件元数据")
		return nil, false
	}
	if st.IsDir() {
		col.Add("config_is_directory", SeverityError, "config", "--config",
			"指定的配置文件路径是目录而非常规文件")
		return nil, false
	}
	if st.Size() > MaxConfigFileBytes {
		col.Add("config_too_large", SeverityError, "config", "--config",
			"配置文件体积超过离线预检上限（16 MiB）")
		return nil, false
	}

	lr := io.LimitReader(f, MaxConfigFileBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		col.Add("config_unreadable", SeverityError, "config", "--config",
			"读取配置文件内容失败")
		return nil, false
	}
	if int64(len(data)) > MaxConfigFileBytes {
		col.Add("config_too_large", SeverityError, "config", "--config",
			"配置文件体积超过离线预检上限（16 MiB）")
		return nil, false
	}
	return data, true
}

// ParseYAMLRootBytes parses an already-read YAML snapshot, rejecting malformed YAML, alias bombs,
// empty/non-mapping roots, multi-document streams, and duplicate mapping keys anywhere in the document.
// Underlying YAML parser text is NEVER leaked into diagnostics.
func ParseYAMLRootBytes(data []byte, col *Collector) (*yaml.Node, bool) {
	if len(bytes.TrimSpace(data)) == 0 {
		col.Add("yaml_empty_document", SeverityError, "yaml", "$",
			"配置文件为空，缺少顶层映射")
		return nil, false
	}

	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			col.Add("yaml_empty_document", SeverityError, "yaml", "$",
				"配置文件不包含有效 YAML 文档")
			return nil, false
		}
		line := extractYAMLErrorLine(err)
		col.AddAt("yaml_parse_error", SeverityError, "yaml", "$", line, 0,
			"YAML 语法解析失败（原始行内容已脱敏，请核对语法、缩进与引号）")
		return nil, false
	}

	// Reject multi-document YAML streams to avoid silent truncation.
	var second yaml.Node
	if err := dec.Decode(&second); err == nil {
		col.AddAt("yaml_multiple_documents", SeverityError, "yaml", "$", second.Line, second.Column,
			"配置文件包含多个 YAML 文档，只读预检仅接受单个顶层映射文档")
		return nil, false
	} else if !errors.Is(err, io.EOF) {
		line := extractYAMLErrorLine(err)
		col.AddAt("yaml_parse_error", SeverityError, "yaml", "$", line, 0,
			"YAML 后续内容语法解析失败（原始行内容已脱敏）")
		return nil, false
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		col.Add("yaml_empty_document", SeverityError, "yaml", "$",
			"配置文件不包含有效 YAML 根节点")
		return nil, false
	}

	root := DerefAlias(doc.Content[0])
	if root == nil || IsNullNode(root) {
		col.AddAt("yaml_empty_document", SeverityError, "yaml", "$", doc.Content[0].Line, doc.Content[0].Column,
			"配置文件顶层为空或 null，缺少顶层映射")
		return nil, false
	}
	if root.Kind != yaml.MappingNode {
		col.AddAt("yaml_root_not_mapping", SeverityError, "yaml", "$", root.Line, root.Column,
			"配置文件顶层必须是 YAML 映射对象")
		return nil, false
	}

	// Validate AST safety (alias expansion budget & cycle detection) and check duplicate keys everywhere.
	visitedBudget := 0
	if !validateASTAndDuplicateKeys(root, "$", 0, map[*yaml.Node]bool{}, &visitedBudget, col) {
		return nil, false
	}
	if col.HasErrors() {
		return nil, false
	}

	return root, true
}

// LoadYAMLRoot reads a YAML file strictly read-only, rejects malformed YAML, alias bombs,
// empty/non-mapping roots, and duplicate mapping keys anywhere in the document.
// Underlying YAML parser text is NEVER leaked into diagnostics so sensitive values on bad lines
// cannot escape into stdout/stderr.
func LoadYAMLRoot(path string, col *Collector) (*yaml.Node, bool) {
	data, ok := ReadConfigSnapshot(path, col)
	if !ok {
		return nil, false
	}
	return ParseYAMLRootBytes(data, col)
}

func extractYAMLErrorLine(err error) int {
	if err == nil {
		return 0
	}
	m := yamlLineRegex.FindStringSubmatch(err.Error())
	if len(m) == 2 {
		if n, convErr := strconv.Atoi(m[1]); convErr == nil && n > 0 {
			return n
		}
	}
	return 0
}

// isDynamicKeyParent returns true when a mapping's keys are user-chosen dynamic names
// (backend IDs, rule names, language codes, etc.) so paths use numeric entry indices instead of raw keys.
func isDynamicKeyParent(path string) bool {
	switch path {
	case "slaveConfig.slaves", "rules", "bot.commands", "scriptConfig.scripts",
		"translation.resources", "image.color", "image.colors", "image.theme":
		return true
	}
	return false
}

// isKnownTopLevelKey reports whether key is one of the 16 documented Koipy top-level blocks
// (or a known alias like log_level).
func isKnownTopLevelKey(key string) bool {
	switch key {
	case "admin", "user", "bot", "callbacks", "image", "license",
		"log-level", "log_level", "network", "rules", "runtime",
		"scriptConfig", "slaveConfig", "subconverter", "subscription",
		"translation", "webapi":
		return true
	}
	return false
}

func validateASTAndDuplicateKeys(n *yaml.Node, path string, aliasDepth int, activeAliases map[*yaml.Node]bool, budget *int, col *Collector) bool {
	if n == nil {
		return true
	}
	*budget++
	if *budget > MaxASTNodes {
		col.AddAt("yaml_complexity_limit", SeverityError, "yaml", path, n.Line, n.Column,
			"YAML 结构展开节点数超过安全上限，拒绝继续解析")
		return false
	}

	if n.Kind == yaml.AliasNode {
		if aliasDepth >= MaxAliasDepth {
			col.AddAt("yaml_alias_depth_exceeded", SeverityError, "yaml", path, n.Line, n.Column,
				"YAML 别名引用嵌套过深，拒绝继续解析")
			return false
		}
		target := n.Alias
		if target == nil {
			col.AddAt("yaml_parse_error", SeverityError, "yaml", path, n.Line, n.Column,
				"YAML 别名引用目标无效")
			return false
		}
		if activeAliases[target] {
			col.AddAt("yaml_alias_cycle", SeverityError, "yaml", path, n.Line, n.Column,
				"YAML 存在循环别名引用，拒绝继续解析")
			return false
		}
		activeAliases[target] = true
		ok := validateASTAndDuplicateKeys(target, path, aliasDepth+1, activeAliases, budget, col)
		delete(activeAliases, target)
		return ok
	}

	switch n.Kind {
	case yaml.MappingNode:
		seen := make(map[string]Pos, len(n.Content)/2)
		dynamicParent := isDynamicKeyParent(path)
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode := DerefAlias(n.Content[i])
			vNode := n.Content[i+1]
			if kNode == nil || kNode.Kind != yaml.ScalarNode {
				col.AddAt("yaml_non_scalar_key", SeverityError, "yaml", path, n.Content[i].Line, n.Content[i].Column,
					"YAML 映射包含非标量键，无法安全解析")
				return false
			}
			// YAML 1.2 key string (yaml.v3 keeps quoted 'yes'/'no' as strings, and unquoted yes/no as strings too).
			keyVal := kNode.Value
			if _, exists := seen[keyVal]; exists {
				// Never echo the raw duplicate key text to prevent leaking secrets.
				col.AddAt("yaml_duplicate_key", SeverityError, "yaml", path, kNode.Line, kNode.Column,
					"检测到重复的 YAML 映射键（原始键名已脱敏）")
				continue
			}
			seen[keyVal] = NodePos(kNode)

			var childPath string
			entryIdx := i / 2
			if dynamicParent {
				childPath = fmt.Sprintf("%s[%d]", path, entryIdx)
			} else if path == "$" {
				if isKnownTopLevelKey(keyVal) {
					childPath = keyVal
				} else {
					childPath = fmt.Sprintf("$.__unknown[%d]", entryIdx)
				}
			} else {
				// For nested fixed paths inside unknown subtrees, keep anonymous index path to avoid echoing unknown keys.
				if strings.Contains(path, "__unknown") || !isSafeFixedSubKey(keyVal) {
					childPath = fmt.Sprintf("%s.__entry[%d]", path, entryIdx)
				} else {
					childPath = path + "." + keyVal
				}
			}
			if !validateASTAndDuplicateKeys(vNode, childPath, aliasDepth, activeAliases, budget, col) {
				return false
			}
		}
	case yaml.SequenceNode:
		for i, elem := range n.Content {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			if !validateASTAndDuplicateKeys(elem, childPath, aliasDepth, activeAliases, budget, col) {
				return false
			}
		}
	}
	return true
}

// isSafeFixedSubKey allows only short ASCII identifier-like documented keys into static diagnostic paths
// during initial duplicate-key walking, preventing arbitrary user-authored dynamic keys from entering paths.
func isSafeFixedSubKey(key string) bool {
	switch key {
	case "admin", "user", "bot", "callbacks", "image", "license", "log-level", "log_level",
		"network", "rules", "runtime", "scriptConfig", "slaveConfig", "subconverter", "subscription",
		"translation", "webapi", "commands", "slaves", "scripts", "resources", "option", "options",
		"health", "healthCheck", "speedScheduling", "tls", "age", "watermark", "theme", "color", "colors",
		"delay", "speed", "yes", "no", "warn", "na", "fail", "wait", "outwall", "inbound", "outbound",
		"script", "scriptTitle", "speedTitle", "topoTitle",
		"iprisk", "ipriskHigh", "ipriskLow", "ipriskMedium", "ipriskVeryHigh",
		"outColor", "xline", "yline", "font", "background", "grid", "emoji", "logo", "title",
		"geo", "geoip", "default", "defaults", "template", "limits", "adminLimits", "userLimits",
		"proxy", "httpProxy", "socks5Proxy",
		"onMessage", "onPreSend", "onResult", "inviteGroup", "invite_group", "guestMode", "bypass",
		"bypassMode", "substore", "subStore", "portal", "cors":
		return true
	}
	return false
}

// MapEntry holds a key/value AST pair and its 0-based entry index within the parent mapping.
type MapEntry struct {
	Index int
	Key   *yaml.Node
	Val   *yaml.Node
}

// MappingEntries returns all key/value pairs from a MappingNode in original document order.
func MappingEntries(m *yaml.Node) []MapEntry {
	m = DerefAlias(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	out := make([]MapEntry, 0, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, MapEntry{
			Index: i / 2,
			Key:   DerefAlias(m.Content[i]),
			Val:   m.Content[i+1],
		})
	}
	return out
}

// FindMapValue looks up an exact key inside a MappingNode.
func FindMapValue(m *yaml.Node, key string) (*yaml.Node, *yaml.Node, bool) {
	m = DerefAlias(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil, false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := DerefAlias(m.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && k.Value == key {
			return k, m.Content[i+1], true
		}
	}
	return nil, nil, false
}

// AliasedLookupResult contains the resolved node when reading a canonical key and optional aliases.
type AliasedLookupResult struct {
	Found       bool
	KeyNode     *yaml.Node
	ValNode     *yaml.Node
	MatchedName string
	UsedAlias   bool
	Conflict    bool
}

// LookupAliased checks canonical plus aliases in m. If multiple keys are present, it compares
// their normalized values and reports either alias_conflict (warning or blocker if securitySensitive)
// or alias_duplicate_same_value (info) without echoing raw values.
func LookupAliased(m *yaml.Node, parentPath, scope, canonical string, aliases []string, securitySensitive bool, col *Collector) AliasedLookupResult {
	type match struct {
		name  string
		kNode *yaml.Node
		vNode *yaml.Node
	}
	names := make([]string, 0, 1+len(aliases))
	names = append(names, canonical)
	names = append(names, aliases...)

	var matches []match
	for _, name := range names {
		if k, v, ok := FindMapValue(m, name); ok {
			matches = append(matches, match{name: name, kNode: k, vNode: v})
		}
	}
	if len(matches) == 0 {
		return AliasedLookupResult{}
	}

	chosen := matches[0]
	res := AliasedLookupResult{
		Found:       true,
		KeyNode:     chosen.kNode,
		ValNode:     chosen.vNode,
		MatchedName: chosen.name,
		UsedAlias:   chosen.name != canonical,
	}

	fieldPath := joinPath(parentPath, canonical)
	if len(matches) > 1 {
		conflict := false
		for _, other := range matches[1:] {
			if !yamlNodesSemanticallyEqual(chosen.vNode, other.vNode) {
				conflict = true
				break
			}
		}
		res.Conflict = conflict
		conflictPos := NodePos(matches[1].kNode)
		if conflict {
			sev := SeverityWarning
			if securitySensitive {
				sev = SeverityBlocker
			}
			col.AddAt("alias_conflict", sev, scope, fieldPath, conflictPos.Line, conflictPos.Column,
				"同义别名字段同时出现且取值冲突，需人工确认唯一生效值")
		} else {
			col.AddAt("alias_duplicate_same_value", SeverityInfo, scope, fieldPath, conflictPos.Line, conflictPos.Column,
				"同义别名字段重复出现但取值一致，建议迁移时统一为规范键名")
		}
	}

	return res
}

func yamlNodesSemanticallyEqual(a, b *yaml.Node) bool {
	a = DerefAlias(a)
	b = DerefAlias(b)
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if IsNullNode(a) && IsNullNode(b) {
		return true
	}
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case yaml.ScalarNode:
		return a.Tag == b.Tag && a.Value == b.Value
	case yaml.SequenceNode:
		if len(a.Content) != len(b.Content) {
			return false
		}
		for i := range a.Content {
			if !yamlNodesSemanticallyEqual(a.Content[i], b.Content[i]) {
				return false
			}
		}
		return true
	case yaml.MappingNode:
		if len(a.Content) != len(b.Content) {
			return false
		}
		aEntries := MappingEntries(a)
		for _, ae := range aEntries {
			if ae.Key == nil {
				return false
			}
			_, bv, ok := FindMapValue(b, ae.Key.Value)
			if !ok || !yamlNodesSemanticallyEqual(ae.Val, bv) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func joinPath(parent, child string) string {
	if parent == "" || parent == "$" {
		return child
	}
	return parent + "." + child
}

// ReadStringField parses a scalar string node while preserving presence, explicit null, and quoting.
// Quoted values like "yes"/"no" are always accepted as strings and never coerced to bool.
func ReadStringField(n *yaml.Node, scope, path string, col *Collector) StringField {
	if n == nil {
		return StringField{}
	}
	n = DerefAlias(n)
	pos := NodePos(n)
	if IsNullNode(n) {
		return StringField{
			FieldState: FieldState{Present: true, Null: true, Pos: pos},
			Valid:      true,
		}
	}
	if n.Kind != yaml.ScalarNode {
		col.AddAt("field_type_invalid", SeverityWarning, scope, path, pos.Line, pos.Column,
			"期望标量字符串，但实际为复合结构")
		return StringField{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	quoted := IsQuotedStyle(n.Style)
	if !quoted && n.Tag == "!!bool" {
		col.AddAt("yaml_scalar_bool_where_string_expected", SeverityWarning, scope, path, pos.Line, pos.Column,
			"字段解析为布尔值而非字符串；如需文本请使用引号包裹")
	}
	return StringField{
		FieldState: FieldState{Present: true, Pos: pos},
		Value:      n.Value,
		Quoted:     quoted,
		Valid:      true,
	}
}

// ReadBoolField parses a strict YAML boolean field, rejecting quoted strings ("yes"/"no"/"true"/"false")
// and ambiguous YAML 1.1 unquoted yes/no/on/off without silent misinterpretation.
func ReadBoolField(n *yaml.Node, scope, path string, securitySensitive bool, col *Collector) BoolField {
	if n == nil {
		return BoolField{}
	}
	n = DerefAlias(n)
	pos := NodePos(n)
	if IsNullNode(n) {
		return BoolField{
			FieldState: FieldState{Present: true, Null: true, Pos: pos},
			Valid:      true,
		}
	}
	if n.Kind != yaml.ScalarNode {
		sev := SeverityWarning
		if securitySensitive {
			sev = SeverityBlocker
		}
		col.AddAt("field_type_invalid", sev, scope, path, pos.Line, pos.Column,
			"期望布尔值（true/false），但实际为复合结构")
		return BoolField{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	if IsQuotedStyle(n.Style) {
		sev := SeverityWarning
		if securitySensitive {
			sev = SeverityBlocker
		}
		col.AddAt("yaml_quoted_bool_not_coerced", sev, scope, path, pos.Line, pos.Column,
			"引号包裹的字符串不会自动当作布尔值，请显式使用未加引号的 true 或 false")
		return BoolField{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	if n.Tag == "!!bool" {
		lower := strings.ToLower(strings.TrimSpace(n.Value))
		if lower == "true" {
			return BoolField{FieldState: FieldState{Present: true, Pos: pos}, Value: true, Valid: true}
		}
		if lower == "false" {
			return BoolField{FieldState: FieldState{Present: true, Pos: pos}, Value: false, Valid: true}
		}
	}
	lower := strings.ToLower(strings.TrimSpace(n.Value))
	if lower == "yes" || lower == "no" || lower == "on" || lower == "off" || lower == "y" || lower == "n" {
		sev := SeverityWarning
		if securitySensitive {
			sev = SeverityBlocker
		}
		col.AddAt("yaml_ambiguous_bool", sev, scope, path, pos.Line, pos.Column,
			"检测到 YAML 1.1 风格布尔字面量（如 yes/no），在 YAML 1.2 下不会静默转换，请改为 true/false")
		return BoolField{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	sev := SeverityWarning
	if securitySensitive {
		sev = SeverityBlocker
	}
	col.AddAt("field_type_invalid", sev, scope, path, pos.Line, pos.Column,
		"期望布尔值（true/false），但实际标量类型不匹配")
	return BoolField{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
}

// ReadInt64Field parses a lossless signed 64-bit integer without passing through float64.
func ReadInt64Field(n *yaml.Node, scope, path string, col *Collector) Int64Field {
	if n == nil {
		return Int64Field{}
	}
	n = DerefAlias(n)
	pos := NodePos(n)
	if IsNullNode(n) {
		return Int64Field{
			FieldState: FieldState{Present: true, Null: true, Pos: pos},
			Valid:      true,
		}
	}
	if n.Kind != yaml.ScalarNode {
		col.AddAt("field_type_invalid", SeverityWarning, scope, path, pos.Line, pos.Column,
			"期望有符号 64 位整数，但实际为复合结构")
		return Int64Field{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	if n.Tag == "!!float" {
		col.AddAt("field_type_invalid", SeverityWarning, scope, path, pos.Line, pos.Column,
			"期望整数但检测到浮点数，拒绝精度截断")
		return Int64Field{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	raw := strings.TrimSpace(n.Value)
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			col.AddAt("integer_overflow", SeverityBlocker, scope, path, pos.Line, pos.Column,
				"整数值超出有符号 64 位范围，拒绝截断")
		} else {
			col.AddAt("field_type_invalid", SeverityWarning, scope, path, pos.Line, pos.Column,
				"期望整数，但标量无法解析为有符号 64 位整数")
		}
		return Int64Field{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	if math.Abs(float64(v)) > 9007199254740991 {
		// Explicitly lossless int64 preservation; no error.
	}
	return Int64Field{
		FieldState: FieldState{Present: true, Pos: pos},
		Value:      v,
		Valid:      true,
	}
}

// ReadFloat64Field parses a numeric scalar (integer or float) without echoing raw values.
func ReadFloat64Field(n *yaml.Node, scope, path string, col *Collector) Float64Field {
	if n == nil {
		return Float64Field{}
	}
	n = DerefAlias(n)
	pos := NodePos(n)
	if IsNullNode(n) {
		return Float64Field{
			FieldState: FieldState{Present: true, Null: true, Pos: pos},
			Valid:      true,
		}
	}
	if n.Kind != yaml.ScalarNode {
		col.AddAt("field_type_invalid", SeverityWarning, scope, path, pos.Line, pos.Column,
			"期望数值，但实际为复合结构")
		return Float64Field{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(n.Value), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		col.AddAt("field_type_invalid", SeverityWarning, scope, path, pos.Line, pos.Column,
			"期望合法数值，但标量无法解析")
		return Float64Field{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
	return Float64Field{
		FieldState: FieldState{Present: true, Pos: pos},
		Value:      v,
		Valid:      true,
	}
}

// ReadStringOrListField parses either a single scalar or an ordered sequence of scalars,
// preserving exact boundaries (no comma splitting) and distinguishing absent/null/empty list.
func ReadStringOrListField(n *yaml.Node, scope, path string, col *Collector) StringListField {
	if n == nil {
		return StringListField{}
	}
	n = DerefAlias(n)
	pos := NodePos(n)
	if IsNullNode(n) {
		return StringListField{
			FieldState: FieldState{Present: true, Null: true, Pos: pos},
			Valid:      true,
		}
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return StringListField{
			FieldState: FieldState{Present: true, Pos: pos},
			WasScalar:  true,
			Items: []StringListItem{
				{
					Value:  n.Value,
					Quoted: IsQuotedStyle(n.Style),
					Pos:    pos,
				},
			},
			Valid: true,
		}
	case yaml.SequenceNode:
		items := make([]StringListItem, 0, len(n.Content))
		allValid := true
		for i, elem := range n.Content {
			elem = DerefAlias(elem)
			ePos := NodePos(elem)
			ePath := fmt.Sprintf("%s[%d]", path, i)
			if IsNullNode(elem) {
				items = append(items, StringListItem{Null: true, Pos: ePos})
				col.AddAt("list_item_null", SeverityWarning, scope, ePath, ePos.Line, ePos.Column,
					"有序列表元素为 null，无法作为有效标识")
				continue
			}
			if elem.Kind != yaml.ScalarNode {
				allValid = false
				col.AddAt("field_type_invalid", SeverityWarning, scope, ePath, ePos.Line, ePos.Column,
					"有序列表元素必须为标量")
				continue
			}
			items = append(items, StringListItem{
				Value:  elem.Value,
				Quoted: IsQuotedStyle(elem.Style),
				Pos:    ePos,
			})
		}
		return StringListField{
			FieldState: FieldState{Present: true, Pos: pos},
			WasScalar:  false,
			Items:      items,
			Valid:      allValid,
		}
	default:
		col.AddAt("field_type_invalid", SeverityWarning, scope, path, pos.Line, pos.Column,
			"期望单值标量或有序数组，但实际为映射结构")
		return StringListField{FieldState: FieldState{Present: true, Pos: pos}, Valid: false}
	}
}

var securityFieldTokens = []string{
	"auth", "perm", "permission", "acl", "policy", "role", "admin", "owner",
	"allow", "deny", "whitelist", "blacklist", "blocklist", "grant", "revoke",
	"tls", "ssl", "cert", "ca", "mtls", "verify", "insecure", "skipverify",
	"secret", "token", "password", "passwd", "key", "credential", "bypass",
	"security", "sandbox", "restrict", "strict", "antigroup", "cors", "origin",
	"fullip", "ipintel", "access", "guard", "encrypt", "decrypt", "priv",
}

// IsSecurityOrPermissionField determines whether an unknown field name or its owning scope
// implies an uninterpretable permission or security policy that must block its scope.
func IsSecurityOrPermissionField(scope, key string) bool {
	switch scope {
	case "identity", "webapi", "callbacks":
		return true
	}
	norm := strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "").Replace(key))
	for _, tok := range securityFieldTokens {
		if strings.Contains(norm, tok) {
			return true
		}
	}
	return false
}

// CollectUnknownFields inspects a MappingNode against known keys, retaining all unknown nodes
// in memory and emitting sanitized warnings (normal extension) or blockers (security/permission policy)
// without ever echoing the raw unknown key name or value.
func CollectUnknownFields(m *yaml.Node, parentPath, scope string, known map[string]bool, col *Collector) []UnknownEntry {
	entries := MappingEntries(m)
	if len(entries) == 0 {
		return nil
	}
	var out []UnknownEntry
	unknownIdx := 0
	for _, e := range entries {
		if e.Key == nil {
			continue
		}
		k := e.Key.Value
		if known[k] {
			continue
		}
		sec := IsSecurityOrPermissionField(scope, k)
		pos := NodePos(e.Key)
		var uPath string
		if parentPath == "" || parentPath == "$" {
			uPath = fmt.Sprintf("$.__unknown[%d]", unknownIdx)
		} else {
			uPath = fmt.Sprintf("%s.__unknown[%d]", parentPath, unknownIdx)
		}
		entry := UnknownEntry{
			Scope:      scope,
			ParentPath: parentPath,
			Index:      unknownIdx,
			Pos:        pos,
			Security:   sec,
			rawKey:     k,
			rawNode:    e.Val,
		}
		out = append(out, entry)
		if sec {
			col.AddAt("unknown_security_or_permission_field", SeverityBlocker, scope, uPath, pos.Line, pos.Column,
				"检测到无法解释的权限或安全策略未知字段，已保留在内存并阻断对应范围（原始键名与值已脱敏）")
		} else {
			col.AddAt("unknown_field", SeverityWarning, scope, uPath, pos.Line, pos.Column,
				"检测到未识别的扩展字段，已保留在内存中待核对（原始键名与值已脱敏）")
		}
		unknownIdx++
	}
	return out
}
