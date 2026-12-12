package command

import (
	"net/url"
	"strconv"
	"strings"
)

// ParsedQuery captures all validated Koipy native command query parameters (Spec §3.2).
// Query keys and values are decoded exactly ONCE using standard query-component decoding:
//   - '+'  -> space (' ')
//   - '%20' -> space (' ')
//   - '%2B' -> literal '+'
//   - '%25' -> literal '%'
type ParsedQuery struct {
	HasQuery bool

	BackendIDs []string // merged across s/slave/sg/slaves in exact appearance order, exact-deduped
	HasBackend bool

	HasInclude bool
	Include    string

	HasExclude bool
	Exclude    string

	HasScript bool
	Scripts   []string

	HasDuration               bool
	Duration                  int64
	DurationIgnoredOutOfRange bool
	DurationIgnoredValue      int64

	HasThreads bool
	Threads    int64

	HasSort bool
	Sort    SortMode

	HasOutput bool
	Output    string // image | json | video

	HasRealtime bool
	Realtime    bool

	HasNoCvt bool
	NoCvt    bool
}

// ParsedCommand is the strictly parsed representation of a Koipy command message.
type ParsedCommand struct {
	RawCommand      string // command name without leading '/' or '@bot'
	NormCommand     string // lowercased command name
	TargetBot       string // non-empty if '@bot' suffix was present
	TargetOtherBot  bool   // true if addressed to a different bot (caller should ignore cleanly)
	Query           ParsedQuery
	PositionalArgs  []string // 0..3 whitespace-delimited positional arguments (verbatim, never query-parsed)
	ParseErrorCode  string   // non-empty on syntax / parameter error
	ParseErrorMsg   string   // sanitized error message (never echoes raw unknown keys, values, or URLs)
	ParseErrorScope string   // command | filter | checks | sort | runtime | backend
}

// ParseCommandText parses a Koipy command string `/cmd[?k=v&...] [pos1] [pos2] [pos3]` per v0.3.3 Spec §3.1–3.2.
// ONLY the first whitespace-delimited token (command head) is inspected for `?query`; any URL query strings
// inside positional arguments remain untouched verbatim.
func ParseCommandText(rawText, botUsername string) ParsedCommand {
	trimmed := strings.TrimSpace(rawText)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return ParsedCommand{
			ParseErrorCode:  "command_missing_slash",
			ParseErrorScope: "command",
			ParseErrorMsg:   "指令必须以 '/' 开头",
		}
	}

	fields := strings.Fields(trimmed)
	head := fields[0]
	posArgs := fields[1:]

	rawHead := head[1:]
	cmdPart := rawHead
	rawQuery := ""
	hasQuery := false
	if qIdx := strings.IndexByte(rawHead, '?'); qIdx >= 0 {
		cmdPart = rawHead[:qIdx]
		rawQuery = rawHead[qIdx+1:]
		hasQuery = true
	}

	if cmdPart == "" {
		return ParsedCommand{
			ParseErrorCode:  "command_name_empty",
			ParseErrorScope: "command",
			ParseErrorMsg:   "缺少指令名称",
		}
	}

	cmdName := cmdPart
	targetBot := ""
	if atIdx := strings.IndexByte(cmdPart, '@'); atIdx >= 0 {
		if strings.IndexByte(cmdPart[atIdx+1:], '@') >= 0 {
			return ParsedCommand{
				ParseErrorCode:  "command_bot_mention_invalid",
				ParseErrorScope: "command",
				ParseErrorMsg:   "指令头中的 @Bot 目标格式无效",
			}
		}
		cmdName = cmdPart[:atIdx]
		targetBot = cmdPart[atIdx+1:]
		if cmdName == "" || targetBot == "" {
			return ParsedCommand{
				ParseErrorCode:  "command_bot_mention_invalid",
				ParseErrorScope: "command",
				ParseErrorMsg:   "指令头中的 @Bot 名称不能为空",
			}
		}
		ownBot := strings.TrimPrefix(strings.TrimSpace(botUsername), "@")
		if ownBot == "" {
			return ParsedCommand{
				RawCommand:      cmdName,
				NormCommand:     strings.ToLower(cmdName),
				TargetBot:       targetBot,
				ParseErrorCode:  "command_bot_username_unconfigured",
				ParseErrorScope: "command",
				ParseErrorMsg:   "未配置本机 Bot 用户名，无法安全核验带 @Bot 后缀的指令目标",
			}
		}
		if !strings.EqualFold(targetBot, ownBot) {
			return ParsedCommand{
				RawCommand:     cmdName,
				NormCommand:    strings.ToLower(cmdName),
				TargetBot:      targetBot,
				TargetOtherBot: true,
			}
		}
		if hasQuery {
			// Spec §3.1.4: explicitly reject `@bot` combined with query string so it is never misrouted.
			return ParsedCommand{
				RawCommand:      cmdName,
				NormCommand:     strings.ToLower(cmdName),
				TargetBot:       targetBot,
				ParseErrorCode:  "command_bot_mention_with_query_unsupported",
				ParseErrorScope: "command",
				ParseErrorMsg:   "不支持将 @Bot 后缀与查询参数（?k=v）组合使用，请去掉 @Bot 后重试",
			}
		}
	}

	out := ParsedCommand{
		RawCommand:     cmdName,
		NormCommand:    strings.ToLower(cmdName),
		TargetBot:      targetBot,
		PositionalArgs: append([]string(nil), posArgs...),
	}

	if len(posArgs) > 3 {
		out.ParseErrorCode = "positional_args_too_many"
		out.ParseErrorScope = "command"
		out.ParseErrorMsg = "位置参数超过上限（最多 3 个：来源、包含、排除）"
		return out
	}

	if !hasQuery {
		return out
	}

	if rawQuery == "" {
		out.ParseErrorCode = "query_empty"
		out.ParseErrorScope = "command"
		out.ParseErrorMsg = "指令头包含空的查询参数标记 '?'"
		return out
	}

	q, errCode, errScope, errMsg := parseCommandQuery(rawQuery)
	if errCode != "" {
		out.ParseErrorCode = errCode
		out.ParseErrorScope = errScope
		out.ParseErrorMsg = errMsg
		return out
	}
	out.Query = q
	return out
}

func parseCommandQuery(rawQuery string) (ParsedQuery, string, string, string) {
	q := ParsedQuery{HasQuery: true}
	seenBackend := make(map[string]bool)

	var (
		hasDurationSeen bool
		durationSeenVal int64
	)

	segments := strings.Split(rawQuery, "&")
	for _, seg := range segments {
		if seg == "" {
			return ParsedQuery{}, "query_empty_segment", "command", "查询参数包含空段（多余的 '&'）"
		}
		eqIdx := strings.IndexByte(seg, '=')
		if eqIdx < 0 {
			return ParsedQuery{}, "query_missing_value", "command", "查询参数必须采用 key=value 格式"
		}
		rawKey := seg[:eqIdx]
		rawVal := seg[eqIdx+1:]

		// Single-pass standard query decoding ONLY (never double-decoded).
		decKey, err := url.QueryUnescape(rawKey)
		if err != nil {
			return ParsedQuery{}, "query_percent_encoding_invalid", "command", "查询参数键包含无效的百分号转义编码"
		}
		decVal, err := url.QueryUnescape(rawVal)
		if err != nil {
			return ParsedQuery{}, "query_percent_encoding_invalid", "command", "查询参数值包含无效的百分号转义编码"
		}

		key := strings.ToLower(strings.TrimSpace(decKey))
		if key == "" {
			return ParsedQuery{}, "query_empty_key", "command", "查询参数键不能为空"
		}

		switch key {
		case "s", "slave", "sg", "slaves":
			if strings.TrimSpace(decVal) == "" {
				return ParsedQuery{}, "query_backend_empty", "backend", "后端查询参数不能为空"
			}
			parts := strings.Split(decVal, ",")
			for _, p := range parts {
				id := strings.TrimSpace(p)
				if id == "" {
					return ParsedQuery{}, "query_backend_empty", "backend", "后端列表包含空项"
				}
				if !seenBackend[id] {
					seenBackend[id] = true
					q.BackendIDs = append(q.BackendIDs, id)
				}
			}
			q.HasBackend = true

		case "include":
			if q.HasInclude && q.Include != decVal {
				return ParsedQuery{}, "query_scalar_conflict", "filter", "重复的 include 参数取值冲突"
			}
			q.HasInclude = true
			q.Include = decVal

		case "exclude":
			if q.HasExclude && q.Exclude != decVal {
				return ParsedQuery{}, "query_scalar_conflict", "filter", "重复的 exclude 参数取值冲突"
			}
			q.HasExclude = true
			q.Exclude = decVal

		case "script":
			if strings.TrimSpace(decVal) == "" {
				return ParsedQuery{}, "query_script_empty", "checks", "script 参数不能为空"
			}
			parts := strings.Split(decVal, ",")
			parsedScripts := make([]string, 0, len(parts))
			for _, p := range parts {
				item := strings.TrimSpace(p)
				if item == "" {
					return ParsedQuery{}, "query_script_empty", "checks", "script 列表包含空项"
				}
				if isUnsafeScriptQueryToken(item) {
					return ParsedQuery{}, "query_script_injection_rejected", "checks", "script 参数禁止传入路径、源码片段或后端宏参数"
				}
				parsedScripts = append(parsedScripts, item)
			}
			if q.HasScript && !stringSliceEqual(q.Scripts, parsedScripts) {
				return ParsedQuery{}, "query_scalar_conflict", "checks", "重复的 script 参数取值冲突"
			}
			q.HasScript = true
			q.Scripts = parsedScripts

		case "duration", "d":
			valTrim := strings.TrimSpace(decVal)
			n, err := strconv.ParseInt(valTrim, 10, 64)
			if err != nil {
				return ParsedQuery{}, "query_duration_invalid", "runtime", "duration/d 参数必须为整数"
			}
			if hasDurationSeen && durationSeenVal != n {
				return ParsedQuery{}, "query_scalar_conflict", "runtime", "duration 与 d 参数存在冲突取值"
			}
			hasDurationSeen = true
			durationSeenVal = n
			if n < 1 || n > LegacyMaxDurationS {
				// Spec §3.2: legacy syntax only accepts 1..60; out-of-range integer is ignored with explicit warning.
				q.HasDuration = false
				q.Duration = 0
				q.DurationIgnoredOutOfRange = true
				q.DurationIgnoredValue = n
			} else {
				q.HasDuration = true
				q.Duration = n
				q.DurationIgnoredOutOfRange = false
				q.DurationIgnoredValue = 0
			}

		case "thread", "t":
			valTrim := strings.TrimSpace(decVal)
			n, err := strconv.ParseInt(valTrim, 10, 64)
			if err != nil || n <= 0 {
				return ParsedQuery{}, "query_threads_invalid", "runtime", "thread/t 参数必须为正整数"
			}
			if q.HasThreads && q.Threads != n {
				return ParsedQuery{}, "query_scalar_conflict", "runtime", "thread 与 t 参数存在冲突取值"
			}
			q.HasThreads = true
			q.Threads = n

		case "sort":
			spec, ok := ParseSort(decVal)
			if !ok {
				return ParsedQuery{}, "query_sort_unknown", "sort", "未识别的排序参数值"
			}
			if q.HasSort && q.Sort != spec.Mode {
				return ParsedQuery{}, "query_scalar_conflict", "sort", "重复的 sort 参数取值冲突"
			}
			q.HasSort = true
			q.Sort = spec.Mode

		case "output":
			outVal := strings.ToLower(strings.TrimSpace(decVal))
			if outVal != "image" && outVal != "json" && outVal != "video" {
				return ParsedQuery{}, "query_output_invalid", "runtime", "output 参数仅支持 image、json 或 video"
			}
			if q.HasOutput && q.Output != outVal {
				return ParsedQuery{}, "query_scalar_conflict", "runtime", "重复的 output 参数取值冲突"
			}
			q.HasOutput = true
			q.Output = outVal

		case "realtime":
			b, ok := parseStrictBool(decVal)
			if !ok {
				return ParsedQuery{}, "query_bool_invalid", "runtime", "realtime 参数仅支持严格布尔值 true 或 false"
			}
			if q.HasRealtime && q.Realtime != b {
				return ParsedQuery{}, "query_scalar_conflict", "runtime", "重复的 realtime 参数取值冲突"
			}
			q.HasRealtime = true
			q.Realtime = b

		case "nocvt":
			b, ok := parseStrictBool(decVal)
			if !ok {
				return ParsedQuery{}, "query_bool_invalid", "runtime", "nocvt 参数仅支持严格布尔值 true 或 false"
			}
			if q.HasNoCvt && q.NoCvt != b {
				return ParsedQuery{}, "query_scalar_conflict", "runtime", "重复的 nocvt 参数取值冲突"
			}
			q.HasNoCvt = true
			q.NoCvt = b

		case "r":
			return ParsedQuery{}, "query_param_r_unsupported", "command", "r= 参数非稳定接口，本期不支持隐式选择规则"

		default:
			return ParsedQuery{}, "query_param_unknown", "command", "包含未识别或不允许注入的查询参数"
		}
	}

	return q, "", "", ""
}

func parseStrictBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func isUnsafeScriptQueryToken(s string) bool {
	if strings.ContainsAny(s, "/\\;{}()=:$`\"'\r\n") {
		return true
	}
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") ||
		strings.HasSuffix(lower, ".cjs") || strings.HasSuffix(lower, ".ts") ||
		strings.Contains(lower, "..") {
		return true
	}
	return false
}

func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
