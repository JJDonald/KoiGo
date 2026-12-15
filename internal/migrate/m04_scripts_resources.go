package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ResourceStatus describes the strictly read-only, root-confined check outcome of a file path.
type ResourceStatus string

const (
	ResourceEmpty                ResourceStatus = "empty"
	ResourceUnverifiedNoRoot     ResourceStatus = "unverified_no_root"
	ResourceContainerAbsUnmapped ResourceStatus = "container_abs_unmapped"
	ResourceURLForbidden         ResourceStatus = "url_forbidden"
	ResourceExists               ResourceStatus = "exists"
	ResourceMissing              ResourceStatus = "missing"
	ResourceIsDirectory          ResourceStatus = "is_directory"
	ResourceNonRegularFile       ResourceStatus = "non_regular_file"
	ResourcePathEscape           ResourceStatus = "path_escape"
	ResourceSymlinkEscape        ResourceStatus = "symlink_escape"
	ResourceRootInvalid          ResourceStatus = "root_invalid"
)

// ReservedCheckSpec describes one of the 20 official Koipy/Miaospeed reserved built-in checks.
type ReservedCheckSpec struct {
	Canonical       string
	Category        string // latency | download | upload | udp | geo | hijack
	ExecutionStatus string // supported | unsupported_upload_gated | unsupported_unregistered_in_480
	Note            string
}

// officialReservedChecks covers all 20 documented Koipy/Miaospeed built-in matrix names independently.
var officialReservedChecks = map[string]ReservedCheckSpec{
	"TEST_PING_RTT":         {Canonical: "TEST_PING_RTT", Category: "latency", ExecutionStatus: "supported"},
	"TEST_PING_CONN":        {Canonical: "TEST_PING_CONN", Category: "latency", ExecutionStatus: "supported"},
	"TEST_PING_MAX_RTT":     {Canonical: "TEST_PING_MAX_RTT", Category: "latency", ExecutionStatus: "supported"},
	"TEST_PING_TOTAL_RTT":   {Canonical: "TEST_PING_TOTAL_RTT", Category: "latency", ExecutionStatus: "supported"},
	"TEST_PING_SD_RTT":      {Canonical: "TEST_PING_SD_RTT", Category: "latency", ExecutionStatus: "supported"},
	"TEST_PING_MAX_CONN":    {Canonical: "TEST_PING_MAX_CONN", Category: "latency", ExecutionStatus: "unsupported_unregistered_in_480", Note: "官方预留名 TEST_PING_MAX_CONN 在 AirportR/miaospeed 4.8.0 未注册，当前不支持执行"},
	"TEST_PING_TOTAL_CONN":  {Canonical: "TEST_PING_TOTAL_CONN", Category: "latency", ExecutionStatus: "supported"},
	"TEST_PING_SD_CONN":     {Canonical: "TEST_PING_SD_CONN", Category: "latency", ExecutionStatus: "supported"},
	"TEST_PING_PACKET_LOSS": {Canonical: "TEST_PING_PACKET_LOSS", Category: "latency", ExecutionStatus: "supported"},
	"TEST_HTTP_CODE":        {Canonical: "TEST_HTTP_CODE", Category: "latency", ExecutionStatus: "supported"},
	"SPEED_AVERAGE":         {Canonical: "SPEED_AVERAGE", Category: "download", ExecutionStatus: "supported"},
	"SPEED_MAX":             {Canonical: "SPEED_MAX", Category: "download", ExecutionStatus: "supported"},
	"SPEED_PER_SECOND":      {Canonical: "SPEED_PER_SECOND", Category: "download", ExecutionStatus: "supported"},
	"USPEED_AVERAGE":        {Canonical: "USPEED_AVERAGE", Category: "upload", ExecutionStatus: "unsupported_upload_gated", Note: "官方预留上行测速项 USPEED_AVERAGE 需 API v3，当前阶段不支持执行"},
	"USPEED_MAX":            {Canonical: "USPEED_MAX", Category: "upload", ExecutionStatus: "unsupported_upload_gated", Note: "官方预留上行测速项 USPEED_MAX 需 API v3，当前阶段不支持执行"},
	"USPEED_PER_SECOND":     {Canonical: "USPEED_PER_SECOND", Category: "upload", ExecutionStatus: "unsupported_upload_gated", Note: "官方预留上行测速项 USPEED_PER_SECOND 需 API v3，当前阶段不支持执行"},
	"UDP_TYPE":              {Canonical: "UDP_TYPE", Category: "udp", ExecutionStatus: "supported"},
	"GEOIP_INBOUND":         {Canonical: "GEOIP_INBOUND", Category: "geo", ExecutionStatus: "supported"},
	"GEOIP_OUTBOUND":        {Canonical: "GEOIP_OUTBOUND", Category: "geo", ExecutionStatus: "supported"},
	"TEST_HIJACK_DETECTION": {Canonical: "TEST_HIJACK_DETECTION", Category: "hijack", ExecutionStatus: "supported"},
}

// shortBuiltinAliases maps unambiguous legacy shorthand aliases to their single canonical reserved name.
// It NEVER merges distinct metrics or collapses GEOIP_INBOUND / GEOIP_OUTBOUND into one item.
var shortBuiltinAliases = map[string]string{
	"rtt":        "TEST_PING_RTT",
	"ping":       "TEST_PING_RTT",
	"http":       "TEST_PING_CONN",
	"conn":       "TEST_PING_CONN",
	"speed":      "SPEED_AVERAGE",
	"download":   "SPEED_AVERAGE",
	"udp":        "UDP_TYPE",
	"udptype":    "UDP_TYPE",
	"hijack":     "TEST_HIJACK_DETECTION",
	"dns_hijack": "TEST_HIJACK_DETECTION",
}

// lookupExactReservedCheck checks the exact 20 official Koipy reserved names (case-exact).
func lookupExactReservedCheck(raw string) (ReservedCheckSpec, bool) {
	spec, ok := officialReservedChecks[strings.TrimSpace(raw)]
	return spec, ok
}

// lookupRuleReservedCheck checks the 20 official reserved names first, then unambiguous shorthand aliases.
func lookupRuleReservedCheck(raw string) (ReservedCheckSpec, bool) {
	trimmed := strings.TrimSpace(raw)
	if spec, ok := officialReservedChecks[trimmed]; ok {
		return spec, true
	}
	if canonical, ok := shortBuiltinAliases[strings.ToLower(trimmed)]; ok {
		return officialReservedChecks[canonical], true
	}
	return ReservedCheckSpec{}, false
}

// looksLikeScriptURL detects remote/file/data URLs so they are never misclassified as inline JS
// or accessed as local filesystem paths.
func looksLikeScriptURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{"http://", "https://", "file://", "ftp://", "ws://", "wss://", "data:"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// isGojaContentFileRef distinguishes Koipy native `content` file path references
// (e.g. `resources/scripts/builtin/youtube.js`, `./s.js`, `../escape.js`, `/app/s.js`)
// from inline JavaScript source code (e.g. `function handler() { ... }`).
func isGojaContentFileRef(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	// Multi-line content is always inline code.
	if strings.ContainsAny(trimmed, "\r\n") {
		return false
	}
	// Remote/file URLs MUST be classified as forbidden path refs, never as inline JS.
	if looksLikeScriptURL(trimmed) {
		return true
	}
	// Presence of JS code delimiters/keywords marks inline source code.
	if strings.ContainsAny(trimmed, ";{}()") ||
		strings.Contains(trimmed, "=>") ||
		strings.Contains(trimmed, "//") ||
		strings.Contains(trimmed, "/*") {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, kw := range []string{"function ", "const ", "let ", "var ", "return ", "export ", "import "} {
		if strings.HasPrefix(lower, kw) {
			return false
		}
	}
	if isAnyAbsolutePath(trimmed) {
		return true
	}
	if strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") ||
		strings.HasSuffix(lower, ".cjs") || strings.HasSuffix(lower, ".ts") {
		return true
	}
	if strings.ContainsAny(trimmed, "/\\") {
		return true
	}
	return false
}

// AnalyzedScript captures static metadata for one script entry without ever executing JS.
type AnalyzedScript struct {
	Index           int
	Ref             string
	Path            string
	Pos             Pos
	Name            string `json:"-"` // in-memory only; never echoed
	Engine          string // gofunc | gojajs | cpython | unknown
	SourceKind      string // reserved_gofunc | file | inline | missing
	ReservedName    string // canonical name if this entry is one of the 20 official reserved names
	ExecutionStatus string // supported | unsupported_upload_gated | unsupported_unregistered_in_480
	Rank            int64
	HasExplicitRnk  bool
	TimeoutMillis   int64
	HasTimeout      bool
	Enabled         bool
	IsGeo           bool
	ExactDuplicate  bool
	Blocked         bool
	ResourceStatus  ResourceStatus
	RawFilePath     string `json:"-"` // in-memory only; never echoed in previews, logs, or DB
	InlineContent   string `json:"-"` // in-memory only; never echoed in previews, logs, or DB
}

// PublicIdentifier returns the sanitized identifier used in previews:
// official reserved token (`builtin:<NAME>`) for reserved gofunc/GEO overrides, or anonymous `script#<index>`.
func (s AnalyzedScript) PublicIdentifier() string {
	if s.ReservedName != "" && (s.Engine == "gofunc" || s.IsGeo) {
		return "builtin:" + s.ReservedName
	}
	return s.Ref
}

// RuleScriptResolution captures static candidate check ordering for a rule (M04 -> M05).
type RuleScriptResolution struct {
	RuleIndex          int
	Explicit           bool
	CandidateChecks    []string // unified rank-sorted builtin:<NAME> and anonymous script#<index>
	MissingCount       int
	BlockedAny         bool
	UnsupportedExecAny bool
}

type m04Result struct {
	ResourcesRootProvided  bool
	ResourcesRootValid     bool
	Scripts                []AnalyzedScript
	ExactScriptIndex       map[string][]int
	OrderedSelectorScripts []int // non-GEO script indices sorted stably by rank ascending
	OrderedGeoScripts      []int // GEO script indices sorted stably by rank ascending
	RuleScripts            []RuleScriptResolution
	ExternalDepTags        []string
	HasActiveCallbacks     bool
	HasExternalSubCvt      bool
	HasWebAPIEnabled       bool
}

type resourceChecker struct {
	provided bool
	valid    bool
	realRoot string
}

func newResourceChecker(root string, col *Collector) *resourceChecker {
	trimmed := strings.TrimSpace(root)
	if trimmed == "" {
		return &resourceChecker{provided: false}
	}
	st, err := os.Stat(trimmed)
	if err != nil || !st.IsDir() {
		col.Add("resources_root_invalid", SeverityBlocker, "resource", "--resources",
			"指定的 --resources 根目录不存在或不是有效目录（路径已脱敏）")
		return &resourceChecker{provided: true, valid: false}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		col.Add("resources_root_invalid", SeverityBlocker, "resource", "--resources",
			"无法解析 --resources 根目录绝对路径（路径已脱敏）")
		return &resourceChecker{provided: true, valid: false}
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		col.Add("resources_root_invalid", SeverityBlocker, "resource", "--resources",
			"无法解析 --resources 根目录真实路径（路径已脱敏）")
		return &resourceChecker{provided: true, valid: false}
	}
	return &resourceChecker{
		provided: true,
		valid:    true,
		realRoot: filepath.Clean(realRoot),
	}
}

// isAnyAbsolutePath detects POSIX container paths (/app/...), Windows drive paths (C:\...),
// and UNC paths (\\server\...) identically across Linux and Windows hosts.
func isAnyAbsolutePath(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return true
	}
	if len(p) >= 2 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' {
		return true
	}
	return filepath.IsAbs(p)
}

func isWithinRoot(realRoot, target string) bool {
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return false
	}
	rel = filepath.Clean(rel)
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	if filepath.IsAbs(rel) {
		return false
	}
	return true
}

// checkPath verifies a resource path strictly within --resources without ever touching host paths
// for container absolute paths or escaping via ".." or symlinks.
func (rc *resourceChecker) checkPath(raw string) ResourceStatus {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ResourceEmpty
	}
	if looksLikeScriptURL(trimmed) {
		return ResourceURLForbidden
	}
	if strings.ContainsRune(trimmed, 0) {
		return ResourcePathEscape
	}

	// Never directly access host filesystem for container absolute paths without explicit mapping.
	if isAnyAbsolutePath(trimmed) {
		return ResourceContainerAbsUnmapped
	}

	// Reject lexical parent-directory traversal (`../...`) regardless of whether --resources is supplied.
	norm := strings.ReplaceAll(trimmed, "\\", "/")
	cleanRel := filepath.Clean(filepath.FromSlash(norm))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || isAnyAbsolutePath(cleanRel) {
		return ResourcePathEscape
	}

	if !rc.provided {
		return ResourceUnverifiedNoRoot
	}
	if !rc.valid {
		return ResourceRootInvalid
	}

	st, _ := rc.resolveContainedRelative(norm)
	if st == ResourceMissing && strings.HasPrefix(norm, "resources/") {
		trimmedRes := strings.TrimPrefix(norm, "resources/")
		if trimmedRes != "" && !strings.HasPrefix(trimmedRes, "/") {
			if altSt, _ := rc.resolveContainedRelative(trimmedRes); altSt != ResourceMissing {
				return altSt
			}
		}
	}
	return st
}

func (rc *resourceChecker) resolveContainedRelative(norm string) (ResourceStatus, string) {
	parts := strings.Split(norm, "/")
	curr := rc.realRoot
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return ResourcePathEscape, ""
		}
		next := filepath.Join(curr, seg)
		info, err := os.Lstat(next)
		if err != nil {
			return ResourceMissing, ""
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// Follow symlink chain up to 16 hops so even chained dangling symlinks escaping root are blocked.
			targetPath := next
			escaped := false
			danglingMissing := false
			for hop := 0; hop < 16; hop++ {
				linkTarget, readErr := os.Readlink(targetPath)
				if readErr != nil {
					escaped = true
					break
				}
				var hopResolved string
				if isAnyAbsolutePath(linkTarget) {
					hopResolved = filepath.Clean(linkTarget)
				} else {
					hopResolved = filepath.Clean(filepath.Join(filepath.Dir(targetPath), linkTarget))
				}
				if !isWithinRoot(rc.realRoot, hopResolved) {
					escaped = true
					break
				}
				stHop, lstatErr := os.Lstat(hopResolved)
				if lstatErr != nil {
					if os.IsNotExist(lstatErr) {
						danglingMissing = true
						break
					}
					escaped = true
					break
				}
				if stHop.Mode()&os.ModeSymlink == 0 {
					targetPath = hopResolved
					break
				}
				targetPath = hopResolved
				if hop == 15 {
					escaped = true
				}
			}
			if escaped {
				return ResourceSymlinkEscape, ""
			}
			if danglingMissing {
				return ResourceMissing, ""
			}
			resolved, evalErr := filepath.EvalSymlinks(targetPath)
			if evalErr != nil {
				if os.IsNotExist(evalErr) {
					return ResourceMissing, ""
				}
				return ResourceSymlinkEscape, ""
			}
			if !isWithinRoot(rc.realRoot, filepath.Clean(resolved)) {
				return ResourceSymlinkEscape, ""
			}
			curr = filepath.Clean(resolved)
			continue
		}
		curr = next
	}

	resolvedFinal, err := filepath.EvalSymlinks(curr)
	if err != nil {
		if os.IsNotExist(err) {
			return ResourceMissing, ""
		}
		return ResourceSymlinkEscape, ""
	}
	resolvedFinal = filepath.Clean(resolvedFinal)
	if !isWithinRoot(rc.realRoot, resolvedFinal) {
		return ResourceSymlinkEscape, ""
	}
	st, err := os.Stat(resolvedFinal)
	if err != nil {
		return ResourceMissing, ""
	}
	if st.IsDir() {
		return ResourceIsDirectory, ""
	}
	if !st.Mode().IsRegular() {
		return ResourceNonRegularFile, ""
	}
	return ResourceExists, resolvedFinal
}

func emitResourceFinding(status ResourceStatus, scope, path, ref string, pos Pos, missingSeverity Severity, missingCode, missingMsg string, col *Collector) bool {
	switch status {
	case ResourceExists:
		col.AddRef("resource_verified_exists", SeverityInfo, scope, path, ref, pos.Line, pos.Column,
			"资源文件在 --resources 根目录内存在（仅确认文件存在，不等同于运行验证）")
		return false
	case ResourceUnverifiedNoRoot:
		col.AddRef("resource_unverified_no_root", SeverityInfo, scope, path, ref, pos.Line, pos.Column,
			"未指定 --resources 根目录，该资源文件未核验")
		return false
	case ResourceContainerAbsUnmapped:
		col.AddRef("resource_container_abs_path_unmapped", SeverityWarning, scope, path, ref, pos.Line, pos.Column,
			"检测到旧容器绝对路径且无明确路径映射，已跳过直接访问宿主同名路径，标记为待映射")
		return false
	case ResourceURLForbidden:
		col.AddRef("resource_url_forbidden", SeverityBlocker, scope, path, ref, pos.Line, pos.Column,
			"禁止通过远程 URL 或 file:// 协议加载脚本或资源文件（地址已脱敏）")
		return true
	case ResourcePathEscape:
		col.AddRef("resource_path_escape", SeverityBlocker, scope, path, ref, pos.Line, pos.Column,
			"资源路径越出 --resources 根目录边界，已拒绝访问（路径已脱敏）")
		return true
	case ResourceSymlinkEscape:
		col.AddRef("resource_symlink_escape", SeverityBlocker, scope, path, ref, pos.Line, pos.Column,
			"资源路径包含指向 --resources 根目录之外的符号链接逃逸，已拒绝访问（路径已脱敏）")
		return true
	case ResourceIsDirectory:
		col.AddRef("resource_is_directory", SeverityBlocker, scope, path, ref, pos.Line, pos.Column,
			"资源路径指向目录而非常规文件")
		return true
	case ResourceNonRegularFile:
		col.AddRef("resource_non_regular_file", SeverityBlocker, scope, path, ref, pos.Line, pos.Column,
			"资源路径不是常规本地文件，已拒绝访问")
		return true
	case ResourceMissing:
		if missingCode == "" {
			missingCode = "resource_file_missing"
		}
		if missingMsg == "" {
			missingMsg = "资源文件在 --resources 根目录内缺失"
		}
		col.AddRef(missingCode, missingSeverity, scope, path, ref, pos.Line, pos.Column, missingMsg)
		return missingSeverity == SeverityBlocker
	case ResourceRootInvalid:
		return true
	default:
		return false
	}
}

func analyzeM04(doc *KoipyDoc, resourcesRoot string, m02 *m02Result, m03 *m03Result, counts *Counts, col *Collector) *m04Result {
	rc := newResourceChecker(resourcesRoot, col)
	res := &m04Result{
		ResourcesRootProvided: rc.provided,
		ResourcesRootValid:    rc.valid,
		ExactScriptIndex:      make(map[string][]int),
	}

	// 1. Check backend TLS/CA/mTLS/reverse cert files from M03 through the safe resource root boundary.
	// Propagate any resource blocker back to the backend's Blocked status & supported/blocked counts (R02).
	if m03 != nil {
		for i := range m03.Backends {
			b := &m03.Backends[i]
			blockedByRes := false
			if b.CACert.Present && !b.CACert.Null && b.CACert.Valid && strings.TrimSpace(b.CACert.Value) != "" {
				st := rc.checkPath(b.CACert.Value)
				if emitResourceFinding(st, "resource", b.Path+".caCertFile", b.Ref, b.CACert.Pos,
					SeverityBlocker, "resource_file_missing", "后端自定义 CA 证书文件在 --resources 根目录内缺失", col) {
					blockedByRes = true
				}
			}
			if b.ClientCert.Present && !b.ClientCert.Null && b.ClientCert.Valid && strings.TrimSpace(b.ClientCert.Value) != "" {
				st := rc.checkPath(b.ClientCert.Value)
				if emitResourceFinding(st, "resource", b.Path+".clientCertFile", b.Ref, b.ClientCert.Pos,
					SeverityBlocker, "resource_file_missing", "后端 mTLS 客户端证书文件在 --resources 根目录内缺失", col) {
					blockedByRes = true
				}
			}
			if b.ClientKey.Present && !b.ClientKey.Null && b.ClientKey.Valid && strings.TrimSpace(b.ClientKey.Value) != "" {
				st := rc.checkPath(b.ClientKey.Value)
				if emitResourceFinding(st, "resource", b.Path+".clientKeyFile", b.Ref, b.ClientKey.Pos,
					SeverityBlocker, "resource_file_missing", "后端 mTLS 客户端私钥文件在 --resources 根目录内缺失", col) {
					blockedByRes = true
				}
			}
			if b.ReverseTLS {
				if b.ReverseCertFile.Present && !b.ReverseCertFile.Null && b.ReverseCertFile.Valid && strings.TrimSpace(b.ReverseCertFile.Value) != "" {
					st := rc.checkPath(b.ReverseCertFile.Value)
					if emitResourceFinding(st, "resource", b.Path+".reverseCertFile", b.Ref, b.ReverseCertFile.Pos,
						SeverityBlocker, "resource_file_missing", "反向后端 TLS 证书文件在 --resources 根目录内缺失", col) {
						blockedByRes = true
					}
				}
				if b.ReverseKeyFile.Present && !b.ReverseKeyFile.Null && b.ReverseKeyFile.Valid && strings.TrimSpace(b.ReverseKeyFile.Value) != "" {
					st := rc.checkPath(b.ReverseKeyFile.Value)
					if emitResourceFinding(st, "resource", b.Path+".reverseKeyFile", b.Ref, b.ReverseKeyFile.Pos,
						SeverityBlocker, "resource_file_missing", "反向后端 TLS 私钥文件在 --resources 根目录内缺失", col) {
						blockedByRes = true
					}
				}
			}
			if blockedByRes && !b.Blocked {
				b.Blocked = true
			}
		}
		// Recompute backend supported/blocked counts after resource verification so counts stay 100% consistent.
		counts.BackendsSupported = 0
		counts.BackendsBlocked = 0
		for _, b := range m03.Backends {
			if b.Blocked {
				counts.BackendsBlocked++
			} else if !b.Disabled {
				counts.BackendsSupported++
			}
		}
		// Keep rule mappings synchronized if a previously resolved backend became blocked by resource checks.
		for ri := range m03.RuleMappings {
			rm := &m03.RuleMappings[ri]
			if rm.SelectionStatus == "resolved" {
				for _, bIdx := range rm.BackendIndices {
					if m03.Backends[bIdx].Blocked {
						rm.SelectionStatus = "blocked"
						break
					}
				}
			}
		}
	}

	// 2. Analyze scriptConfig (R04: `content` file vs inline; R05: strict 20 reserved gofunc checks & rank mixing).
	res.Scripts = make([]AnalyzedScript, len(doc.ScriptConfig.Scripts))
	for i, s := range doc.ScriptConfig.Scripts {
		ref := fmt.Sprintf("script#%d", i)
		enabled := true
		if s.Enable.Present && !s.Enable.Null && s.Enable.Valid && !s.Enable.Value {
			enabled = false
		}
		rank := int64(0)
		hasExpRank := false
		if s.Rank.Present && !s.Rank.Null && s.Rank.Valid {
			rank = s.Rank.Value
			hasExpRank = true
		}

		isGeo := s.FromGeoList || (s.GeoFlag.Present && !s.GeoFlag.Null && s.GeoFlag.Valid && s.GeoFlag.Value)
		if s.Category.Present && !s.Category.Null && strings.Contains(strings.ToLower(s.Category.Value), "geo") {
			isGeo = true
		}

		as := AnalyzedScript{
			Index:           i,
			Ref:             ref,
			Path:            s.Path,
			Pos:             s.Pos,
			Rank:            rank,
			HasExplicitRnk:  hasExpRank,
			Enabled:         enabled,
			IsGeo:           isGeo,
			ExecutionStatus: "supported",
		}
		if s.TimeoutMillis.Present && !s.TimeoutMillis.Null && s.TimeoutMillis.Valid {
			as.TimeoutMillis = s.TimeoutMillis.Value
			as.HasTimeout = true
		}

		var reservedSpec ReservedCheckSpec
		var isReservedName bool
		if !s.Name.Present || s.Name.Null || !s.Name.Valid || strings.TrimSpace(s.Name.Value) == "" {
			as.Blocked = true
			col.AddRef("script_name_missing", SeverityBlocker, "script", s.Path+".name", ref, s.Pos.Line, s.Pos.Column,
				"脚本条目缺少有效的非空名称")
		} else {
			as.Name = s.Name.Value
			res.ExactScriptIndex[as.Name] = append(res.ExactScriptIndex[as.Name], i)
			if spec, ok := lookupExactReservedCheck(as.Name); ok {
				reservedSpec = spec
				isReservedName = true
				as.ReservedName = spec.Canonical
				as.ExecutionStatus = spec.ExecutionStatus
				if spec.Category == "geo" {
					as.IsGeo = true
				}
			}
		}

		hasExplicitFile := s.FilePath.Present && !s.FilePath.Null && s.FilePath.Valid && strings.TrimSpace(s.FilePath.Value) != ""
		hasContent := s.Content.Present && !s.Content.Null && s.Content.Valid && strings.TrimSpace(s.Content.Value) != ""

		engineRaw := ""
		if s.Engine.Present && !s.Engine.Null && s.Engine.Valid {
			engineRaw = strings.ToLower(strings.TrimSpace(s.Engine.Value))
		}
		if engineRaw == "" {
			if hasExplicitFile || hasContent {
				engineRaw = "gojajs"
				col.AddRef("script_engine_defaulted_gojajs", SeverityInfo, "script", s.Path+".type", ref, s.Pos.Line, s.Pos.Column,
					"脚本未显式声明实现类型，已按 gojajs 静态登记元数据")
			}
		}

		switch engineRaw {
		case "gofunc":
			as.Engine = "gofunc"
			if !isReservedName {
				// R05: unknown gofunc name MUST NOT be treated as an available reserved built-in!
				as.SourceKind = "missing"
				as.Blocked = true
				col.AddRef("script_gofunc_unknown_name", SeverityBlocker, "script", s.Path+".name", ref, s.Pos.Line, s.Pos.Column,
					"未知的 gofunc 脚本名称（不在 20 个官方预留测试项表内），不能算作可用内置项，已阻断")
			} else {
				as.SourceKind = "reserved_gofunc"
				counts.ScriptsGofunc++
				if reservedSpec.ExecutionStatus != "supported" {
					col.AddRef("builtin_check_unsupported_execution", SeverityWarning, "script", s.Path, ref, s.Pos.Line, s.Pos.Column,
						reservedSpec.Note)
				} else {
					col.AddRef("script_gofunc_reserved", SeverityInfo, "script", s.Path, ref, s.Pos.Line, s.Pos.Column,
						"已登记官方预留 gofunc 内置测试项（参与统一 rank 排序，不作为外部 JS 执行）")
				}
			}
		case "gojajs", "js", "goja":
			as.Engine = "gojajs"
			if hasExplicitFile && hasContent {
				col.AddRef("script_both_file_and_inline", SeverityWarning, "script", s.Path, ref, s.Pos.Line, s.Pos.Column,
					"gojajs 脚本同时提供 path 与 content 字段，迁移时需确认唯一来源")
			}
			// R04: Koipy standard `content` holds EITHER a file path OR inline JS code.
			var fileField StringField
			var fileDiagPath string
			useFile := false
			switch {
			case hasExplicitFile:
				useFile = true
				fileField = s.FilePath
				fileDiagPath = s.Path + ".path"
			case hasContent && isGojaContentFileRef(s.Content.Value):
				useFile = true
				fileField = s.Content
				fileDiagPath = s.Path + ".content"
			}

			switch {
			case useFile:
				as.SourceKind = "file"
				as.RawFilePath = strings.TrimSpace(fileField.Value)
				counts.ScriptsGojaFile++
				st := rc.checkPath(fileField.Value)
				as.ResourceStatus = st
				blocked := emitResourceFinding(st, "script", fileDiagPath, ref, fileField.Pos,
					SeverityBlocker, "script_file_missing",
					"gojajs 脚本文件在 --resources 根目录内缺失（绝不会将缺失路径当作内联源码处理）", col)
				if blocked {
					as.Blocked = true
				}
			case hasContent:
				as.SourceKind = "inline"
				as.InlineContent = s.Content.Value
				counts.ScriptsGojaInline++
				col.AddRef("script_gojajs_inline_registered", SeverityInfo, "script", s.Path+".content", ref,
					s.Content.Pos.Line, s.Content.Pos.Column,
					"已登记 gojajs 内联脚本元数据（仅静态核对，不执行且不回显正文）")
			default:
				as.SourceKind = "missing"
				as.Blocked = true
				col.AddRef("script_source_missing", SeverityBlocker, "script", s.Path, ref, s.Pos.Line, s.Pos.Column,
					"gojajs 脚本缺少文件路径或内联源码（content/path）")
			}
		case "cpython", "python":
			as.Engine = "cpython"
			as.SourceKind = "missing"
			as.Blocked = true
			col.AddRef("script_cpython_unsupported", SeverityBlocker, "script", s.Path+".type", ref, s.Engine.Pos.Line, s.Engine.Pos.Column,
				"检测到 cpython 脚本类型；cpython 不作为可用能力支持，已阻断")
		default:
			as.Engine = "unknown"
			as.SourceKind = "missing"
			as.Blocked = true
			col.AddRef("script_engine_unknown", SeverityBlocker, "script", s.Path+".type", ref, s.Pos.Line, s.Pos.Column,
				"检测到未知或缺失的脚本实现类型，已单列并阻断")
		}

		if as.IsGeo {
			counts.ScriptsGeo++
			col.AddRef("script_geo_separated", SeverityInfo, "script", s.Path, ref, s.Pos.Line, s.Pos.Column,
				"已将 GEO 专用脚本项与普通脚本选择器分离管理")
		}

		if col.HasBlockerForPrefix(s.Path) {
			as.Blocked = true
		}

		res.Scripts[i] = as
	}

	// Duplicate script names -> block all duplicate instances.
	for _, indices := range res.ExactScriptIndex {
		if len(indices) <= 1 {
			continue
		}
		for _, idx := range indices {
			res.Scripts[idx].ExactDuplicate = true
			res.Scripts[idx].Blocked = true
		}
		for _, idx := range indices[1:] {
			s := res.Scripts[idx]
			col.AddRef("script_name_duplicate", SeverityBlocker, "script", s.Path+".name", s.Ref, s.Pos.Line, s.Pos.Column,
				"存在重名脚本条目，已单列并阻断")
		}
	}

	// Stable unified rank ordering: sort selector scripts (gofunc + gojajs together) and GEO scripts by rank asc,
	// strictly preserving config order on ties.
	counts.ScriptsBlocked = 0
	for i, s := range res.Scripts {
		if s.Blocked {
			counts.ScriptsBlocked++
		}
		if s.IsGeo {
			res.OrderedGeoScripts = append(res.OrderedGeoScripts, i)
		} else {
			res.OrderedSelectorScripts = append(res.OrderedSelectorScripts, i)
		}
	}
	sort.SliceStable(res.OrderedSelectorScripts, func(i, j int) bool {
		a := res.Scripts[res.OrderedSelectorScripts[i]]
		b := res.Scripts[res.OrderedSelectorScripts[j]]
		return a.Rank < b.Rank
	})
	sort.SliceStable(res.OrderedGeoScripts, func(i, j int) bool {
		a := res.Scripts[res.OrderedGeoScripts[i]]
		b := res.Scripts[res.OrderedGeoScripts[j]]
		return a.Rank < b.Rank
	})
	counts.Scripts = len(res.Scripts)

	// 3. Resolve rule->script references with unified rank mixing across all 20 reserved checks + registered JS scripts (R05).
	type rankedCandidate struct {
		token     string
		rank      int64
		hasConfig bool
		order     int
	}
	res.RuleScripts = make([]RuleScriptResolution, len(doc.Rules))
	for i, r := range doc.Rules {
		ref := fmt.Sprintf("rule#%d", i)
		rsr := RuleScriptResolution{
			RuleIndex:       i,
			CandidateChecks: []string{},
		}
		if r.Script.Present && !r.Script.Null && len(r.Script.Items) > 0 {
			rsr.Explicit = true
			var candidates []rankedCandidate
			seenToken := make(map[string]bool)

			for j, item := range r.Script.Items {
				itemPath := r.Path + ".script"
				if !r.Script.WasScalar {
					itemPath = fmt.Sprintf("%s.script[%d]", r.Path, j)
				}
				if item.Null || strings.TrimSpace(item.Value) == "" {
					rsr.MissingCount++
					col.AddRef("rule_script_empty", SeverityWarning, "script", itemPath, ref, item.Pos.Line, item.Pos.Column,
						"规则脚本引用为空项")
					continue
				}

				// First check explicit registration in scriptConfig (covers custom JS and rank-overridden gofunc/GEO).
				if matches := res.ExactScriptIndex[item.Value]; len(matches) > 0 {
					sIdx := matches[0]
					sc := res.Scripts[sIdx]
					if sc.Blocked || len(matches) > 1 {
						rsr.BlockedAny = true
						col.AddRef("rule_script_blocked", SeverityBlocker, "script", itemPath, ref, item.Pos.Line, item.Pos.Column,
							"规则引用的脚本存在阻断项或重名冲突")
					}
					if sc.ExecutionStatus != "" && sc.ExecutionStatus != "supported" {
						rsr.UnsupportedExecAny = true
						if spec, ok := lookupExactReservedCheck(sc.ReservedName); ok {
							col.AddRef("builtin_check_unsupported_execution", SeverityWarning, "script", itemPath, ref, item.Pos.Line, item.Pos.Column,
								spec.Note)
						}
					}
					tok := sc.PublicIdentifier()
					if !seenToken[tok] {
						seenToken[tok] = true
						candidates = append(candidates, rankedCandidate{
							token:     tok,
							rank:      sc.Rank,
							hasConfig: true,
							order:     sc.Index,
						})
					}
					continue
				}

				// Second check the 20 official Koipy reserved names (no duplicate registration required!).
				if spec, ok := lookupRuleReservedCheck(item.Value); ok {
					if spec.ExecutionStatus != "supported" {
						rsr.UnsupportedExecAny = true
						col.AddRef("builtin_check_unsupported_execution", SeverityWarning, "script", itemPath, ref, item.Pos.Line, item.Pos.Column,
							spec.Note)
					}
					tok := "builtin:" + spec.Canonical
					if !seenToken[tok] {
						seenToken[tok] = true
						candidates = append(candidates, rankedCandidate{
							token:     tok,
							rank:      0,
							hasConfig: false,
							order:     j,
						})
					}
					continue
				}

				// Truly unrecognized script name (distinct from unsupported execution).
				rsr.MissingCount++
				col.AddRef("rule_script_not_found", SeverityWarning, "script", itemPath, ref, item.Pos.Line, item.Pos.Column,
					"规则引用的检测项既不属于 20 个官方预留名称，也未在 scriptConfig 中登记")
			}

			// Unified stable rank sort: explicit rank adjusts relative order of builtins AND JS scripts together;
			// equal ranks preserve original stable order (rule/config order).
			sort.SliceStable(candidates, func(a, b int) bool {
				return candidates[a].rank < candidates[b].rank
			})
			for _, c := range candidates {
				rsr.CandidateChecks = append(rsr.CandidateChecks, c.token)
			}
		}
		res.RuleScripts[i] = rsr
	}

	// 4. Analyze image theme, fonts, pixelThreshold, speedFormat, typed colors, rendering, and privacy (R06).
	analyzeImageTheme(doc.Image, rc, col)

	// 5. Analyze translation language keys and custom language pack files.
	analyzeTranslation(doc.Translation, rc, col)

	// 6. Analyze external dependencies & external authorization boundaries.
	analyzeExternalDeps(doc, rc, res, counts, col)

	return res
}

func analyzeImageTheme(img ImageConfig, rc *resourceChecker, col *Collector) {
	if !img.Present || img.Null {
		return
	}

	// Font & logo resources checked within --resources root.
	if img.Font.Present && !img.Font.Null && img.Font.Valid && strings.TrimSpace(img.Font.Value) != "" {
		st := rc.checkPath(img.Font.Value)
		emitResourceFinding(st, "resource", "image.font", "", img.Font.Pos,
			SeverityWarning, "resource_file_missing", "字体资源文件在 --resources 根目录内缺失", col)
	}
	if img.EmojiFont.Present && !img.EmojiFont.Null && img.EmojiFont.Valid && strings.TrimSpace(img.EmojiFont.Value) != "" {
		st := rc.checkPath(img.EmojiFont.Value)
		emitResourceFinding(st, "resource", "image.emojiFont", "", img.EmojiFont.Pos,
			SeverityWarning, "resource_file_missing", "Emoji 字体文件在 --resources 根目录内缺失", col)
	}
	if img.Logo.Present && !img.Logo.Null && img.Logo.Valid && strings.TrimSpace(img.Logo.Value) != "" {
		st := rc.checkPath(img.Logo.Value)
		emitResourceFinding(st, "resource", "image.logo", "", img.Logo.Pos,
			SeverityWarning, "resource_file_missing", "Logo 资源文件在 --resources 根目录内缺失", col)
	}
	if img.Watermark.Font.Present && !img.Watermark.Font.Null && img.Watermark.Font.Valid && strings.TrimSpace(img.Watermark.Font.Value) != "" {
		st := rc.checkPath(img.Watermark.Font.Value)
		emitResourceFinding(st, "resource", "image.watermark.font", "", img.Watermark.Font.Pos,
			SeverityWarning, "resource_file_missing", "水印字体文件在 --resources 根目录内缺失", col)
	}

	// Canvas dimensions vs Telegram photo/original sending threshold (`pixelThreshold`) are distinguished (R06).
	checkPositiveDim := func(f Int64Field, path string) {
		if f.Present && !f.Null && f.Valid && f.Value <= 0 {
			col.AddAt("theme_dimension_non_positive", SeverityWarning, "theme", path, f.Pos.Line, f.Pos.Column,
				"画布尺寸或节点阈值配置为非正数，需核对绘图尺寸设置")
		}
	}
	checkPositiveDim(img.Width, "image.width")
	checkPositiveDim(img.Height, "image.height")
	checkPositiveDim(img.FontSize, "image.fontSize")
	checkPositiveDim(img.MaxNodes, "image.maxNodes")
	checkPositiveDim(img.PixelLimit, "image.pixelLimit")
	checkPositiveDim(img.Watermark.Size, "image.watermark.size")

	if img.PixelThreshold.Present && !img.PixelThreshold.Null && img.PixelThreshold.Valid && strings.TrimSpace(img.PixelThreshold.Value) != "" {
		if !isValidPixelThreshold(img.PixelThreshold.Value) {
			col.AddAt("theme_pixel_threshold_invalid", SeverityWarning, "theme", "image.pixelThreshold",
				img.PixelThreshold.Pos.Line, img.PixelThreshold.Pos.Column,
				"image.pixelThreshold 格式无效（期望如 2500x3500 的照片发送像素阈值，区别于画布尺寸）")
		} else {
			col.AddAt("theme_pixel_threshold_configured", SeverityInfo, "theme", "image.pixelThreshold",
				img.PixelThreshold.Pos.Line, img.PixelThreshold.Pos.Column,
				"已识别照片原图发送像素阈值（image.pixelThreshold，独立于画布宽高尺寸）")
		}
	}

	// Validate watermark alpha & top-level alpha range [0, 255].
	if img.Alpha.Present && !img.Alpha.Null && img.Alpha.Valid {
		if img.Alpha.Value < 0 || img.Alpha.Value > 255 {
			col.AddAt("theme_alpha_invalid", SeverityWarning, "theme", "image.alpha",
				img.Alpha.Pos.Line, img.Alpha.Pos.Column,
				"透明度 alpha 超出合法范围（0–255）")
		}
	}
	if img.Watermark.Alpha.Present && !img.Watermark.Alpha.Null && img.Watermark.Alpha.Valid {
		if img.Watermark.Alpha.Value < 0 || img.Watermark.Alpha.Value > 255 {
			col.AddAt("theme_alpha_invalid", SeverityWarning, "theme", "image.watermark.alpha",
				img.Watermark.Alpha.Pos.Line, img.Watermark.Alpha.Pos.Column,
				"水印透明度 alpha 超出合法范围（0–255）")
		}
	}

	// Typed color validation (R06): validate ONLY actual color fields (`value`, `start_color`, `end_color`)
	// and alpha bounds; NEVER treat `name` or `label` as color specs!
	for _, item := range img.ColorItems {
		if item.IsScalar {
			if item.Value.Present && !item.Value.Null && item.Value.Valid && !isValidColorSpec(item.Value.Value) {
				col.AddAt("theme_color_invalid", SeverityWarning, "theme", item.Path, item.Value.Pos.Line, item.Value.Pos.Column,
					"主题颜色取值不是合法十六进制色值、RGB 三元组或已知语义色名（原值已脱敏）")
			}
			continue
		}
		if item.Value.Present && !item.Value.Null && item.Value.Valid && !isValidColorSpec(item.Value.Value) {
			col.AddAt("theme_color_invalid", SeverityWarning, "theme", item.Path+".value", item.Value.Pos.Line, item.Value.Pos.Column,
				"主题颜色项 value 不是合法色值（原值已脱敏）")
		}
		if item.StartColor.Present && !item.StartColor.Null && item.StartColor.Valid &&
			strings.TrimSpace(item.StartColor.Value) != "" && !isValidColorSpec(item.StartColor.Value) {
			col.AddAt("theme_color_invalid", SeverityWarning, "theme", item.Path+".start_color", item.StartColor.Pos.Line, item.StartColor.Pos.Column,
				"主题颜色项 start_color 不是合法色值（原值已脱敏）")
		}
		if item.EndColor.Present && !item.EndColor.Null && item.EndColor.Valid &&
			strings.TrimSpace(item.EndColor.Value) != "" && !isValidColorSpec(item.EndColor.Value) {
			col.AddAt("theme_color_invalid", SeverityWarning, "theme", item.Path+".end_color", item.EndColor.Pos.Line, item.EndColor.Pos.Column,
				"主题颜色项 end_color 不是合法色值（原值已脱敏）")
		}
		if item.Alpha.Present && !item.Alpha.Null && item.Alpha.Valid {
			if item.Alpha.Value < 0 || item.Alpha.Value > 255 {
				col.AddAt("theme_alpha_invalid", SeverityWarning, "theme", item.Path+".alpha", item.Alpha.Pos.Line, item.Alpha.Pos.Column,
					"颜色项透明度 alpha 超出合法范围（0–255）")
			}
		}
	}

	// Nightshift / invert vs transparency mutual exclusion.
	invertOn := img.Invert.Present && !img.Invert.Null && img.Invert.Valid && img.Invert.Value
	transOn := (img.Transparent.Present && !img.Transparent.Null && img.Transparent.Valid && img.Transparent.Value) ||
		(img.Alpha.Present && !img.Alpha.Null && img.Alpha.Valid && img.Alpha.Value >= 0 && img.Alpha.Value < 255 && img.Alpha.Value != 1)
	if invertOn && transOn {
		col.AddAt("theme_nightshift_transparency_conflict", SeverityWarning, "theme", "image.invert",
			img.Invert.Pos.Line, img.Invert.Pos.Column,
			"黑底白字/反色模式（invert/nightshift）与背景透明度设置互斥，需确认最终主题模式")
	}

	// Speed display format (`speedFormat`: byte/bit × decimal/binary).
	if img.SpeedFormat.Present && !img.SpeedFormat.Null && img.SpeedFormat.Valid && strings.TrimSpace(img.SpeedFormat.Value) != "" {
		u := strings.ToLower(strings.TrimSpace(img.SpeedFormat.Value))
		switch u {
		case "byte", "bytes", "b/s", "bit", "bits", "bps",
			"byte/decimal", "byte/binary", "bit/decimal", "bit/binary":
		default:
			col.AddAt("theme_unit_invalid", SeverityWarning, "theme", "image.speedFormat",
				img.SpeedFormat.Pos.Line, img.SpeedFormat.Pos.Column,
				"速率格式配置不在已知枚举（byte|bit × decimal|binary）内，迁移时需确认单位换算口径")
		}
	}
	if img.UnitBase.Present && !img.UnitBase.Null && img.UnitBase.Valid && strings.TrimSpace(img.UnitBase.Value) != "" {
		ub := strings.ToLower(strings.TrimSpace(img.UnitBase.Value))
		switch ub {
		case "1000", "1024", "decimal", "binary", "si", "iec":
		default:
			col.AddAt("theme_unit_invalid", SeverityWarning, "theme", "image.unitBase",
				img.UnitBase.Pos.Line, img.UnitBase.Pos.Column,
				"单位进制配置不在已知 1000/1024（decimal/binary）范围内")
		}
	}

	// Render & privacy options (distinguish explicit false vs true).
	if img.Realtime.Present && !img.Realtime.Null && img.Realtime.Valid {
		if img.Realtime.Value {
			col.AddAt("image_realtime_deferred", SeverityInfo, "theme", "image.realtime",
				img.Realtime.Pos.Line, img.Realtime.Pos.Column,
				"image.realtime 已启用；实时图片渲染属后续机器人与绘图阶段能力")
		} else {
			col.AddAt("image_realtime_explicitly_disabled", SeverityInfo, "theme", "image.realtime",
				img.Realtime.Pos.Line, img.Realtime.Pos.Column,
				"image.realtime 已显式关闭")
		}
	}
	if img.Video.Present && !img.Video.Null && img.Video.Valid {
		if img.Video.Value {
			col.AddAt("image_video_deferred", SeverityWarning, "theme", "image.video",
				img.Video.Pos.Line, img.Video.Pos.Column,
				"image.video 已启用；视频生成依赖单后端与 FFmpeg，不在当前离线预检与 v0.2 支持范围")
		} else {
			col.AddAt("image_video_explicitly_disabled", SeverityInfo, "theme", "image.video",
				img.Video.Pos.Line, img.Video.Pos.Column,
				"image.video 已显式关闭")
		}
	}
	if img.ShowFullIP.Present && !img.ShowFullIP.Null && img.ShowFullIP.Valid && img.ShowFullIP.Value {
		col.AddAt("privacy_full_ip_requires_explicit_policy", SeverityWarning, "theme", "image.showFullIP",
			img.ShowFullIP.Pos.Line, img.ShowFullIP.Pos.Column,
			"配置请求展示完整 IP；KoiGo 默认脱敏 IP，完整 IP 权限须独立授权与审计，不可默认开放")
	}
	if img.HideIP.Present && !img.HideIP.Null && img.HideIP.Valid && !img.HideIP.Value {
		col.AddAt("privacy_full_ip_requires_explicit_policy", SeverityWarning, "theme", "image.hideIP",
			img.HideIP.Pos.Line, img.HideIP.Pos.Column,
			"配置显式关闭了 IP 脱敏（hideIP: false）；KoiGo 默认脱敏 IP，放宽展示须独立授权策略")
	}
}

func isValidPixelThreshold(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	s = strings.ReplaceAll(s, "×", "x")
	s = strings.ReplaceAll(s, "X", "x")
	parts := strings.Split(s, "x")
	if len(parts) == 1 {
		v, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
		return err == nil && v > 0
	}
	if len(parts) != 2 {
		return false
	}
	w, err1 := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	h, err2 := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	return err1 == nil && err2 == nil && w > 0 && h > 0
}

var semanticColorNames = map[string]bool{
	"white": true, "black": true, "red": true, "green": true, "blue": true,
	"yellow": true, "orange": true, "purple": true, "cyan": true, "magenta": true,
	"gray": true, "grey": true, "transparent": true, "primary": true, "secondary": true,
	"success": true, "warning": true, "danger": true, "error": true, "info": true,
}

func isValidColorSpec(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if semanticColorNames[lower] {
		return true
	}
	if strings.HasPrefix(s, "#") {
		hex := s[1:]
		if len(hex) != 3 && len(hex) != 4 && len(hex) != 6 && len(hex) != 8 {
			return false
		}
		for i := 0; i < len(hex); i++ {
			c := hex[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	// Accept Koipy comma-separated RGB / RGBA tuples such as "186,230,126" or "255,255,255,255".
	parts := strings.Split(s, ",")
	if len(parts) == 3 || len(parts) == 4 {
		for _, p := range parts {
			v, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || v < 0 || v > 255 {
				return false
			}
		}
		return true
	}
	return false
}

var builtinLanguages = map[string]bool{
	"zh": true, "zh_cn": true, "zh_tw": true, "zh_hk": true,
	"en": true, "en_us": true, "en_gb": true, "ja": true, "ko": true,
}

func normBuiltinLang(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "-", "_")
}

func analyzeTranslation(tr TranslationConfig, rc *resourceChecker, col *Collector) {
	if !tr.Present || tr.Null {
		return
	}
	customKeys := make(map[string]int, len(tr.Resources))
	for _, r := range tr.Resources {
		customKeys[r.LangKey] = r.Index
		if builtinLanguages[normBuiltinLang(r.LangKey)] {
			col.AddAt("translation_builtin_overridden", SeverityInfo, "translation", r.Path, r.Pos.Line, r.Pos.Column,
				"自定义语言映射键与内置语言键重合，将按自定义覆盖项核对")
		}
		if r.InlineMap {
			col.AddAt("translation_inline_map_present", SeverityInfo, "translation", r.Path, r.Pos.Line, r.Pos.Column,
				"检测到内联自定义语言键值映射（仅静态登记，不等同于运行验证）")
			continue
		}
		if r.FilePath.Present && !r.FilePath.Null && r.FilePath.Valid && strings.TrimSpace(r.FilePath.Value) != "" {
			st := rc.checkPath(r.FilePath.Value)
			emitResourceFinding(st, "translation", r.Path, "", r.FilePath.Pos,
				SeverityWarning, "resource_file_missing", "自定义语言包文件在 --resources 根目录内缺失", col)
		} else {
			col.AddAt("translation_resource_empty", SeverityWarning, "translation", r.Path, r.Pos.Line, r.Pos.Column,
				"自定义语言包映射缺少有效文件路径或映射内容")
		}
	}

	if tr.Lang.Present && !tr.Lang.Null && tr.Lang.Valid && strings.TrimSpace(tr.Lang.Value) != "" {
		langVal := tr.Lang.Value
		_, inCustom := customKeys[langVal]
		inBuiltin := builtinLanguages[normBuiltinLang(langVal)]
		switch {
		case inCustom:
			col.AddAt("translation_lang_custom", SeverityInfo, "translation", "translation.lang", tr.Lang.Pos.Line, tr.Lang.Pos.Column,
				"translation.lang 匹配到自定义语言包映射键")
		case inBuiltin:
			col.AddAt("translation_lang_builtin", SeverityInfo, "translation", "translation.lang", tr.Lang.Pos.Line, tr.Lang.Pos.Column,
				"translation.lang 匹配内置语言标识")
		default:
			col.AddAt("translation_lang_unmatched", SeverityWarning, "translation", "translation.lang", tr.Lang.Pos.Line, tr.Lang.Pos.Column,
				"translation.lang 既不在内置语言集合也未精确匹配 translation.resources 自定义语言键")
		}
	}
}

func analyzeExternalDeps(doc *KoipyDoc, rc *resourceChecker, res *m04Result, counts *Counts, col *Collector) {
	// 1. Subconverter (explicit disable vs builtin vs external subconverter/substore).
	if doc.Subconverter.Present && !doc.Subconverter.Null {
		explicitOff := (doc.Subconverter.Enable.Present && !doc.Subconverter.Enable.Null && doc.Subconverter.Enable.Valid && !doc.Subconverter.Enable.Value) ||
			(doc.Subconverter.Disable.Present && !doc.Subconverter.Disable.Null && doc.Subconverter.Disable.Valid && doc.Subconverter.Disable.Value)
		if explicitOff {
			col.AddAt("subconverter_explicitly_disabled", SeverityInfo, "external", "subconverter",
				doc.Subconverter.Pos.Line, doc.Subconverter.Pos.Column,
				"subconverter 已显式关闭，不计入启用中的外部转换器依赖")
		} else {
			modeKind := strings.ToLower(strings.TrimSpace(doc.Subconverter.Mode.Value))
			hasExtAddr := (doc.Subconverter.Address.Present && !doc.Subconverter.Address.Null && strings.TrimSpace(doc.Subconverter.Address.Value) != "") ||
				(doc.Subconverter.Host.Present && !doc.Subconverter.Host.Null && strings.TrimSpace(doc.Subconverter.Host.Value) != "") ||
				(doc.Subconverter.Template.Present && !doc.Subconverter.Template.Null && strings.TrimSpace(doc.Subconverter.Template.Value) != "") ||
				(doc.Subconverter.TemplateBackend.Present && !doc.Subconverter.TemplateBackend.Null && strings.TrimSpace(doc.Subconverter.TemplateBackend.Value) != "") ||
				(doc.Subconverter.RemoteConfig.Present && !doc.Subconverter.RemoteConfig.Null && strings.TrimSpace(doc.Subconverter.RemoteConfig.Value) != "")
			switch {
			case modeKind == "builtin":
				col.AddAt("subconverter_builtin_experimental", SeverityWarning, "external", "subconverter.mode",
					doc.Subconverter.Mode.Pos.Line, doc.Subconverter.Mode.Pos.Column,
					"subconverter 使用原版实验性 builtin 本地转换模式，迁移前需确认转换一致性")
			case modeKind == "substore":
				res.HasExternalSubCvt = true
				counts.ExternalDeps++
				res.ExternalDepTags = append(res.ExternalDepTags, "external_substore_converter")
				col.AddAt("external_dep_substore", SeverityWarning, "external", "subconverter",
					doc.Subconverter.Pos.Line, doc.Subconverter.Pos.Column,
					"subconverter 配置为外部 Sub-Store 转换模式（地址与参数已脱敏）；离线预检不探测地址")
			case hasExtAddr || (doc.Subconverter.Enable.Present && doc.Subconverter.Enable.Valid && doc.Subconverter.Enable.Value):
				res.HasExternalSubCvt = true
				counts.ExternalDeps++
				res.ExternalDepTags = append(res.ExternalDepTags, "external_subconverter")
				col.AddAt("external_dep_subconverter", SeverityWarning, "external", "subconverter",
					doc.Subconverter.Pos.Line, doc.Subconverter.Pos.Column,
					"检测到外部订阅转换器/模板依赖（地址与参数已脱敏）；离线预检不探测地址")
			}
			if doc.Subconverter.SubStore.Present && !doc.Subconverter.SubStore.Null && strings.TrimSpace(doc.Subconverter.SubStore.Value) != "" {
				counts.ExternalDeps++
				res.ExternalDepTags = append(res.ExternalDepTags, "fixed_substore")
				col.AddAt("external_dep_substore", SeverityWarning, "external", "subconverter.substore",
					doc.Subconverter.SubStore.Pos.Line, doc.Subconverter.SubStore.Pos.Column,
					"检测到 Sub-Store 外部资源引用（地址与凭据已脱敏）；离线预检不探测地址")
			}
		}
	}

	// 2. Subscription: fixed Sub-Store & age encryption.
	if doc.Subscription.Present && !doc.Subscription.Null {
		if doc.Subscription.SubStorePresent {
			counts.ExternalDeps++
			res.ExternalDepTags = append(res.ExternalDepTags, "fixed_substore")
			col.AddAt("external_dep_substore", SeverityWarning, "external", "subscription.substore",
				doc.Subscription.SubStorePos.Line, doc.Subscription.SubStorePos.Column,
				"检测到固定 Sub-Store 资源配置（地址与凭据已脱敏）；需在 KoiGo 中按预授权只读别名核对且本阶段不探测地址")
		}
		if doc.Subscription.AgePresent {
			if doc.Subscription.AgeEnable.Present && !doc.Subscription.AgeEnable.Null && doc.Subscription.AgeEnable.Valid && !doc.Subscription.AgeEnable.Value {
				col.AddAt("age_encryption_explicitly_disabled", SeverityInfo, "external", "subscription.age",
					doc.Subscription.AgePos.Line, doc.Subscription.AgePos.Column,
					"subscription.age 已显式关闭")
			} else if doc.Subscription.AgeEnable.Present && !doc.Subscription.AgeEnable.Null && doc.Subscription.AgeEnable.Valid && doc.Subscription.AgeEnable.Value ||
				doc.Subscription.AgeSecretNonEmpty || doc.Subscription.AgePublicNonEmpty {
				counts.ExternalDeps++
				res.ExternalDepTags = append(res.ExternalDepTags, "age_encryption")
				col.AddAt("external_dep_age_encryption", SeverityWarning, "external", "subscription.age",
					doc.Subscription.AgePos.Line, doc.Subscription.AgePos.Column,
					"检测到 age 加密订阅配置（公私钥已脱敏）；属延期评估能力，本阶段不解密且不探测源")
				if doc.Subscription.AgeEnable.Present && doc.Subscription.AgeEnable.Valid && doc.Subscription.AgeEnable.Value && !doc.Subscription.AgeSecretNonEmpty {
					col.AddAt("subscription_age_secret_key_empty", SeverityWarning, "external", "subscription.age.secretKey",
						doc.Subscription.AgePos.Line, doc.Subscription.AgePos.Column,
						"subscription.age 已启用但缺少非空私钥（secretKey），无法解密上游加密订阅")
				}
				if res.HasExternalSubCvt {
					col.AddAt("age_with_external_subconverter_risk", SeverityWarning, "external", "subscription.age",
						doc.Subscription.AgePos.Line, doc.Subscription.AgePos.Column,
						"同时存在 age 加密配置与外部订阅转换器；加密订阅内容不得未经同意直接发送给外部转换器")
				}
			}
		}
	}

	// 3. WebAPI & portal / external auth boundary (Koipy native `address`, `tlsCertFile`, `tlsKeyFile`).
	if doc.WebAPI.Present && !doc.WebAPI.Null {
		explicitOff := doc.WebAPI.Enable.Present && !doc.WebAPI.Enable.Null && doc.WebAPI.Enable.Valid && !doc.WebAPI.Enable.Value
		if explicitOff {
			col.AddAt("webapi_explicitly_disabled", SeverityInfo, "webapi", "webapi.enable",
				doc.WebAPI.Enable.Pos.Line, doc.WebAPI.Enable.Pos.Column,
				"webapi 管理接口已显式关闭")
		} else {
			res.HasWebAPIEnabled = true
			counts.ExternalDeps++
			res.ExternalDepTags = append(res.ExternalDepTags, "webapi_portal")
			hasPass := doc.WebAPI.Password.Present && !doc.WebAPI.Password.Null && doc.WebAPI.Password.Valid && strings.TrimSpace(doc.WebAPI.Password.Value) != ""
			if !hasPass {
				pPos := doc.WebAPI.Pos
				if doc.WebAPI.Password.Present {
					pPos = doc.WebAPI.Password.Pos
				}
				col.AddAt("webapi_password_empty", SeverityBlocker, "webapi", "webapi.password", pPos.Line, pPos.Column,
					"webapi 已启用但缺少非空访问密码，存在未鉴权管理风险，已阻断")
			}
			hasCert := doc.WebAPI.TLSCert.Present && !doc.WebAPI.TLSCert.Null && doc.WebAPI.TLSCert.Valid && strings.TrimSpace(doc.WebAPI.TLSCert.Value) != ""
			hasKey := doc.WebAPI.TLSKey.Present && !doc.WebAPI.TLSKey.Null && doc.WebAPI.TLSKey.Valid && strings.TrimSpace(doc.WebAPI.TLSKey.Value) != ""
			tlsExplicitOn := doc.WebAPI.TLSEnable.Present && !doc.WebAPI.TLSEnable.Null && doc.WebAPI.TLSEnable.Valid && doc.WebAPI.TLSEnable.Value

			if tlsExplicitOn && !hasCert {
				col.AddAt("webapi_tls_cert_missing", SeverityBlocker, "webapi", "webapi.tlsCertFile",
					doc.WebAPI.Pos.Line, doc.WebAPI.Pos.Column,
					"webapi 启用了 TLS（tls: true），但缺少 tlsCertFile 证书文件路径，已阻断")
			} else if !hasCert && hasKey {
				col.AddAt("webapi_tls_incomplete", SeverityBlocker, "webapi", "webapi.tlsCertFile",
					doc.WebAPI.Pos.Line, doc.WebAPI.Pos.Column,
					"webapi 仅配置了 tlsKeyFile 而缺少 tlsCertFile，已阻断")
			} else if hasCert {
				emitResourceFinding(rc.checkPath(doc.WebAPI.TLSCert.Value), "resource", "webapi.tlsCertFile", "", doc.WebAPI.TLSCert.Pos,
					SeverityWarning, "resource_file_missing", "webapi TLS 证书文件在 --resources 根目录内缺失", col)
				if hasKey {
					emitResourceFinding(rc.checkPath(doc.WebAPI.TLSKey.Value), "resource", "webapi.tlsKeyFile", "", doc.WebAPI.TLSKey.Pos,
						SeverityWarning, "resource_file_missing", "webapi TLS 私钥文件在 --resources 根目录内缺失", col)
				} else if tlsExplicitOn {
					col.AddAt("webapi_tls_key_empty_verify_bundle", SeverityInfo, "webapi", "webapi.tlsKeyFile",
						doc.WebAPI.Pos.Line, doc.WebAPI.Pos.Column,
						"webapi.tlsKeyFile 为空，迁移时请确认 tlsCertFile 是否已内嵌私钥")
				}
			}

			tlsEnabled := tlsExplicitOn || (hasCert && hasKey)
			host := strings.ToLower(strings.TrimSpace(doc.WebAPI.Host.Value))
			if !tlsEnabled && host != "" && !isLoopbackHost(host) {
				col.AddAt("webapi_non_loopback_no_tls", SeverityWarning, "webapi", "webapi.address",
					doc.WebAPI.Host.Pos.Line, doc.WebAPI.Host.Pos.Column,
					"webapi 监听非回环地址且未启用 TLS，存在凭据明文暴露风险（地址已脱敏）")
			}
			for j, orig := range doc.WebAPI.AllowOrigins.Items {
				if !orig.Null && strings.TrimSpace(orig.Value) == "*" {
					col.AddAt("webapi_cors_wildcard", SeverityWarning, "webapi", fmt.Sprintf("webapi.allowOrigins[%d]", j),
						orig.Pos.Line, orig.Pos.Column,
						"webapi 允许通配 CORS 来源（*），存在跨站管理接口访问风险")
				}
			}
			col.AddAt("external_dep_webapi_portal", SeverityWarning, "webapi", "webapi",
				doc.WebAPI.Pos.Line, doc.WebAPI.Pos.Column,
				"检测到管理接口/授权门户依赖；旧服务之外另需核实外部授权库、单写入者边界与保存语义（不探测接口、不读外部库）")
		}
	}

	// 4. HTTP Callbacks (empty strings are unconfigured and do NOT count as active external deps).
	if doc.Callbacks.Present && !doc.Callbacks.Null {
		explicitOff := doc.Callbacks.Enable.Present && !doc.Callbacks.Enable.Null && doc.Callbacks.Enable.Valid && !doc.Callbacks.Enable.Value
		if explicitOff {
			col.AddAt("callbacks_explicitly_disabled", SeverityInfo, "callbacks", "callbacks.enable",
				doc.Callbacks.Enable.Pos.Line, doc.Callbacks.Enable.Pos.Column,
				"HTTP 回调配置已显式关闭")
		} else {
			hooks := []struct {
				path string
				f    StringField
			}{
				{"callbacks.onMessage", doc.Callbacks.OnMessage},
				{"callbacks.onPreSend", doc.Callbacks.OnPreSend},
				{"callbacks.onResult", doc.Callbacks.OnResult},
			}
			for _, h := range hooks {
				if h.f.Present && !h.f.Null && h.f.Valid && strings.TrimSpace(h.f.Value) != "" {
					res.HasActiveCallbacks = true
					counts.ExternalDeps++
					res.ExternalDepTags = append(res.ExternalDepTags, h.path)
					col.AddAt("external_dep_callback", SeverityWarning, "callbacks", h.path,
						h.f.Pos.Line, h.f.Pos.Column,
						"检测到外部 HTTP 回调钩子（目标地址已脱敏）；不探测地址，旧服务之外另需核实权限判定、最小字段投影与超时策略")
				}
			}
			if doc.Callbacks.FailOpen.Present && !doc.Callbacks.FailOpen.Null && doc.Callbacks.FailOpen.Valid && doc.Callbacks.FailOpen.Value {
				col.AddAt("callbacks_fail_open_unsafe", SeverityBlocker, "callbacks", "callbacks.failOpen",
					doc.Callbacks.FailOpen.Pos.Line, doc.Callbacks.FailOpen.Pos.Column,
					"回调配置为失败放行（failOpen: true）；涉及权限控制的回调失败不得默认放行，已阻断")
			}
			if doc.Callbacks.SendRawConfig.Present && !doc.Callbacks.SendRawConfig.Null && doc.Callbacks.SendRawConfig.Valid && doc.Callbacks.SendRawConfig.Value {
				col.AddAt("callbacks_send_raw_config_risk", SeverityWarning, "callbacks", "callbacks.sendRawConfig",
					doc.Callbacks.SendRawConfig.Pos.Line, doc.Callbacks.SendRawConfig.Pos.Column,
					"回调启用了发送完整原始配置（sendRawConfig: true），存在敏感配置外泄风险，建议改为最小字段投影")
			}
		}
	}
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.IndexByte(h, ':')]
	}
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}
