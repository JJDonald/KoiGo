package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ResourceStatus describes the strictly read-only, root-confined check outcome of a file path.
type ResourceStatus string

const (
	ResourceEmpty                ResourceStatus = "empty"
	ResourceUnverifiedNoRoot     ResourceStatus = "unverified_no_root"
	ResourceContainerAbsUnmapped ResourceStatus = "container_abs_unmapped"
	ResourceExists               ResourceStatus = "exists"
	ResourceMissing              ResourceStatus = "missing"
	ResourceIsDirectory          ResourceStatus = "is_directory"
	ResourcePathEscape           ResourceStatus = "path_escape"
	ResourceSymlinkEscape        ResourceStatus = "symlink_escape"
	ResourceRootInvalid          ResourceStatus = "root_invalid"
)

// AnalyzedScript captures static metadata for one script entry without ever executing JS.
type AnalyzedScript struct {
	Index          int
	Ref            string
	Path           string
	Pos            Pos
	Name           string // in-memory only; never echoed
	Engine         string // gofunc | gojajs | cpython | unknown
	SourceKind     string // reserved_gofunc | file | inline | missing
	Rank           int64
	HasExplicitRnk bool
	Enabled        bool
	IsGeo          bool
	ExactDuplicate bool
	Blocked        bool
	ResourceStatus ResourceStatus
}

// RuleScriptResolution captures static candidate check ordering for a rule (M04 -> M05).
type RuleScriptResolution struct {
	RuleIndex       int
	Explicit        bool
	CandidateChecks []string // builtin:<type> or script#<index>, sorted stably by rank
	MissingCount    int
	BlockedAny      bool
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

	// Never directly access host filesystem for container absolute paths without explicit mapping.
	if isAnyAbsolutePath(trimmed) {
		return ResourceContainerAbsUnmapped
	}

	if !rc.provided {
		return ResourceUnverifiedNoRoot
	}
	if !rc.valid {
		return ResourceRootInvalid
	}

	// Normalize both '/' and '\' separators before lexical boundary check.
	norm := strings.ReplaceAll(trimmed, "\\", "/")
	cleanRel := filepath.Clean(filepath.FromSlash(norm))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || isAnyAbsolutePath(cleanRel) {
		return ResourcePathEscape
	}

	// Walk every path segment with os.Lstat to catch symlinks (including dangling ones escaping root).
	parts := strings.Split(norm, "/")
	curr := rc.realRoot
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return ResourcePathEscape
		}
		next := filepath.Join(curr, seg)
		info, err := os.Lstat(next)
		if err != nil {
			if os.IsNotExist(err) {
				return ResourceMissing
			}
			return ResourceMissing
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// Follow symlink chain manually up to 16 hops so even chained dangling symlinks
			// escaping realRoot are caught as symlink escapes rather than mere missing files.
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
				return ResourceSymlinkEscape
			}
			if danglingMissing {
				return ResourceMissing
			}
			resolved, evalErr := filepath.EvalSymlinks(targetPath)
			if evalErr != nil {
				if os.IsNotExist(evalErr) {
					return ResourceMissing
				}
				return ResourceSymlinkEscape
			}
			if !isWithinRoot(rc.realRoot, filepath.Clean(resolved)) {
				return ResourceSymlinkEscape
			}
			curr = filepath.Clean(resolved)
			continue
		}
		curr = next
	}

	// Final real-path verification and file-type check.
	resolvedFinal, err := filepath.EvalSymlinks(curr)
	if err != nil {
		if os.IsNotExist(err) {
			return ResourceMissing
		}
		return ResourceSymlinkEscape
	}
	if !isWithinRoot(rc.realRoot, filepath.Clean(resolvedFinal)) {
		return ResourceSymlinkEscape
	}
	st, err := os.Stat(resolvedFinal)
	if err != nil {
		return ResourceMissing
	}
	if st.IsDir() {
		return ResourceIsDirectory
	}
	return ResourceExists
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

	// 1. Check backend TLS/CA/mTLS files from M03 through the same safe resource root boundary.
	if m03 != nil {
		for _, b := range m03.Backends {
			if b.CACert.Present && !b.CACert.Null && b.CACert.Valid && strings.TrimSpace(b.CACert.Value) != "" {
				st := rc.checkPath(b.CACert.Value)
				emitResourceFinding(st, "resource", b.Path+".ca", b.Ref, b.CACert.Pos,
					SeverityBlocker, "resource_file_missing", "后端自定义 CA 证书文件在 --resources 根目录内缺失", col)
			}
			if b.ClientCert.Present && !b.ClientCert.Null && b.ClientCert.Valid && strings.TrimSpace(b.ClientCert.Value) != "" {
				st := rc.checkPath(b.ClientCert.Value)
				emitResourceFinding(st, "resource", b.Path+".clientCert", b.Ref, b.ClientCert.Pos,
					SeverityBlocker, "resource_file_missing", "后端 mTLS 客户端证书文件在 --resources 根目录内缺失", col)
			}
			if b.ClientKey.Present && !b.ClientKey.Null && b.ClientKey.Valid && strings.TrimSpace(b.ClientKey.Value) != "" {
				st := rc.checkPath(b.ClientKey.Value)
				emitResourceFinding(st, "resource", b.Path+".clientKey", b.Ref, b.ClientKey.Pos,
					SeverityBlocker, "resource_file_missing", "后端 mTLS 客户端私钥文件在 --resources 根目录内缺失", col)
			}
		}
	}

	// 2. Analyze scriptConfig: gofunc reserved, gojajs file vs inline, unknown/cpython, duplicates,
	// stable rank ordering (ties preserve config order), and GEO separation. Never execute JS!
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
			Index:          i,
			Ref:            ref,
			Path:           s.Path,
			Pos:            s.Pos,
			Rank:           rank,
			HasExplicitRnk: hasExpRank,
			Enabled:        enabled,
			IsGeo:          isGeo,
		}

		if !s.Name.Present || s.Name.Null || !s.Name.Valid || strings.TrimSpace(s.Name.Value) == "" {
			as.Blocked = true
			col.AddRef("script_name_missing", SeverityBlocker, "script", s.Path+".name", ref, s.Pos.Line, s.Pos.Column,
				"脚本条目缺少有效的非空名称")
		} else {
			as.Name = s.Name.Value
			res.ExactScriptIndex[as.Name] = append(res.ExactScriptIndex[as.Name], i)
			upperName := strings.ToUpper(strings.TrimSpace(as.Name))
			if upperName == "GEOIP" || strings.HasPrefix(upperName, "GEOIP_") || strings.HasPrefix(upperName, "GEOIP-") ||
				upperName == "GEO_INBOUND" || upperName == "GEO_OUTBOUND" {
				as.IsGeo = true
			}
		}

		hasFile := s.FilePath.Present && !s.FilePath.Null && s.FilePath.Valid && strings.TrimSpace(s.FilePath.Value) != ""
		hasInline := s.InlineCode.Present && !s.InlineCode.Null && s.InlineCode.Valid && strings.TrimSpace(s.InlineCode.Value) != ""

		engineRaw := ""
		if s.Engine.Present && !s.Engine.Null && s.Engine.Valid {
			engineRaw = strings.ToLower(strings.TrimSpace(s.Engine.Value))
		}
		if engineRaw == "" {
			if hasFile || hasInline {
				engineRaw = "gojajs"
				col.AddRef("script_engine_defaulted_gojajs", SeverityInfo, "script", s.Path+".type", ref, s.Pos.Line, s.Pos.Column,
					"脚本未显式声明实现类型，已按 gojajs 静态登记元数据")
			}
		}

		switch engineRaw {
		case "gofunc":
			as.Engine = "gofunc"
			as.SourceKind = "reserved_gofunc"
			counts.ScriptsGofunc++
			col.AddRef("script_gofunc_reserved", SeverityInfo, "script", s.Path, ref, s.Pos.Line, s.Pos.Column,
				"已登记 gofunc 预留脚本项（不作为外部 JS 文件执行）")
		case "gojajs", "js", "goja":
			as.Engine = "gojajs"
			if hasFile && hasInline {
				col.AddRef("script_both_file_and_inline", SeverityWarning, "script", s.Path, ref, s.Pos.Line, s.Pos.Column,
					"gojajs 脚本同时提供文件路径与内联源码，迁移时需确认唯一来源")
			}
			switch {
			case hasFile:
				as.SourceKind = "file"
				counts.ScriptsGojaFile++
				st := rc.checkPath(s.FilePath.Value)
				as.ResourceStatus = st
				blocked := emitResourceFinding(st, "script", s.Path+".path", ref, s.FilePath.Pos,
					SeverityBlocker, "script_file_missing",
					"gojajs 脚本文件在 --resources 根目录内缺失（绝不会将缺失路径当作内联源码处理）", col)
				if blocked {
					as.Blocked = true
				}
			case hasInline:
				as.SourceKind = "inline"
				counts.ScriptsGojaInline++
				if looksLikeBareFilePath(s.InlineCode.Value) {
					col.AddRef("script_inline_looks_like_path", SeverityWarning, "script", s.Path+".content", ref,
						s.InlineCode.Pos.Line, s.InlineCode.Pos.Column,
						"内联脚本字段取值类似文件路径；预检不会自动加载文件也不会把路径当源码执行，请核对是否应使用 path 字段")
				} else {
					col.AddRef("script_gojajs_inline_registered", SeverityInfo, "script", s.Path+".content", ref,
						s.InlineCode.Pos.Line, s.InlineCode.Pos.Column,
						"已登记 gojajs 内联脚本元数据（仅静态核对，不执行且不回显正文）")
				}
			default:
				as.SourceKind = "missing"
				as.Blocked = true
				col.AddRef("script_source_missing", SeverityBlocker, "script", s.Path, ref, s.Pos.Line, s.Pos.Column,
					"gojajs 脚本缺少文件路径（path）或内联源码（content）")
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

	// Stable rank ordering: sort selector scripts and GEO scripts independently by rank asc, preserving config order on ties.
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

	// 3. Resolve rule->script references into ordered builtin types or anonymous script#<index>.
	res.RuleScripts = make([]RuleScriptResolution, len(doc.Rules))
	for i, r := range doc.Rules {
		ref := fmt.Sprintf("rule#%d", i)
		rsr := RuleScriptResolution{
			RuleIndex:       i,
			CandidateChecks: []string{},
		}
		if r.Script.Present && !r.Script.Null && len(r.Script.Items) > 0 {
			rsr.Explicit = true
			var matchedScriptIndices []int
			seenScript := make(map[int]bool)
			var builtinChecks []string
			seenBuiltin := make(map[string]bool)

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
				if bType, isBuiltin := normalizeBuiltinCheck(item.Value); isBuiltin {
					if !seenBuiltin[bType] {
						seenBuiltin[bType] = true
						builtinChecks = append(builtinChecks, "builtin:"+bType)
					}
					continue
				}
				matches := res.ExactScriptIndex[item.Value]
				if len(matches) == 0 {
					rsr.MissingCount++
					col.AddRef("rule_script_not_found", SeverityWarning, "script", itemPath, ref, item.Pos.Line, item.Pos.Column,
						"规则引用的脚本未在 scriptConfig 中登记")
					continue
				}
				sIdx := matches[0]
				if res.Scripts[sIdx].Blocked || len(matches) > 1 {
					rsr.BlockedAny = true
					col.AddRef("rule_script_blocked", SeverityBlocker, "script", itemPath, ref, item.Pos.Line, item.Pos.Column,
						"规则引用的脚本存在阻断项或重名冲突")
				}
				if !seenScript[sIdx] {
					seenScript[sIdx] = true
					matchedScriptIndices = append(matchedScriptIndices, sIdx)
				}
			}

			// Sort matched registered scripts stably by rank ascending (preserving config index on tie).
			sort.SliceStable(matchedScriptIndices, func(a, b int) bool {
				sa := res.Scripts[matchedScriptIndices[a]]
				sb := res.Scripts[matchedScriptIndices[b]]
				if sa.Rank != sb.Rank {
					return sa.Rank < sb.Rank
				}
				return sa.Index < sb.Index
			})
			rsr.CandidateChecks = append(rsr.CandidateChecks, builtinChecks...)
			for _, sIdx := range matchedScriptIndices {
				rsr.CandidateChecks = append(rsr.CandidateChecks, res.Scripts[sIdx].Ref)
			}
		}
		res.RuleScripts[i] = rsr
	}

	// 4. Analyze image theme, fonts, dimensions, colors, rendering, and privacy options.
	analyzeImageTheme(doc.Image, rc, col)

	// 5. Analyze translation language keys and custom language pack files.
	analyzeTranslation(doc.Translation, rc, col)

	// 6. Analyze external dependencies & external authorization boundaries (subconverter, Sub-Store, age, webapi, callbacks).
	analyzeExternalDeps(doc, rc, res, counts, col)

	return res
}

func looksLikeBareFilePath(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n;(){}") {
		return false
	}
	lower := strings.ToLower(trimmed)
	return strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".ts")
}

func normalizeBuiltinCheck(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "rtt", "ping", "test_ping_rtt":
		return "rtt", true
	case "http", "conn", "test_ping_conn":
		return "http", true
	case "speed", "download", "speed_average":
		return "speed", true
	case "udp", "udptype", "nat":
		return "udp", true
	case "topo", "analyze", "inbound", "outbound":
		return "topo", true
	case "hijack", "dns_hijack":
		return "hijack", true
	case "geoip", "geo":
		return "geoip", true
	case "full", "all":
		return "full_selector", true
	default:
		return "", false
	}
}

func analyzeImageTheme(img ImageConfig, rc *resourceChecker, col *Collector) {
	if !img.Present || img.Null {
		return
	}

	// Font resources checked within --resources root.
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
	if img.WatermarkFont.Present && !img.WatermarkFont.Null && img.WatermarkFont.Valid && strings.TrimSpace(img.WatermarkFont.Value) != "" {
		st := rc.checkPath(img.WatermarkFont.Value)
		emitResourceFinding(st, "resource", "image.watermark.font", "", img.WatermarkFont.Pos,
			SeverityWarning, "resource_file_missing", "水印字体文件在 --resources 根目录内缺失", col)
	}

	// Theme dimensions.
	checkPositiveDim := func(f Int64Field, path string) {
		if f.Present && !f.Null && f.Valid && f.Value <= 0 {
			col.AddAt("theme_dimension_non_positive", SeverityWarning, "theme", path, f.Pos.Line, f.Pos.Column,
				"主题尺寸或像素阈值配置为非正数，需核对绘图尺寸设置")
		}
	}
	checkPositiveDim(img.Width, "image.width")
	checkPositiveDim(img.Height, "image.height")
	checkPositiveDim(img.FontSize, "image.fontSize")
	checkPositiveDim(img.MaxNodes, "image.maxNodes")
	checkPositiveDim(img.PixelLimit, "image.pixelLimit")

	// Color validation (hex or semantic names).
	for _, ce := range img.ColorEntries {
		if !ce.Value.Present || ce.Value.Null || !ce.Value.Valid {
			continue
		}
		if !isValidColorSpec(ce.Value.Value) {
			col.AddAt("theme_color_invalid", SeverityWarning, "theme", ce.Path, ce.Value.Pos.Line, ce.Value.Pos.Column,
				"主题颜色取值不是合法十六进制色值或已知语义色名（原值已脱敏）")
		}
	}

	// Nightshift vs transparency mutual exclusion.
	nightOn := img.Nightshift.Present && !img.Nightshift.Null && img.Nightshift.Valid && img.Nightshift.Value
	transOn := (img.Transparent.Present && !img.Transparent.Null && img.Transparent.Valid && img.Transparent.Value) ||
		(img.Alpha.Present && !img.Alpha.Null && img.Alpha.Valid && isNonOpaqueAlpha(img.Alpha.Value))
	if nightOn && transOn {
		col.AddAt("theme_nightshift_transparency_conflict", SeverityWarning, "theme", "image.nightshift",
			img.Nightshift.Pos.Line, img.Nightshift.Pos.Column,
			"黑底白字（nightshift）与背景透明度设置互斥，需确认最终主题模式")
	}

	// Speed display unit (byte/bit × decimal/binary).
	if img.SpeedUnit.Present && !img.SpeedUnit.Null && img.SpeedUnit.Valid && strings.TrimSpace(img.SpeedUnit.Value) != "" {
		u := strings.ToLower(strings.TrimSpace(img.SpeedUnit.Value))
		switch u {
		case "byte", "bytes", "b/s", "bit", "bits", "bps", "byte/decimal", "byte/binary", "bit/decimal", "bit/binary":
		default:
			col.AddAt("theme_unit_invalid", SeverityWarning, "theme", "image.speedUnit",
				img.SpeedUnit.Pos.Line, img.SpeedUnit.Pos.Column,
				"速率单位配置不在已知 byte/bit 枚举内，迁移时需确认单位换算口径")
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
	return false
}

func isNonOpaqueAlpha(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || s == "1" || s == "1.0" || s == "255" || s == "100%" {
		return false
	}
	return true
}

var builtinLanguages = map[string]bool{
	"zh": true, "zh-cn": true, "zh_cn": true, "zh-tw": true, "zh_tw": true, "zh-hk": true,
	"en": true, "en-us": true, "en_us": true, "en-gb": true, "ja": true, "ko": true,
}

func analyzeTranslation(tr TranslationConfig, rc *resourceChecker, col *Collector) {
	if !tr.Present || tr.Null {
		return
	}
	customKeys := make(map[string]int, len(tr.Resources))
	for _, r := range tr.Resources {
		customKeys[r.LangKey] = r.Index
		if builtinLanguages[strings.ToLower(strings.TrimSpace(r.LangKey))] {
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
		inBuiltin := builtinLanguages[strings.ToLower(strings.TrimSpace(langVal))]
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
	// 1. Subconverter (distinguish explicit disable vs builtin vs external converter/template/Sub-Store).
	if doc.Subconverter.Present && !doc.Subconverter.Null {
		explicitOff := (doc.Subconverter.Enable.Present && !doc.Subconverter.Enable.Null && doc.Subconverter.Enable.Valid && !doc.Subconverter.Enable.Value) ||
			(doc.Subconverter.Disable.Present && !doc.Subconverter.Disable.Null && doc.Subconverter.Disable.Valid && doc.Subconverter.Disable.Value)
		if explicitOff {
			col.AddAt("subconverter_explicitly_disabled", SeverityInfo, "external", "subconverter",
				doc.Subconverter.Pos.Line, doc.Subconverter.Pos.Column,
				"subconverter 已显式关闭，不计入启用中的外部转换器依赖")
		} else {
			backendKind := strings.ToLower(strings.TrimSpace(doc.Subconverter.Backend.Value))
			hasExtAddr := (doc.Subconverter.Address.Present && !doc.Subconverter.Address.Null && strings.TrimSpace(doc.Subconverter.Address.Value) != "") ||
				(doc.Subconverter.Template.Present && !doc.Subconverter.Template.Null && strings.TrimSpace(doc.Subconverter.Template.Value) != "")
			if backendKind == "builtin" {
				col.AddAt("subconverter_builtin_experimental", SeverityWarning, "external", "subconverter.backend",
					doc.Subconverter.Backend.Pos.Line, doc.Subconverter.Backend.Pos.Column,
					"subconverter 使用原版实验性 builtin 模式，迁移前需确认转换一致性")
			} else if hasExtAddr {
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
			} else {
				counts.ExternalDeps++
				res.ExternalDepTags = append(res.ExternalDepTags, "age_encryption")
				col.AddAt("external_dep_age_encryption", SeverityWarning, "external", "subscription.age",
					doc.Subscription.AgePos.Line, doc.Subscription.AgePos.Column,
					"检测到 age 加密订阅配置（公私钥已脱敏）；属延期评估能力，本阶段不解密且不探测源")
				if res.HasExternalSubCvt {
					col.AddAt("age_with_external_subconverter_risk", SeverityWarning, "external", "subscription.age",
						doc.Subscription.AgePos.Line, doc.Subscription.AgePos.Column,
						"同时存在 age 加密配置与外部订阅转换器；加密订阅内容不得未经同意直接发送给外部转换器")
				}
			}
		}
	}

	// 3. WebAPI & portal / external auth boundary.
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
			if hasCert != hasKey {
				col.AddAt("webapi_tls_incomplete", SeverityBlocker, "webapi", "webapi.tls", doc.WebAPI.Pos.Line, doc.WebAPI.Pos.Column,
					"webapi TLS 证书与私钥未成对配置，已阻断")
			} else if hasCert && hasKey {
				emitResourceFinding(rc.checkPath(doc.WebAPI.TLSCert.Value), "resource", "webapi.tls.cert", "", doc.WebAPI.TLSCert.Pos,
					SeverityWarning, "resource_file_missing", "webapi TLS 证书文件在 --resources 根目录内缺失", col)
				emitResourceFinding(rc.checkPath(doc.WebAPI.TLSKey.Value), "resource", "webapi.tls.key", "", doc.WebAPI.TLSKey.Pos,
					SeverityWarning, "resource_file_missing", "webapi TLS 私钥文件在 --resources 根目录内缺失", col)
			}
			tlsEnabled := (doc.WebAPI.TLSEnable.Present && doc.WebAPI.TLSEnable.Valid && doc.WebAPI.TLSEnable.Value) || (hasCert && hasKey)
			host := strings.ToLower(strings.TrimSpace(doc.WebAPI.Host.Value))
			if !tlsEnabled && host != "" && !isLoopbackHost(host) {
				col.AddAt("webapi_non_loopback_no_tls", SeverityWarning, "webapi", "webapi.host",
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

	// 4. HTTP Callbacks (onMessage / onPreSend / onResult).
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
	// Strip port if provided as host:port (excluding bare IPv6 without brackets).
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.IndexByte(h, ':')]
	}
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}
