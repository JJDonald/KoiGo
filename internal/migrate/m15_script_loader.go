package migrate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultMaxSingleScriptBytes caps each verified gojajs script payload (Spec §2.1: 256 KiB).
	DefaultMaxSingleScriptBytes int64 = 256 * 1024

	// DefaultMaxTotalScriptBytes caps combined script payloads per task (Spec §2.1: 1 MiB).
	DefaultMaxTotalScriptBytes int64 = 1024 * 1024

	// Controlled script execution timeout bounds aligned with upstream Miaospeed engine.RunWithTimeout ([1s, 60s]).
	MinScriptTimeoutMs     uint64 = 1000
	DefaultScriptTimeoutMs uint64 = 10000
	MaxScriptTimeoutMs     uint64 = 60000

	containerResourcesPrefix = "/app/resources/"
)

// ScriptLoadPolicy defines controlled local loading boundaries for verified gojajs scripts.
// KoiGo NEVER executes JavaScript inside its main process; scripts are only validated and
// forwarded in signed Miaospeed Configs.Scripts payloads.
type ScriptLoadPolicy struct {
	ResourcesRoot        string
	MaxSingleScriptBytes int64
	MaxTotalScriptBytes  int64
	DefaultTimeoutMs     uint64
}

func normalizeScriptLoadPolicy(p ScriptLoadPolicy) ScriptLoadPolicy {
	out := p
	out.ResourcesRoot = strings.TrimSpace(out.ResourcesRoot)
	if out.MaxSingleScriptBytes <= 0 {
		out.MaxSingleScriptBytes = DefaultMaxSingleScriptBytes
	}
	if out.MaxTotalScriptBytes <= 0 {
		out.MaxTotalScriptBytes = DefaultMaxTotalScriptBytes
	}
	if out.DefaultTimeoutMs == 0 {
		out.DefaultTimeoutMs = DefaultScriptTimeoutMs
	}
	if out.DefaultTimeoutMs < MinScriptTimeoutMs {
		out.DefaultTimeoutMs = MinScriptTimeoutMs
	}
	if out.DefaultTimeoutMs > MaxScriptTimeoutMs {
		out.DefaultTimeoutMs = MaxScriptTimeoutMs
	}
	return out
}

// ScriptLoadError is a strictly sanitized Fail-Closed script validation/loading error.
// It NEVER exposes host paths, raw custom script names, URLs, or JS source contents.
type ScriptLoadError struct {
	Code      string
	Message   string
	ScriptRef string
}

func (e *ScriptLoadError) Error() string {
	if e == nil {
		return ""
	}
	if e.ScriptRef != "" {
		return fmt.Sprintf("script %s [%s]: %s", e.ScriptRef, e.Code, e.Message)
	}
	return fmt.Sprintf("script [%s]: %s", e.Code, e.Message)
}

// LoadedScript holds one verified gojajs script ready for Miaospeed wire dispatch and
// deduplicated manifest persistence. Raw JS source is kept strictly in memory (`json:"-"`).
type LoadedScript struct {
	ScriptID      string `json:"script_id"`
	ScriptType    string `json:"script_type"` // "media" | "ip"
	DisplayName   string `json:"display_name"`
	SourceKind    string `json:"source_kind"` // "inline" | "file"
	Content       string `json:"-"`           // in-memory wire payload only; NEVER persisted to SQLite/logs/preview
	ContentSHA256 string `json:"content_sha256"`
	ContentBytes  int    `json:"content_bytes"`
	TimeoutMillis uint64 `json:"timeout_ms"`
	Rank          int64  `json:"rank"`
	ConfigIndex   int    `json:"config_index"`
}

// SanitizeScriptDisplayName cleans control/BiDi characters from a script display name and bounds its length.
func SanitizeScriptDisplayName(raw, fallback string) string {
	cleaned := stripControlAndBidi(raw)
	if cleaned == "" {
		return fallback
	}
	const maxRunes = 48
	if utf8.RuneCountInString(cleaned) > maxRunes {
		rs := []rune(cleaned)
		cleaned = string(rs[:maxRunes-1]) + "…"
	}
	return cleaned
}

func stripControlAndBidi(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for len(s) > 0 {
		r, sz := utf8.DecodeRuneInString(s)
		s = s[sz:]
		if r == utf8.RuneError && sz == 1 {
			continue
		}
		if r == '\t' || r == '\n' || r == '\r' {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			continue
		}
		b.WriteRune(r)
		lastSpace = (r == ' ')
	}
	return strings.TrimSpace(b.String())
}

// CanSelectGojaScript reports whether an analyzed non-GEO gojajs script entry is verified and eligible
// to appear in interactive selectors (Telegram check picker). GEO scripts, disabled/blocked entries,
// cpython, and broken/escaping/oversized scripts are strictly excluded.
func CanSelectGojaScript(sc AnalyzedScript, policy ScriptLoadPolicy) bool {
	if sc.IsGeo || sc.Blocked || sc.ExactDuplicate || !sc.Enabled || sc.Engine != "gojajs" {
		return false
	}
	pol := normalizeScriptLoadPolicy(policy)
	if sc.SourceKind == "file" && pol.ResourcesRoot == "" {
		// Without an explicit local resources_root, only file scripts cannot be verified/loaded at runtime.
		return false
	}
	loaded, err := LoadScript(sc, pol)
	return err == nil && loaded.ScriptType == "media"
}

// LoadScript validates and loads a single AnalyzedScript under strict Fail-Closed boundaries.
// It never executes JS, never accesses URLs, never follows symlinks/hardlinks outside resources_root,
// and only maps the explicit `/app/resources/...` container prefix strictly within resources_root.
func LoadScript(sc AnalyzedScript, policy ScriptLoadPolicy) (LoadedScript, *ScriptLoadError) {
	pol := normalizeScriptLoadPolicy(policy)
	ref := sc.Ref
	if ref == "" {
		ref = fmt.Sprintf("script#%d", sc.Index)
	}

	if sc.Engine == "cpython" {
		return LoadedScript{}, &ScriptLoadError{
			Code:      "script_cpython_unsupported",
			Message:   "cpython 脚本不被支持，已阻断",
			ScriptRef: ref,
		}
	}
	if sc.Engine != "gojajs" {
		return LoadedScript{}, &ScriptLoadError{
			Code:      "script_engine_unsupported",
			Message:   "仅允许受控装载已核验的 gojajs 脚本",
			ScriptRef: ref,
		}
	}
	if sc.Blocked || sc.ExactDuplicate || !sc.Enabled {
		code := "script_blocked"
		msg := "脚本在静态目录中被禁用、重名或存在阻断项"
		switch sc.ResourceStatus {
		case ResourceURLForbidden:
			code = "script_url_forbidden"
			msg = "禁止通过远程 URL 或 file:// 装载脚本"
		case ResourcePathEscape:
			code = "script_path_escape"
			msg = "脚本路径越出 resources_root 边界，已拒绝"
		case ResourceSymlinkEscape:
			code = "script_symlink_escape"
			msg = "脚本路径存在指向 resources_root 之外的软链接逃逸，已拒绝"
		case ResourceIsDirectory, ResourceNonRegularFile:
			code = "script_not_regular_file"
			msg = "脚本路径指向目录或非常规文件，已拒绝"
		case ResourceMissing:
			code = "script_file_missing"
			msg = "脚本文件在 resources_root 内缺失"
		}
		return LoadedScript{}, &ScriptLoadError{Code: code, Message: msg, ScriptRef: ref}
	}

	// Determine script category and stable wire ID.
	scriptType := "media"
	scriptID := ref
	if sc.IsGeo {
		if sc.ReservedName != "GEOIP_INBOUND" && sc.ReservedName != "GEOIP_OUTBOUND" {
			return LoadedScript{}, &ScriptLoadError{
				Code:      "script_geo_direction_invalid",
				Message:   "GEO 专用脚本仅允许覆写 GEOIP_INBOUND 或 GEOIP_OUTBOUND 方向",
				ScriptRef: ref,
			}
		}
		scriptType = "ip"
		scriptID = sc.ReservedName
	}

	// Controlled script execution timeout.
	timeoutMs := pol.DefaultTimeoutMs
	if sc.HasTimeout {
		if sc.TimeoutMillis < int64(MinScriptTimeoutMs) || sc.TimeoutMillis > int64(MaxScriptTimeoutMs) {
			return LoadedScript{}, &ScriptLoadError{
				Code:      "script_timeout_invalid",
				Message:   fmt.Sprintf("脚本超时配置超出受控范围 %d–%dms", MinScriptTimeoutMs, MaxScriptTimeoutMs),
				ScriptRef: ref,
			}
		}
		timeoutMs = uint64(sc.TimeoutMillis)
	}

	var contentBytes []byte
	switch sc.SourceKind {
	case "inline":
		if looksLikeScriptURL(sc.InlineContent) {
			return LoadedScript{}, &ScriptLoadError{
				Code:      "script_url_forbidden",
				Message:   "禁止将远程 URL 或 file:// 作为脚本内容",
				ScriptRef: ref,
			}
		}
		contentBytes = []byte(sc.InlineContent)
		if int64(len(contentBytes)) > pol.MaxSingleScriptBytes {
			return LoadedScript{}, &ScriptLoadError{
				Code:      "script_size_exceeded",
				Message:   fmt.Sprintf("单条脚本体积超出上限（%d KiB）", pol.MaxSingleScriptBytes/1024),
				ScriptRef: ref,
			}
		}
		if err := validateScriptUTF8Payload(contentBytes, ref); err != nil {
			return LoadedScript{}, err
		}

	case "file":
		data, lErr := loadContainedScriptFile(sc.RawFilePath, pol.ResourcesRoot, pol.MaxSingleScriptBytes, ref)
		if lErr != nil {
			return LoadedScript{}, lErr
		}
		contentBytes = data

	default:
		return LoadedScript{}, &ScriptLoadError{
			Code:      "script_source_missing",
			Message:   "gojajs 脚本缺少合法来源（内联代码或受控本地文件）",
			ScriptRef: ref,
		}
	}

	sum := sha256.Sum256(contentBytes)
	displayName := SanitizeScriptDisplayName(sc.Name, scriptID)
	return LoadedScript{
		ScriptID:      scriptID,
		ScriptType:    scriptType,
		DisplayName:   displayName,
		SourceKind:    sc.SourceKind,
		Content:       string(contentBytes),
		ContentSHA256: hex.EncodeToString(sum[:]),
		ContentBytes:  len(contentBytes),
		TimeoutMillis: timeoutMs,
		Rank:          sc.Rank,
		ConfigIndex:   sc.Index,
	}, nil
}

// LoadTaskScripts validates and loads all gojajs scripts needed by checks (ScriptTypeMedia and
// at most one shared ScriptTypeIP GEO override), enforcing per-script/per-task payload caps and
// upstream Miaospeed's single-GEO-script semantics Fail-Closed (M15 / R3).
func LoadTaskScripts(cat *StaticCatalog, checks []ResolvedCheckItem, policy ScriptLoadPolicy) ([]LoadedScript, *ScriptLoadError) {
	pol := normalizeScriptLoadPolicy(policy)
	if pol.ResourcesRoot == "" && cat != nil && strings.TrimSpace(cat.ResourcesRoot) != "" {
		pol.ResourcesRoot = strings.TrimSpace(cat.ResourcesRoot)
	}

	var (
		loaded               []LoadedScript
		seenIDs              = make(map[string]bool)
		totalBytes           int64
		geoRequestedInbound  bool
		geoRequestedOutbound bool
		geoOverrides         = make(map[string]LoadedScript, 2)
		firstGeoOverride     *LoadedScript
	)

	for _, it := range checks {
		if it.Category == "geo" {
			switch it.CanonicalName {
			case "GEOIP_INBOUND":
				geoRequestedInbound = true
			case "GEOIP_OUTBOUND":
				geoRequestedOutbound = true
			}
		}
		if it.Blocked {
			return nil, &ScriptLoadError{
				Code:      "script_blocked",
				Message:   "所选检测项包含被阻断、禁用或重名冲突的脚本",
				ScriptRef: it.Identifier,
			}
		}
		if it.Engine == "cpython" {
			return nil, &ScriptLoadError{
				Code:      "script_cpython_unsupported",
				Message:   "cpython 脚本不被支持，已阻断",
				ScriptRef: it.Identifier,
			}
		}
		if it.Engine == "gofunc" {
			if it.ExecutionStatus != "supported" {
				return nil, &ScriptLoadError{
					Code:      "builtin_check_unsupported_execution",
					Message:   "包含未支持执行的预留 gofunc 检测项，拒绝伪造空脚本下发",
					ScriptRef: it.Identifier,
				}
			}
			// Built-in gofunc checks execute natively on Miaospeed without injecting any JS script.
			continue
		}
		if it.Engine != "gojajs" {
			return nil, &ScriptLoadError{
				Code:      "script_engine_unsupported",
				Message:   "包含未知或未受控的脚本引擎类型，已阻断",
				ScriptRef: it.Identifier,
			}
		}
		if cat == nil || it.ConfigIndex < 0 || it.ConfigIndex >= len(cat.Scripts) {
			return nil, &ScriptLoadError{
				Code:      "script_catalog_missing",
				Message:   "脚本在静态目录中不存在或索引无效",
				ScriptRef: it.Identifier,
			}
		}

		sc := cat.Scripts[it.ConfigIndex]
		ls, err := LoadScript(sc, pol)
		if err != nil {
			return nil, err
		}
		// Enforce strict category isolation: ordinary script check must produce media; GEO check must produce ip matching direction.
		if it.Category == "geo" {
			if ls.ScriptType != "ip" || ls.ScriptID != it.CanonicalName {
				return nil, &ScriptLoadError{
					Code:      "script_geo_direction_mismatch",
					Message:   "GEO 覆写脚本方向与请求矩阵不一致，已阻断",
					ScriptRef: it.Identifier,
				}
			}
			if existing, dupDir := geoOverrides[it.CanonicalName]; dupDir {
				if existing.ContentSHA256 != ls.ContentSHA256 {
					return nil, &ScriptLoadError{
						Code:      "script_geo_override_conflict",
						Message:   "后端对入口和出口共用同一个 GEO 脚本，检测到冲突的 GEO 覆写脚本，已阻断",
						ScriptRef: ls.ScriptID,
					}
				}
				continue
			}
			geoOverrides[it.CanonicalName] = ls
			if firstGeoOverride != nil {
				// Upstream Miaospeed geo/macro.go takes only the first ip-type script for BOTH inbound
				// and outbound; identical SHA256 is deduplicated to a single wire script, while different
				// contents fail closed (M15-R3).
				if firstGeoOverride.ContentSHA256 != ls.ContentSHA256 {
					return nil, &ScriptLoadError{
						Code:      "script_geo_override_conflict",
						Message:   "后端对入口和出口共用同一个 GEO 脚本，入口与出口 GEO 覆写脚本内容不一致，已阻断",
						ScriptRef: firstGeoOverride.ScriptID + "," + ls.ScriptID,
					}
				}
				continue
			}
			lsCopy := ls
			firstGeoOverride = &lsCopy
		} else if ls.ScriptType != "media" {
			return nil, &ScriptLoadError{
				Code:      "script_geo_in_ordinary_selector_forbidden",
				Message:   "GEO 专用脚本严禁混入普通脚本检测项",
				ScriptRef: it.Identifier,
			}
		}
		if seenIDs[ls.ScriptID] {
			continue
		}
		seenIDs[ls.ScriptID] = true

		totalBytes += int64(ls.ContentBytes)
		if totalBytes > pol.MaxTotalScriptBytes {
			return nil, &ScriptLoadError{
				Code:      "script_total_size_exceeded",
				Message:   fmt.Sprintf("单任务脚本总载荷超出上限（%d KiB），已阻断", pol.MaxTotalScriptBytes/1024),
				ScriptRef: ls.ScriptID,
			}
		}
		loaded = append(loaded, ls)
	}

	// M15-R3: When both GEOIP_INBOUND and GEOIP_OUTBOUND are requested, configuring an override on
	// only one direction would silently hijack the other direction on upstream Miaospeed.
	if geoRequestedInbound && geoRequestedOutbound && len(geoOverrides) == 1 && firstGeoOverride != nil {
		return nil, &ScriptLoadError{
			Code:      "script_geo_override_conflict",
			Message:   "后端对入口和出口共用同一个 GEO 脚本，同时请求双方向但仅单侧配置了 GEO 覆写，已阻断",
			ScriptRef: firstGeoOverride.ScriptID,
		}
	}

	return loaded, nil
}

func validateScriptUTF8Payload(data []byte, ref string) *ScriptLoadError {
	if len(data) == 0 {
		return &ScriptLoadError{
			Code:      "script_content_empty",
			Message:   "gojajs 脚本内容为空，已阻断",
			ScriptRef: ref,
		}
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return &ScriptLoadError{
			Code:      "script_content_invalid_utf8",
			Message:   "gojajs 脚本包含非法 UTF-8 或空字节（二进制/加密文件不可直接作为明文 JS 载荷下发）",
			ScriptRef: ref,
		}
	}
	if strings.TrimSpace(string(data)) == "" {
		return &ScriptLoadError{
			Code:      "script_content_empty",
			Message:   "gojajs 脚本仅包含空白字符，已阻断",
			ScriptRef: ref,
		}
	}
	return nil
}

func hasDotDotSegment(normSlashPath string) bool {
	for _, seg := range strings.Split(normSlashPath, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func loadContainedScriptFile(rawPath, resourcesRoot string, maxBytes int64, ref string) ([]byte, *ScriptLoadError) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return nil, &ScriptLoadError{
			Code:      "script_source_missing",
			Message:   "gojajs 文件脚本路径为空",
			ScriptRef: ref,
		}
	}
	if looksLikeScriptURL(trimmed) {
		return nil, &ScriptLoadError{
			Code:      "script_url_forbidden",
			Message:   "禁止通过远程 URL 或 file:// 装载脚本",
			ScriptRef: ref,
		}
	}
	if strings.ContainsRune(trimmed, 0) {
		return nil, &ScriptLoadError{
			Code:      "script_path_escape",
			Message:   "脚本路径包含非法空字节，已拒绝",
			ScriptRef: ref,
		}
	}

	norm := strings.ReplaceAll(trimmed, "\\", "/")
	mappedFromContainer := false
	relNorm := norm

	if isAnyAbsolutePath(trimmed) {
		// Controlled mapping ONLY for legacy container prefix `/app/resources/...` -> local resources_root.
		if strings.HasPrefix(norm, containerResourcesPrefix) {
			mappedFromContainer = true
			relNorm = strings.TrimPrefix(norm, containerResourcesPrefix)
			if relNorm == "" || strings.HasPrefix(relNorm, "/") || isAnyAbsolutePath(relNorm) || hasDotDotSegment(relNorm) {
				return nil, &ScriptLoadError{
					Code:      "script_path_escape",
					Message:   "容器路径映射后存在越界或非法路径段，已拒绝",
					ScriptRef: ref,
				}
			}
		} else {
			return nil, &ScriptLoadError{
				Code:      "script_container_abs_unmapped",
				Message:   "拒绝访问未受控映射的绝对路径（仅允许 resources_root 相对路径或 /app/resources/... 映射）",
				ScriptRef: ref,
			}
		}
	} else {
		if hasDotDotSegment(relNorm) {
			return nil, &ScriptLoadError{
				Code:      "script_path_escape",
				Message:   "脚本相对路径包含上级目录跨越（..），已拒绝",
				ScriptRef: ref,
			}
		}
		cleanRel := filepath.Clean(filepath.FromSlash(relNorm))
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || isAnyAbsolutePath(cleanRel) {
			return nil, &ScriptLoadError{
				Code:      "script_path_escape",
				Message:   "脚本相对路径越出 resources_root 边界，已拒绝",
				ScriptRef: ref,
			}
		}
	}

	rootTrimmed := strings.TrimSpace(resourcesRoot)
	if rootTrimmed == "" {
		return nil, &ScriptLoadError{
			Code:      "script_resources_root_missing",
			Message:   "未配置本地只读 resources_root，无法装载本地文件脚本",
			ScriptRef: ref,
		}
	}
	if looksLikeScriptURL(rootTrimmed) {
		return nil, &ScriptLoadError{
			Code:      "script_resources_root_invalid",
			Message:   "resources_root 不可为远程 URL",
			ScriptRef: ref,
		}
	}

	rc := newResourceChecker(rootTrimmed, NewCollector())
	if !rc.valid {
		return nil, &ScriptLoadError{
			Code:      "script_resources_root_invalid",
			Message:   "指定的 resources_root 不存在或不是有效目录",
			ScriptRef: ref,
		}
	}

	st, resolvedPath := rc.resolveContainedRelative(relNorm)
	if st == ResourceMissing {
		if mappedFromContainer {
			// Support both resources_root=./resources (scripts/...) and resources_root=<repo> (resources/scripts/...).
			if altSt, altPath := rc.resolveContainedRelative("resources/" + relNorm); altSt != ResourceMissing {
				st, resolvedPath = altSt, altPath
			}
		} else if strings.HasPrefix(relNorm, "resources/") {
			sub := strings.TrimPrefix(relNorm, "resources/")
			if sub != "" && !strings.HasPrefix(sub, "/") && !hasDotDotSegment(sub) {
				if altSt, altPath := rc.resolveContainedRelative(sub); altSt != ResourceMissing {
					st, resolvedPath = altSt, altPath
				}
			}
		}
	}

	switch st {
	case ResourceExists:
		// Proceed to open and verify regular file, hardlink count, and bounded read.
	case ResourceMissing:
		return nil, &ScriptLoadError{
			Code:      "script_file_missing",
			Message:   "脚本文件在 resources_root 内缺失",
			ScriptRef: ref,
		}
	case ResourcePathEscape:
		return nil, &ScriptLoadError{
			Code:      "script_path_escape",
			Message:   "脚本路径越出 resources_root 边界，已拒绝",
			ScriptRef: ref,
		}
	case ResourceSymlinkEscape:
		return nil, &ScriptLoadError{
			Code:      "script_symlink_escape",
			Message:   "脚本路径包含指向 resources_root 之外的软链接逃逸，已拒绝",
			ScriptRef: ref,
		}
	case ResourceIsDirectory, ResourceNonRegularFile:
		return nil, &ScriptLoadError{
			Code:      "script_not_regular_file",
			Message:   "脚本路径指向目录或非常规文件，已拒绝",
			ScriptRef: ref,
		}
	default:
		return nil, &ScriptLoadError{
			Code:      "script_file_unreadable",
			Message:   "脚本文件未通过受控边界校验，已拒绝",
			ScriptRef: ref,
		}
	}

	f, err := os.Open(resolvedPath)
	if err != nil {
		return nil, &ScriptLoadError{
			Code:      "script_file_unreadable",
			Message:   "脚本文件不可读取，已拒绝",
			ScriptRef: ref,
		}
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, &ScriptLoadError{
			Code:      "script_file_unreadable",
			Message:   "无法读取脚本文件元数据，已拒绝",
			ScriptRef: ref,
		}
	}
	if !fi.Mode().IsRegular() {
		return nil, &ScriptLoadError{
			Code:      "script_not_regular_file",
			Message:   "脚本目标不是常规文件，已拒绝",
			ScriptRef: ref,
		}
	}
	if hardlinked, hErr := isHardlinkedFile(f, fi); hErr != nil || hardlinked {
		return nil, &ScriptLoadError{
			Code:      "script_hardlink_forbidden",
			Message:   "检测到多硬链接脚本文件（防目录外硬链接逃逸），已拒绝",
			ScriptRef: ref,
		}
	}
	if fi.Size() <= 0 {
		return nil, &ScriptLoadError{
			Code:      "script_content_empty",
			Message:   "gojajs 脚本文件为空，已阻断",
			ScriptRef: ref,
		}
	}
	if fi.Size() > maxBytes {
		return nil, &ScriptLoadError{
			Code:      "script_size_exceeded",
			Message:   fmt.Sprintf("单条脚本文件体积超出上限（%d KiB）", maxBytes/1024),
			ScriptRef: ref,
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, &ScriptLoadError{
			Code:      "script_file_unreadable",
			Message:   "读取受控脚本文件内容失败",
			ScriptRef: ref,
		}
	}
	if int64(len(data)) > maxBytes {
		return nil, &ScriptLoadError{
			Code:      "script_size_exceeded",
			Message:   fmt.Sprintf("单条脚本文件体积超出上限（%d KiB）", maxBytes/1024),
			ScriptRef: ref,
		}
	}
	if vErr := validateScriptUTF8Payload(data, ref); vErr != nil {
		return nil, vErr
	}
	return data, nil
}
