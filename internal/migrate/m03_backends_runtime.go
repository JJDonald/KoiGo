package migrate

import (
	"fmt"
	"regexp"
	"strings"
)

// BackendTransportKind classifies a configured backend's protocol shape.
type BackendTransportKind string

const (
	TransportForwardMiaospeed BackendTransportKind = "forward_miaospeed"
	TransportReverseMSRV1     BackendTransportKind = "reverse_msr_v1"
	TransportLegacyFullTClash BackendTransportKind = "legacy_fulltclash"
	TransportUnknown          BackendTransportKind = "unknown"
)

// AnalyzedBackend captures M03 validation results for a single backend without exposing secrets.
type AnalyzedBackend struct {
	Index               int
	Ref                 string
	Path                string
	Pos                 Pos
	ID                  string // in-memory only; never echoed
	ExactDuplicate      bool
	TransportKind       BackendTransportKind
	APIVersion          int // 1 or 2 when supported; -1 when invalid/unknown
	PathDefaulted       bool
	InvokerStatus       string // explicit | derived_default | derived_admin | undetermined
	Hidden              bool
	Disabled            bool
	Blocked             bool
	UploadCapable       bool
	HasFixedDownloadURL bool
	UsesDynamicAll      bool
	DNSCount            int
	CACert              StringField
	ClientCert          StringField
	ClientKey           StringField
	Option              RuntimeConfig
}

// RuleBackendMapping captures M03 backend resolution for a rule while preserving order and boundaries.
type RuleBackendMapping struct {
	RuleIndex       int
	SelectionStatus string // resolved | needs_selection | blocked | disabled
	BackendIndices  []int
	BackendRefs     []string
	MissingCount    int
}

type m03Result struct {
	Backends           []AnalyzedBackend
	ExactBackendIndex  map[string][]int
	DispatchCategory   string // sequential | pipeline | ungated
	RuleMappings       []RuleBackendMapping
	GlobalSpeedFileCnt int
	GlobalUsesDynAll   bool
	GlobalDNSCount     int
}

func isDynamicAll(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), "DYNAMIC:ALL")
}

func countNonDynamicSpeedFiles(sf StringListField) (candidates int, hasDynamicAll bool) {
	if !sf.Present || sf.Null {
		return 0, false
	}
	for _, item := range sf.Items {
		if item.Null {
			continue
		}
		v := strings.TrimSpace(item.Value)
		if v == "" {
			continue
		}
		if isDynamicAll(v) {
			hasDynamicAll = true
			continue
		}
		candidates++
	}
	return candidates, hasDynamicAll
}

func countNonEmptyStrings(sl StringListField) int {
	if !sl.Present || sl.Null {
		return 0
	}
	n := 0
	for _, item := range sl.Items {
		if !item.Null && strings.TrimSpace(item.Value) != "" {
			n++
		}
	}
	return n
}

func analyzeM03(doc *KoipyDoc, m02 *m02Result, counts *Counts, col *Collector) *m03Result {
	res := &m03Result{
		ExactBackendIndex: make(map[string][]int),
		DispatchCategory:  "ungated",
	}

	// 1. Global runtime validation (defaults, limits, DNS, STUN, sampling, retry, timeout, filters, upload).
	globalCandidates, globalSFHasDyn := countNonDynamicSpeedFiles(doc.Runtime.SpeedFiles)
	globalDynAll := globalSFHasDyn || (doc.Runtime.DownloadURL.Present && !doc.Runtime.DownloadURL.Null && isDynamicAll(doc.Runtime.DownloadURL.Value))
	res.GlobalSpeedFileCnt = globalCandidates
	res.GlobalUsesDynAll = globalDynAll
	res.GlobalDNSCount = countNonEmptyStrings(doc.Runtime.DNSServers)

	if doc.Runtime.Present && !doc.Runtime.Null {
		checkRuntimeScope(doc.Runtime, "runtime", "", col)
		if globalDynAll && globalCandidates == 0 {
			col.AddAt("download_dynamic_all_no_candidates", SeverityBlocker, "runtime", "runtime.speedFiles",
				doc.Runtime.Pos.Line, doc.Runtime.Pos.Column,
				"全局配置使用了 DYNAMIC:ALL 下载目标，但缺少可用的候选下载源")
		}
		if globalCandidates > 0 {
			col.AddAt("download_speed_files_configured", SeverityInfo, "runtime", "runtime.speedFiles",
				doc.Runtime.SpeedFiles.Pos.Line, doc.Runtime.SpeedFiles.Pos.Column,
				fmt.Sprintf("全局配置了 %d 个下载候选源（URL 地址已脱敏）", globalCandidates))
		}
	}

	// Check network-level SOCKS5 proxy notice.
	if doc.Network.SOCKS5Proxy.Present && !doc.Network.SOCKS5Proxy.Null && strings.TrimSpace(doc.Network.SOCKS5Proxy.Value) != "" {
		col.AddAt("network_socks5_proxy_reserved", SeverityWarning, "config", "network.socks5Proxy",
			doc.Network.SOCKS5Proxy.Pos.Line, doc.Network.SOCKS5Proxy.Pos.Column,
			"network.socks5Proxy 在原文档中标为预留且 KoiGo 正向客户端暂不支持 SOCKS5 代理")
	}

	// 2. Dispatch mode & health policy under slaveConfig.
	if doc.SlaveConfig.Present && !doc.SlaveConfig.Null {
		if doc.SlaveConfig.DispatchMode.Present && !doc.SlaveConfig.DispatchMode.Null && doc.SlaveConfig.DispatchMode.Valid {
			dm := strings.ToLower(strings.TrimSpace(doc.SlaveConfig.DispatchMode.Value))
			switch dm {
			case "sequential":
				res.DispatchCategory = "sequential"
				col.AddAt("dispatch_mode_sequential_v02_gap", SeverityWarning, "backend", "slaveConfig.dispatchMode",
					doc.SlaveConfig.DispatchMode.Pos.Line, doc.SlaveConfig.DispatchMode.Pos.Column,
					"检测到 sequential 串行门控多后端调度；v0.2 仅提供并发队列限制，sequential 门控编排属后续版本能力")
			case "pipeline":
				res.DispatchCategory = "pipeline"
				col.AddAt("dispatch_mode_pipeline_v02_gap", SeverityWarning, "backend", "slaveConfig.dispatchMode",
					doc.SlaveConfig.DispatchMode.Pos.Line, doc.SlaveConfig.DispatchMode.Pos.Column,
					"检测到 pipeline 流水线门控多后端调度；v0.2 暂不支持等待前序首节点完成的门控机制")
			case "", "concurrent", "parallel", "none", "ungated":
				res.DispatchCategory = "ungated"
				col.AddAt("dispatch_mode_ungated", SeverityInfo, "backend", "slaveConfig.dispatchMode",
					doc.SlaveConfig.DispatchMode.Pos.Line, doc.SlaveConfig.DispatchMode.Pos.Column,
					"检测到无门控多后端调度模式（各后端独立排队执行，不相互门控阻塞）")
			default:
				res.DispatchCategory = "ungated"
				col.AddAt("dispatch_mode_unrecognized_ungated", SeverityWarning, "backend", "slaveConfig.dispatchMode",
					doc.SlaveConfig.DispatchMode.Pos.Line, doc.SlaveConfig.DispatchMode.Pos.Column,
					"多后端调度模式非 sequential/pipeline，按无门控语义解释，迁移时请人工核对")
			}
		}
		if doc.SlaveConfig.HealthPresent {
			if doc.SlaveConfig.NumSamples.Present && !doc.SlaveConfig.NumSamples.Null && doc.SlaveConfig.NumSamples.Valid && doc.SlaveConfig.NumSamples.Value <= 0 {
				col.AddAt("backend_health_num_samples_invalid", SeverityWarning, "backend", "slaveConfig.health.numSamples",
					doc.SlaveConfig.NumSamples.Pos.Line, doc.SlaveConfig.NumSamples.Pos.Column,
					"健康检查采样次数 numSamples 非正数，需核对健康策略")
			}
			col.AddAt("backend_health_policy_needs_transform", SeverityInfo, "backend", "slaveConfig.health",
				doc.SlaveConfig.Pos.Line, doc.SlaveConfig.Pos.Column,
				"后端健康与展示策略（numSamples/showStatusStyle/autoHideOnFailure/showID）需映射到 KoiGo 健康检查策略（默认关闭、受限握手、不主动探测反向后端）")
		}
	}

	// 3. Analyze every backend independently (usable & blocked backends both counted and checked).
	defaultInvokerAvail := doc.SlaveConfig.DefaultInvoker.Present && !doc.SlaveConfig.DefaultInvoker.Null &&
		strings.TrimSpace(doc.SlaveConfig.DefaultInvoker.Value) != ""
	canDeriveFromAdmin := m02 != nil && m02.CanDeriveInvoker

	res.Backends = make([]AnalyzedBackend, len(doc.SlaveConfig.Slaves))
	for i, s := range doc.SlaveConfig.Slaves {
		ref := fmt.Sprintf("backend#%d", i)
		ab := AnalyzedBackend{
			Index:      i,
			Ref:        ref,
			Path:       s.Path,
			Pos:        s.Pos,
			APIVersion: 1,
			CACert:     s.CACert,
			ClientCert: s.ClientCert,
			ClientKey:  s.ClientKey,
			Option:     s.Option,
		}

		// Exact ID check (preserving raw boundaries, no comma splitting).
		if !s.ID.Present || s.ID.Null || !s.ID.Valid || s.ID.Value == "" {
			ab.Blocked = true
			col.AddRef("backend_id_empty", SeverityBlocker, "backend", s.Path+".id", ref, s.Pos.Line, s.Pos.Column,
				"后端缺少有效的非空 ID")
		} else {
			ab.ID = s.ID.Value
			res.ExactBackendIndex[ab.ID] = append(res.ExactBackendIndex[ab.ID], i)
		}

		// Hidden vs Disabled modeled separately.
		if s.Hidden.Present && !s.Hidden.Null && s.Hidden.Valid && s.Hidden.Value {
			ab.Hidden = true
			counts.BackendsHidden++
			col.AddRef("backend_static_hidden", SeverityInfo, "backend", s.Path+".hidden", ref, s.Hidden.Pos.Line, s.Hidden.Pos.Column,
				"后端配置为静态隐藏（hidden: true）；隐藏独立于禁用与健康故障状态")
		}
		enableFalse := s.Enable.Present && !s.Enable.Null && s.Enable.Valid && !s.Enable.Value
		disabledTrue := s.Disabled.Present && !s.Disabled.Null && s.Disabled.Valid && s.Disabled.Value
		if s.Enable.Present && !s.Enable.Null && s.Enable.Valid && s.Disabled.Present && !s.Disabled.Null && s.Disabled.Valid && s.Enable.Value == s.Disabled.Value {
			col.AddRef("alias_conflict", SeverityWarning, "backend", s.Path+".disabled", ref, s.Disabled.Pos.Line, s.Disabled.Pos.Column,
				"后端同时设置了冲突的 enable 与 disabled 开关，按保守禁用解释，需人工核对")
			ab.Disabled = true
		} else if enableFalse || disabledTrue {
			ab.Disabled = true
		}
		if ab.Disabled {
			counts.BackendsDisabled++
			col.AddRef("backend_disabled", SeverityInfo, "backend", s.Path, ref, s.Pos.Line, s.Pos.Column,
				"后端已被显式禁用，迁移后不会参与默认调度")
		}

		// Transport / protocol shape classification.
		tRaw := ""
		if s.Type.Present && !s.Type.Null && s.Type.Valid {
			tRaw = strings.ToLower(strings.TrimSpace(s.Type.Value))
		}
		switch tRaw {
		case "", "miaospeed", "forward", "ws", "wss":
			ab.TransportKind = TransportForwardMiaospeed
		case "reverse", "msr-v1", "msr", "reverse_ws", "reverse-ws":
			ab.TransportKind = TransportReverseMSRV1
			ab.Blocked = true
			col.AddRef("backend_reverse_unsupported", SeverityBlocker, "backend", s.Path+".type", ref, s.Type.Pos.Line, s.Type.Pos.Column,
				"检测到反向协议后端（msr-v1/reverse）；v0.2 仅支持正向 Miaospeed API v1/v2，已保留分类并阻止错误启用")
		case "fulltclash", "clash":
			ab.TransportKind = TransportLegacyFullTClash
			ab.Blocked = true
			col.AddRef("backend_legacy_type_unsupported", SeverityBlocker, "backend", s.Path+".type", ref, s.Type.Pos.Line, s.Type.Pos.Column,
				"检测到历史 fulltclash 后端形态；已保留分类且不自动转换，阻止直接启用")
		default:
			ab.TransportKind = TransportUnknown
			ab.Blocked = true
			col.AddRef("backend_type_unknown", SeverityBlocker, "backend", s.Path+".type", ref, s.Type.Pos.Line, s.Type.Pos.Column,
				"检测到未识别的后端形态，无法安全映射为正向 Miaospeed 后端")
		}

		// API version check (only forward API v1 / v2 supported).
		if s.APIVersionRaw.Present && !s.APIVersionRaw.Null {
			ab.APIVersion = -1
			ab.Blocked = true
			col.AddRef("backend_api_version_unsupported", SeverityBlocker, "backend", s.Path+".apiVersion", ref,
				s.APIVersionRaw.Pos.Line, s.APIVersionRaw.Pos.Column,
				"后端 apiVersion 非有效整数，仅支持正向 Miaospeed API v1/v2")
		} else if !s.APIVersion.Present || s.APIVersion.Null {
			ab.APIVersion = 1
			col.AddRef("backend_api_version_defaulted", SeverityInfo, "backend", s.Path+".apiVersion", ref, s.Pos.Line, s.Pos.Column,
				"后端未显式指定 apiVersion，预检暂按 API v1 评估，建议显式声明（1 或 2）")
		} else if !s.APIVersion.Valid {
			ab.APIVersion = -1
			ab.Blocked = true
		} else {
			switch s.APIVersion.Value {
			case 1, 2:
				ab.APIVersion = int(s.APIVersion.Value)
			case 0:
				ab.APIVersion = 0
				ab.Blocked = true
				col.AddRef("backend_api_v0_requires_opt_in", SeverityBlocker, "backend", s.Path+".apiVersion", ref,
					s.APIVersion.Pos.Line, s.APIVersion.Pos.Column,
					"后端配置为旧版 API v0；服务模式仅支持正向 API v1/v2，阻止默认启用")
			case 3:
				ab.APIVersion = 3
				ab.Blocked = true
				col.AddRef("backend_api_v3_unsupported", SeverityBlocker, "backend", s.Path+".apiVersion", ref,
					s.APIVersion.Pos.Line, s.APIVersion.Pos.Column,
					"后端配置为 API v3（上行测速）；当前阶段未启用上行协议，阻止直接启用")
			default:
				ab.APIVersion = -1
				ab.Blocked = true
				col.AddRef("backend_api_version_unsupported", SeverityBlocker, "backend", s.Path+".apiVersion", ref,
					s.APIVersion.Pos.Line, s.APIVersion.Pos.Column,
					"后端 apiVersion 超出已验证范围（仅支持正向 API v1/v2），阻止启用")
			}
		}

		// Address presence check for forward backends.
		addrVal := ""
		if s.Address.Present && !s.Address.Null && s.Address.Valid {
			addrVal = strings.TrimSpace(s.Address.Value)
		}
		hostVal := ""
		if s.Host.Present && !s.Host.Null && s.Host.Valid {
			hostVal = strings.TrimSpace(s.Host.Value)
		}
		if ab.TransportKind == TransportForwardMiaospeed && addrVal == "" && hostVal == "" {
			ab.Blocked = true
			col.AddRef("backend_address_missing", SeverityBlocker, "backend", s.Path+".address", ref, s.Pos.Line, s.Pos.Column,
				"正向后端缺少连接地址（address 或 host）")
		}

		// Path defaults to "/" when omitted/null/empty.
		if !s.PathField.Present || s.PathField.Null || strings.TrimSpace(s.PathField.Value) == "" {
			ab.PathDefaulted = true
			col.AddRef("backend_path_defaulted", SeverityInfo, "backend", s.Path+".path", ref, s.Pos.Line, s.Pos.Column,
				"后端未指定 path，按兼容规则默认使用 /")
		} else if !strings.HasPrefix(strings.TrimSpace(s.PathField.Value), "/") {
			col.AddRef("backend_path_relative", SeverityWarning, "backend", s.Path+".path", ref,
				s.PathField.Pos.Line, s.PathField.Pos.Column,
				"后端 path 未以 / 开头，迁移时需确认实际 WebSocket 路径")
		}

		// Invoker: preserve explicit invoker; if absent, only judge whether derivable (NEVER output identity).
		if s.Invoker.Present && !s.Invoker.Null && s.Invoker.Valid && strings.TrimSpace(s.Invoker.Value) != "" {
			ab.InvokerStatus = "explicit"
		} else if defaultInvokerAvail {
			ab.InvokerStatus = "derived_default"
			col.AddRef("backend_invoker_derived_from_default", SeverityInfo, "backend", s.Path+".invoker", ref, s.Pos.Line, s.Pos.Column,
				"后端未显式填写 invoker，可从 slaveConfig 默认 invoker 继承（身份值已脱敏）")
		} else if canDeriveFromAdmin {
			ab.InvokerStatus = "derived_admin"
			col.AddRef("backend_invoker_derived_from_admin", SeverityInfo, "backend", s.Path+".invoker", ref, s.Pos.Line, s.Pos.Column,
				"后端未显式填写 invoker，可从旧配置管理员身份派生；迁移时建议显式指定（实际身份已脱敏）")
		} else {
			ab.InvokerStatus = "undetermined"
			col.AddRef("backend_invoker_undetermined", SeverityWarning, "backend", s.Path+".invoker", ref, s.Pos.Line, s.Pos.Column,
				"后端未填写 invoker 且无可用默认 invoker 或管理员身份可派生，迁移前需显式配置")
		}

		// Token empty blocks this backend; buildtoken CANNOT substitute for token.
		hasToken := s.Token.Present && !s.Token.Null && s.Token.Valid && strings.TrimSpace(s.Token.Value) != ""
		hasBuildToken := s.BuildToken.Present && !s.BuildToken.Null && s.BuildToken.Valid && strings.TrimSpace(s.BuildToken.Value) != ""
		if !hasToken {
			ab.Blocked = true
			tokPos := s.Pos
			if s.Token.Present {
				tokPos = s.Token.Pos
			}
			col.AddRef("backend_token_empty", SeverityBlocker, "backend", s.Path+".token", ref, tokPos.Line, tokPos.Column,
				"后端缺少令牌（token 为空或未配置），已阻断该后端")
			if hasBuildToken {
				col.AddRef("backend_buildtoken_cannot_replace_token", SeverityWarning, "backend", s.Path+".buildtoken", ref,
					s.BuildToken.Pos.Line, s.BuildToken.Pos.Column,
					"检测到 buildtoken 但主令牌 token 为空；buildtoken 不可替代通信令牌，该后端仍处于阻断状态")
			}
		} else if hasBuildToken {
			col.AddRef("backend_buildtoken_present", SeverityInfo, "backend", s.Path+".buildtoken", ref,
				s.BuildToken.Pos.Line, s.BuildToken.Pos.Column,
				"后端配置了 buildtoken 引用；迁移时须改为私有环境变量注入（令牌值已脱敏）")
		}

		// Separate transport security reports: plaintext, skip verify, CA, mTLS, proxy (never auto-relaxed).
		lowerAddr := strings.ToLower(addrVal)
		isWSSScheme := strings.HasPrefix(lowerAddr, "wss://") || strings.HasPrefix(lowerAddr, "https://")
		isWSScheme := strings.HasPrefix(lowerAddr, "ws://") || strings.HasPrefix(lowerAddr, "http://")
		if ab.TransportKind == TransportForwardMiaospeed {
			if isWSScheme && s.TLS.Present && !s.TLS.Null && s.TLS.Valid && s.TLS.Value {
				col.AddRef("backend_tls_scheme_conflict", SeverityWarning, "backend", s.Path+".tls", ref,
					s.TLS.Pos.Line, s.TLS.Pos.Column,
					"后端地址为明文协议头但 tls 为 true，存在冲突，需确认实际传输加密策略")
			} else if isWSScheme || (s.TLS.Present && !s.TLS.Null && s.TLS.Valid && !s.TLS.Value && !isWSSScheme) {
				col.AddRef("backend_transport_plaintext", SeverityWarning, "backend", s.Path+".tls", ref,
					s.Pos.Line, s.Pos.Column,
					"后端使用明文传输（未启用 TLS）；迁移时不会自动放宽安全策略，请确认链路隔离边界")
			}
		}
		if s.SkipCertVerify.Present && !s.SkipCertVerify.Null && s.SkipCertVerify.Valid && s.SkipCertVerify.Value {
			col.AddRef("backend_tls_skip_verify", SeverityWarning, "backend", s.Path+".skipCertVerify", ref,
				s.SkipCertVerify.Pos.Line, s.SkipCertVerify.Pos.Column,
				"后端配置了跳过 TLS 证书校验；KoiGo 默认严格校验证书，不会自动全局放宽")
		}
		hasCA := s.CACert.Present && !s.CACert.Null && s.CACert.Valid && strings.TrimSpace(s.CACert.Value) != ""
		if hasCA {
			col.AddRef("backend_tls_ca_configured", SeverityInfo, "backend", s.Path+".ca", ref,
				s.CACert.Pos.Line, s.CACert.Pos.Column,
				"后端配置了自定义额外 CA 证书路径，需随资源边界核验")
		}
		hasClientCert := s.ClientCert.Present && !s.ClientCert.Null && s.ClientCert.Valid && strings.TrimSpace(s.ClientCert.Value) != ""
		hasClientKey := s.ClientKey.Present && !s.ClientKey.Null && s.ClientKey.Valid && strings.TrimSpace(s.ClientKey.Value) != ""
		if hasClientCert != hasClientKey {
			ab.Blocked = true
			col.AddRef("backend_mtls_incomplete", SeverityBlocker, "backend", s.Path+".clientCert", ref,
				s.Pos.Line, s.Pos.Column,
				"后端 mTLS 客户端证书与私钥未成对配置，已阻断该后端")
		} else if hasClientCert && hasClientKey {
			col.AddRef("backend_tls_mtls_configured", SeverityInfo, "backend", s.Path+".clientCert", ref,
				s.ClientCert.Pos.Line, s.ClientCert.Pos.Column,
				"后端配置了 mTLS 客户端证书与私钥，需随资源边界核验")
		}

		// Proxy policy (HTTP vs SOCKS5 reported separately, never leaking credentials/host).
		hasSOCKS5 := s.SOCKS5Proxy.Present && !s.SOCKS5Proxy.Null && s.SOCKS5Proxy.Valid && strings.TrimSpace(s.SOCKS5Proxy.Value) != ""
		proxyVal := ""
		if s.Proxy.Present && !s.Proxy.Null && s.Proxy.Valid {
			proxyVal = strings.TrimSpace(s.Proxy.Value)
		}
		lowerProxy := strings.ToLower(proxyVal)
		if strings.HasPrefix(lowerProxy, "socks5://") || strings.HasPrefix(lowerProxy, "socks5h://") || strings.HasPrefix(lowerProxy, "socks://") {
			hasSOCKS5 = true
		}
		if hasSOCKS5 {
			ab.Blocked = true
			pPos := s.Pos
			pPath := s.Path + ".socks5Proxy"
			if s.SOCKS5Proxy.Present {
				pPos = s.SOCKS5Proxy.Pos
			} else if s.Proxy.Present {
				pPos = s.Proxy.Pos
				pPath = s.Path + ".proxy"
			}
			col.AddRef("backend_socks5_proxy_unsupported", SeverityBlocker, "backend", pPath, ref, pPos.Line, pPos.Column,
				"后端配置了 SOCKS5 代理；当前正向客户端仅支持 HTTP 代理，已阻断该后端（地址已脱敏）")
		}
		hasHTTPProxy := (s.HTTPProxy.Present && !s.HTTPProxy.Null && s.HTTPProxy.Valid && strings.TrimSpace(s.HTTPProxy.Value) != "") ||
			(proxyVal != "" && !hasSOCKS5)
		if hasHTTPProxy {
			col.AddRef("backend_http_proxy_configured", SeverityInfo, "backend", s.Path+".httpProxy", ref, s.Pos.Line, s.Pos.Column,
				"后端配置了独立 HTTP 代理策略（代理地址与凭据已脱敏）")
		}

		// Upload capability != upload enabled.
		if s.UploadCapable.Present && !s.UploadCapable.Null && s.UploadCapable.Valid && s.UploadCapable.Value {
			ab.UploadCapable = true
			col.AddRef("backend_upload_capability_not_enabled", SeverityWarning, "backend", s.Path+".upload", ref,
				s.UploadCapable.Pos.Line, s.UploadCapable.Pos.Column,
				"检测到后端声明上传能力，但检测上传能力不等于启用上传；当前 API v3 处于关闭状态")
		}

		// Backend per-slave option runtime & download target checks.
		if s.Option.Present && !s.Option.Null {
			checkRuntimeScope(s.Option, s.Path+".option", ref, col)
		}
		ab.DNSCount = countNonEmptyStrings(s.Option.DNSServers)

		optCand, optSFHasDyn := countNonDynamicSpeedFiles(s.Option.SpeedFiles)
		dlVal := ""
		if s.Option.DownloadURL.Present && !s.Option.DownloadURL.Null && s.Option.DownloadURL.Valid {
			dlVal = strings.TrimSpace(s.Option.DownloadURL.Value)
		}
		if dlVal != "" && !isDynamicAll(dlVal) {
			ab.HasFixedDownloadURL = true
			col.AddRef("download_target_backend_fixed", SeverityInfo, "runtime", s.Path+".option.downloadURL", ref,
				s.Option.DownloadURL.Pos.Line, s.Option.DownloadURL.Pos.Column,
				"后端配置了固定下载目标 URL，不会被全局或规则 speedFiles 覆盖（地址已脱敏）")
			if globalCandidates > 0 || optCand > 0 {
				col.AddRef("download_backend_fixed_not_overridden_by_speedfiles", SeverityInfo, "runtime", s.Path+".option.downloadURL", ref,
					s.Option.DownloadURL.Pos.Line, s.Option.DownloadURL.Pos.Column,
					"同时存在后端固定下载 URL 与 speedFiles；按兼容规则固定下载 URL 生效且不被 speedFiles 覆盖")
			}
		} else if isDynamicAll(dlVal) || optSFHasDyn {
			ab.UsesDynamicAll = true
			availCand := optCand
			if availCand == 0 {
				availCand = globalCandidates
			}
			if availCand == 0 {
				ab.Blocked = true
				col.AddRef("download_dynamic_all_no_candidates", SeverityBlocker, "runtime", s.Path+".option.downloadURL", ref,
					s.Pos.Line, s.Pos.Column,
					"后端下载目标为 DYNAMIC:ALL，但缺少可用的候选下载源")
			}
			if ab.APIVersion == 2 {
				ab.Blocked = true
				col.AddRef("download_dynamic_all_disallowed_api_v2", SeverityBlocker, "runtime", s.Path+".option.downloadURL", ref,
					s.Pos.Line, s.Pos.Column,
					"后端使用 API v2，协议不允许 DYNAMIC:ALL 下载目标，已阻断")
			}
		} else if globalDynAll && ab.APIVersion == 2 && !ab.HasFixedDownloadURL {
			ab.UsesDynamicAll = true
			ab.Blocked = true
			col.AddRef("download_dynamic_all_disallowed_api_v2", SeverityBlocker, "runtime", s.Path+".option.downloadURL", ref,
				s.Pos.Line, s.Pos.Column,
				"全局下载目标为 DYNAMIC:ALL 且该 API v2 后端未配置固定下载 URL；API v2 不允许 DYNAMIC:ALL，已阻断")
		}

		res.Backends[i] = ab
	}

	// Mark exact duplicate backend IDs as blocked (both originals & duplicates).
	for _, indices := range res.ExactBackendIndex {
		if len(indices) <= 1 {
			continue
		}
		for _, idx := range indices {
			res.Backends[idx].ExactDuplicate = true
			res.Backends[idx].Blocked = true
		}
		for _, idx := range indices[1:] {
			b := res.Backends[idx]
			col.AddRef("backend_id_duplicate", SeverityBlocker, "backend", b.Path+".id", b.Ref, b.Pos.Line, b.Pos.Column,
				"存在完全相同的重复后端 ID，已阻断且不静默覆盖")
		}
	}

	// Compute usable vs blocked counts cleanly; both coexist in total Backends count.
	counts.Backends = len(res.Backends)
	counts.BackendsSupported = 0
	counts.BackendsBlocked = 0
	for _, b := range res.Backends {
		if b.Blocked {
			counts.BackendsBlocked++
		} else if !b.Disabled {
			counts.BackendsSupported++
		}
	}

	// 4. Check rule runtime options, rule->backend mappings (preserving order & exact ID boundaries),
	// and rule-level DYNAMIC:ALL vs API v2 interaction.
	res.RuleMappings = make([]RuleBackendMapping, len(doc.Rules))
	for i, r := range doc.Rules {
		ref := fmt.Sprintf("rule#%d", i)
		if r.Runtime.Present && !r.Runtime.Null {
			checkRuntimeScope(r.Runtime, r.Path+".runtime", ref, col)
		}

		mapping := RuleBackendMapping{
			RuleIndex:       i,
			SelectionStatus: "needs_selection",
			BackendIndices:  []int{},
			BackendRefs:     []string{},
		}

		if !r.SlaveID.Present || r.SlaveID.Null || len(r.SlaveID.Items) == 0 {
			col.AddRef("rule_backend_unspecified_needs_selection", SeverityInfo, "backend", r.Path+".slaveid", ref, r.Pos.Line, r.Pos.Column,
				"规则未指定 slaveid，标记为 needs_selection；运行时需显式选择后端，不自动指向首台或全部")
		} else {
			seenIdx := make(map[int]bool)
			blockedAny := false
			disabledCount := 0
			resolvedCount := 0
			for j, item := range r.SlaveID.Items {
				itemPath := r.Path + ".slaveid"
				if !r.SlaveID.WasScalar {
					itemPath = fmt.Sprintf("%s.slaveid[%d]", r.Path, j)
				}
				if item.Null || item.Value == "" {
					mapping.MissingCount++
					col.AddRef("rule_backend_id_empty", SeverityWarning, "backend", itemPath, ref, item.Pos.Line, item.Pos.Column,
						"规则指定的后端 ID 为空，标记为 needs_selection")
					continue
				}
				matches := res.ExactBackendIndex[item.Value]
				if len(matches) == 0 {
					mapping.MissingCount++
					col.AddRef("rule_backend_not_found_needs_selection", SeverityWarning, "backend", itemPath, ref, item.Pos.Line, item.Pos.Column,
						"规则指定的后端 ID 在 slaveConfig.slaves 中不存在，标记为 needs_selection；不得自动指向首台或全部后端")
					continue
				}
				bIdx := matches[0]
				if seenIdx[bIdx] {
					col.AddRef("rule_backend_duplicate_id", SeverityWarning, "backend", itemPath, ref, item.Pos.Line, item.Pos.Column,
						"规则 slaveid 列表中重复出现同一后端 ID，已按首次出现顺序去重")
					continue
				}
				seenIdx[bIdx] = true
				b := res.Backends[bIdx]
				mapping.BackendIndices = append(mapping.BackendIndices, bIdx)
				mapping.BackendRefs = append(mapping.BackendRefs, b.Ref)
				resolvedCount++
				if b.Blocked || len(matches) > 1 {
					blockedAny = true
					col.AddRef("rule_backend_blocked", SeverityBlocker, "backend", itemPath, ref, item.Pos.Line, item.Pos.Column,
						"规则绑定的后端存在阻断项或重复 ID，无法安全执行该映射")
				} else if b.Disabled {
					disabledCount++
					col.AddRef("rule_backend_disabled", SeverityWarning, "backend", itemPath, ref, item.Pos.Line, item.Pos.Column,
						"规则绑定的后端处于禁用状态")
				}
			}

			switch {
			case mapping.MissingCount > 0 || resolvedCount == 0:
				mapping.SelectionStatus = "needs_selection"
			case blockedAny:
				mapping.SelectionStatus = "blocked"
			case disabledCount == resolvedCount:
				mapping.SelectionStatus = "disabled"
			default:
				mapping.SelectionStatus = "resolved"
			}
		}

		// Rule-level download target rules (DYNAMIC:ALL & fixed backend non-override).
		ruleCand, ruleSFHasDyn := countNonDynamicSpeedFiles(r.Runtime.SpeedFiles)
		ruleDynAll := ruleSFHasDyn || (r.Runtime.DownloadURL.Present && !r.Runtime.DownloadURL.Null && isDynamicAll(r.Runtime.DownloadURL.Value))
		if ruleDynAll {
			availCand := ruleCand
			if availCand == 0 {
				availCand = globalCandidates
			}
			if availCand == 0 {
				col.AddRef("download_dynamic_all_no_candidates", SeverityBlocker, "runtime", r.Path+".runtime.speedFiles", ref,
					r.Runtime.Pos.Line, r.Runtime.Pos.Column,
					"规则配置了 DYNAMIC:ALL 下载目标，但缺少可用的候选下载源")
			}
			for _, bIdx := range mapping.BackendIndices {
				b := res.Backends[bIdx]
				if b.HasFixedDownloadURL {
					col.AddRef("download_backend_fixed_not_overridden_by_speedfiles", SeverityInfo, "runtime", r.Path+".runtime.speedFiles", ref,
						r.Runtime.Pos.Line, r.Runtime.Pos.Column,
						"规则指定了下载目标，但所绑定后端配置了固定下载 URL，固定 URL 不会被 speedFiles 覆盖")
				} else if b.APIVersion == 2 {
					col.AddRef("download_dynamic_all_disallowed_api_v2", SeverityBlocker, "runtime", r.Path+".runtime.speedFiles", ref,
						r.Runtime.Pos.Line, r.Runtime.Pos.Column,
						"规则配置了 DYNAMIC:ALL 且绑定了 API v2 后端，协议不允许此组合，已阻断")
				}
			}
		} else if ruleCand > 0 {
			for _, bIdx := range mapping.BackendIndices {
				if res.Backends[bIdx].HasFixedDownloadURL {
					col.AddRef("download_backend_fixed_not_overridden_by_speedfiles", SeverityInfo, "runtime", r.Path+".runtime.speedFiles", ref,
						r.Runtime.SpeedFiles.Pos.Line, r.Runtime.SpeedFiles.Pos.Column,
						"规则配置了 speedFiles，但目标后端已配置固定下载 URL；固定下载 URL 不被 speedFiles 覆盖")
				}
			}
		}

		res.RuleMappings[i] = mapping
	}

	return res
}

const (
	defaultUserMaxDuration  int64 = 10
	defaultAdminMaxDuration int64 = 15
	protocolMaxDuration     int64 = 60
	defaultUserMaxThreads   int64 = 2
	defaultAdminMaxThreads  int64 = 4
	protocolMaxTaskTimeout  int64 = 10000
)

func checkRuntimeScope(rt RuntimeConfig, scopePath, ref string, col *Collector) {
	// 1. Duration default vs user limit vs admin limit.
	userMaxDur := defaultUserMaxDuration
	adminMaxDur := defaultAdminMaxDuration
	if rt.UserMaxDuration.Present && !rt.UserMaxDuration.Null && rt.UserMaxDuration.Valid {
		if rt.UserMaxDuration.Value <= 0 {
			col.AddRef("runtime_limit_non_positive", SeverityWarning, "runtime", scopePath+".userMaxDuration", ref,
				rt.UserMaxDuration.Pos.Line, rt.UserMaxDuration.Pos.Column,
				"普通用户时长上限非正数，需人工核对")
		} else {
			userMaxDur = rt.UserMaxDuration.Value
		}
	}
	if rt.AdminMaxDuration.Present && !rt.AdminMaxDuration.Null && rt.AdminMaxDuration.Valid {
		if rt.AdminMaxDuration.Value <= 0 {
			col.AddRef("runtime_limit_non_positive", SeverityWarning, "runtime", scopePath+".adminMaxDuration", ref,
				rt.AdminMaxDuration.Pos.Line, rt.AdminMaxDuration.Pos.Column,
				"管理员时长上限非正数，需人工核对")
		} else {
			adminMaxDur = rt.AdminMaxDuration.Value
		}
	}
	if rt.UserMaxDuration.Present && rt.AdminMaxDuration.Present &&
		!rt.UserMaxDuration.Null && !rt.AdminMaxDuration.Null &&
		rt.UserMaxDuration.Valid && rt.AdminMaxDuration.Valid &&
		rt.AdminMaxDuration.Value < rt.UserMaxDuration.Value {
		col.AddRef("runtime_limit_inverted", SeverityBlocker, "runtime", scopePath+".adminMaxDuration", ref,
			rt.AdminMaxDuration.Pos.Line, rt.AdminMaxDuration.Pos.Column,
			"管理员时长上限低于普通用户时长上限，上限层级倒挂")
	}
	if rt.Duration.Present && !rt.Duration.Null && rt.Duration.Valid {
		d := rt.Duration.Value
		if d <= 0 {
			col.AddRef("runtime_duration_non_positive", SeverityWarning, "runtime", scopePath+".duration", ref,
				rt.Duration.Pos.Line, rt.Duration.Pos.Column,
				"默认下载时长为 0 或负数，迁移时需确认是否回落至默认时长")
		} else {
			if d > protocolMaxDuration {
				col.AddRef("runtime_duration_exceeds_max", SeverityWarning, "runtime", scopePath+".duration", ref,
					rt.Duration.Pos.Line, rt.Duration.Pos.Column,
					"默认下载时长超过常见指令上限（60s），可能被后端拒绝或截断")
			}
			if d > adminMaxDur {
				col.AddRef("runtime_duration_exceeds_admin_limit", SeverityWarning, "runtime", scopePath+".duration", ref,
					rt.Duration.Pos.Line, rt.Duration.Pos.Column,
					"任务默认下载时长超过管理员参考上限，需区分任务默认值与管理员上限")
			} else if d > userMaxDur {
				col.AddRef("runtime_duration_exceeds_user_limit", SeverityWarning, "runtime", scopePath+".duration", ref,
					rt.Duration.Pos.Line, rt.Duration.Pos.Column,
					"任务默认下载时长超过普通用户参考上限（仍在管理员上限内），需在迁移时区分普通/管理员上限")
			}
		}
	}

	// 2. Threading default vs user limit vs admin limit.
	userMaxThr := defaultUserMaxThreads
	adminMaxThr := defaultAdminMaxThreads
	if rt.UserMaxThreads.Present && !rt.UserMaxThreads.Null && rt.UserMaxThreads.Valid {
		if rt.UserMaxThreads.Value <= 0 {
			col.AddRef("runtime_limit_non_positive", SeverityWarning, "runtime", scopePath+".userMaxThreads", ref,
				rt.UserMaxThreads.Pos.Line, rt.UserMaxThreads.Pos.Column,
				"普通用户线程上限非正数，需人工核对")
		} else {
			userMaxThr = rt.UserMaxThreads.Value
		}
	}
	if rt.AdminMaxThreads.Present && !rt.AdminMaxThreads.Null && rt.AdminMaxThreads.Valid {
		if rt.AdminMaxThreads.Value <= 0 {
			col.AddRef("runtime_limit_non_positive", SeverityWarning, "runtime", scopePath+".adminMaxThreads", ref,
				rt.AdminMaxThreads.Pos.Line, rt.AdminMaxThreads.Pos.Column,
				"管理员线程上限非正数，需人工核对")
		} else {
			adminMaxThr = rt.AdminMaxThreads.Value
		}
	}
	if rt.UserMaxThreads.Present && rt.AdminMaxThreads.Present &&
		!rt.UserMaxThreads.Null && !rt.AdminMaxThreads.Null &&
		rt.UserMaxThreads.Valid && rt.AdminMaxThreads.Valid &&
		rt.AdminMaxThreads.Value < rt.UserMaxThreads.Value {
		col.AddRef("runtime_limit_inverted", SeverityBlocker, "runtime", scopePath+".adminMaxThreads", ref,
			rt.AdminMaxThreads.Pos.Line, rt.AdminMaxThreads.Pos.Column,
			"管理员线程上限低于普通用户线程上限，上限层级倒挂")
	}
	if rt.SpeedThreads.Present && !rt.SpeedThreads.Null && rt.SpeedThreads.Valid {
		th := rt.SpeedThreads.Value
		if th <= 0 {
			col.AddRef("runtime_threads_non_positive", SeverityWarning, "runtime", scopePath+".speedThreads", ref,
				rt.SpeedThreads.Pos.Line, rt.SpeedThreads.Pos.Column,
				"默认下载线程数为 0 或负数，迁移时需确认回落值")
		} else if th > adminMaxThr {
			col.AddRef("runtime_threads_exceeds_admin_limit", SeverityWarning, "runtime", scopePath+".speedThreads", ref,
				rt.SpeedThreads.Pos.Line, rt.SpeedThreads.Pos.Column,
				"任务默认下载线程数超过管理员参考上限，需区分任务默认值与管理员上限")
		} else if th > userMaxThr {
			col.AddRef("runtime_threads_exceeds_user_limit", SeverityWarning, "runtime", scopePath+".speedThreads", ref,
				rt.SpeedThreads.Pos.Line, rt.SpeedThreads.Pos.Column,
				"任务默认下载线程数超过普通用户参考上限（仍在管理员上限内），需区分普通/管理员上限")
		}
	}

	// 3. Sampling, retry, timeout, speedNodes.
	if rt.PingAverageOver.Present && !rt.PingAverageOver.Null && rt.PingAverageOver.Valid {
		if rt.PingAverageOver.Value < 0 || rt.PingAverageOver.Value > 65535 {
			col.AddRef("runtime_ping_average_out_of_range", SeverityBlocker, "runtime", scopePath+".pingAverageOver", ref,
				rt.PingAverageOver.Pos.Line, rt.PingAverageOver.Pos.Column,
				"pingAverageOver 超出协议 uint16 合法范围（0-65535）")
		}
	}
	if rt.TaskRetry.Present && !rt.TaskRetry.Null && rt.TaskRetry.Valid && rt.TaskRetry.Value < 0 {
		col.AddRef("runtime_task_retry_invalid", SeverityWarning, "runtime", scopePath+".taskRetry", ref,
			rt.TaskRetry.Pos.Line, rt.TaskRetry.Pos.Column,
			"taskRetry 为负数，需核对重试次数配置")
	}
	if rt.TaskTimeout.Present && !rt.TaskTimeout.Null && rt.TaskTimeout.Valid {
		if rt.TaskTimeout.Value <= 0 {
			col.AddRef("runtime_task_timeout_invalid", SeverityWarning, "runtime", scopePath+".taskTimeout", ref,
				rt.TaskTimeout.Pos.Line, rt.TaskTimeout.Pos.Column,
				"taskTimeout 非正数，将回落至默认超时")
		} else if rt.TaskTimeout.Value > protocolMaxTaskTimeout {
			col.AddRef("runtime_task_timeout_exceeds_protocol_cap", SeverityWarning, "runtime", scopePath+".taskTimeout", ref,
				rt.TaskTimeout.Pos.Line, rt.TaskTimeout.Pos.Column,
				"taskTimeout 超过 Miaospeed 协议上限（10000 ms），可能触发后端静默回落")
		}
	}
	if rt.SpeedNodes.Present && !rt.SpeedNodes.Null && rt.SpeedNodes.Valid && rt.SpeedNodes.Value < 0 {
		col.AddRef("runtime_speed_nodes_invalid", SeverityWarning, "runtime", scopePath+".speedNodes", ref,
			rt.SpeedNodes.Pos.Line, rt.SpeedNodes.Pos.Column,
			"speedNodes 节点数上限为负数，需修正")
	}

	// 4. DNS & STUN (counts & categories only, NEVER echo addresses/IPs).
	dnsCount := countNonEmptyStrings(rt.DNSServers)
	if dnsCount > 0 {
		col.AddRef("runtime_dns_configured", SeverityInfo, "runtime", scopePath+".dnsServers", ref,
			rt.DNSServers.Pos.Line, rt.DNSServers.Pos.Column,
			fmt.Sprintf("已配置 %d 条自定义 DNS 服务器（地址已脱敏）", dnsCount))
	}
	if rt.EnableDNSInject.Present && !rt.EnableDNSInject.Null && rt.EnableDNSInject.Valid && rt.EnableDNSInject.Value {
		col.AddRef("runtime_dns_inject_unsupported_in_v02", SeverityWarning, "runtime", scopePath+".enableDNSInject", ref,
			rt.EnableDNSInject.Pos.Line, rt.EnableDNSInject.Pos.Column,
			"已启用 enableDNSInject（订阅 DNS 注入）；v0.2 暂未自动重写订阅 DNS，属后续兼容项")
	}
	if rt.STUNURL.Present && !rt.STUNURL.Null && rt.STUNURL.Valid && strings.TrimSpace(rt.STUNURL.Value) != "" {
		col.AddRef("runtime_stun_configured", SeverityInfo, "runtime", scopePath+".stunURL", ref,
			rt.STUNURL.Pos.Line, rt.STUNURL.Pos.Column,
			"已配置自定义 STUN 地址（地址已脱敏）")
	}

	// 5. Upload enablement is strictly blocked while API v3 is gated off.
	if rt.EnableUpload.Present && !rt.EnableUpload.Null && rt.EnableUpload.Valid && rt.EnableUpload.Value {
		col.AddRef("runtime_upload_api_v3_gated_off", SeverityBlocker, "runtime", scopePath+".enableUpload", ref,
			rt.EnableUpload.Pos.Line, rt.EnableUpload.Pos.Column,
			"配置试图启用上行测速（enableUpload: true）；API v3 当前处于关闭状态，检测能力不等于启用上传")
	}

	// 6. Unsupported or deferred runtime options in v0.2.
	if rt.Realtime.Present && !rt.Realtime.Null && rt.Realtime.Valid && rt.Realtime.Value {
		col.AddRef("runtime_option_unsupported_in_v02", SeverityWarning, "runtime", scopePath+".realtime", ref,
			rt.Realtime.Pos.Line, rt.Realtime.Pos.Column,
			"realtime 实时图片渲染在 v0.2 服务层未实现，属后续机器人与绘图阶段能力")
	}
	if rt.Output.Present && !rt.Output.Null && rt.Output.Valid {
		outMode := strings.ToLower(strings.TrimSpace(rt.Output.Value))
		if outMode == "video" {
			col.AddRef("runtime_option_unsupported_in_v02", SeverityWarning, "runtime", scopePath+".output", ref,
				rt.Output.Pos.Line, rt.Output.Pos.Column,
				"output=video 需要单后端及 FFmpeg 环境，当前离线与 v0.2 阶段未实现，将回退")
		}
	}
	if rt.ProtectContent.Present && !rt.ProtectContent.Null && rt.ProtectContent.Valid && rt.ProtectContent.Value {
		col.AddRef("runtime_option_bot_layer_only", SeverityInfo, "runtime", scopePath+".protectContent", ref,
			rt.ProtectContent.Pos.Line, rt.ProtectContent.Pos.Column,
			"protectContent 属 Telegram 媒体保护策略，独立于本地保存策略并在机器人阶段生效")
	}
	if (rt.Entrance.Present && !rt.Entrance.Null && strings.TrimSpace(rt.Entrance.Value) != "") ||
		(rt.IPStack.Present && !rt.IPStack.Null && strings.TrimSpace(rt.IPStack.Value) != "") {
		col.AddRef("runtime_option_v03_feature", SeverityInfo, "runtime", scopePath, ref,
			rt.Pos.Line, rt.Pos.Column,
			"检测到 entrance/ipstack 拓扑入口或协议栈参数，属后续拓扑与参数继承阶段能力")
	}
	if rt.Sort.Present && !rt.Sort.Null && rt.Sort.Valid && strings.TrimSpace(rt.Sort.Value) != "" && scopePath == "runtime" {
		col.AddRef("runtime_sort_inheritance_note", SeverityInfo, "runtime", scopePath+".sort", ref,
			rt.Sort.Pos.Line, rt.Sort.Pos.Column,
			"全局 runtime.sort 不保证被所有单后端或规则自动继承，需按字段核对覆写顺序")
	}

	// 7. Regex RE2 compatibility check for includeFilter / excludeFilter (never echo pattern!).
	if rt.IncludeFilter.Present && !rt.IncludeFilter.Null && rt.IncludeFilter.Valid && rt.IncludeFilter.Value != "" {
		if _, err := regexp.Compile(rt.IncludeFilter.Value); err != nil {
			col.AddRef("runtime_regex_re2_incompatible", SeverityWarning, "runtime", scopePath+".includeFilter", ref,
				rt.IncludeFilter.Pos.Line, rt.IncludeFilter.Pos.Column,
				"includeFilter 正则不兼容 Go RE2（可能包含回溯或前后查找），迁移前需改写（表达式已脱敏）")
		}
	}
	if rt.ExcludeFilter.Present && !rt.ExcludeFilter.Null && rt.ExcludeFilter.Valid && rt.ExcludeFilter.Value != "" {
		if _, err := regexp.Compile(rt.ExcludeFilter.Value); err != nil {
			col.AddRef("runtime_regex_re2_incompatible", SeverityWarning, "runtime", scopePath+".excludeFilter", ref,
				rt.ExcludeFilter.Pos.Line, rt.ExcludeFilter.Pos.Column,
				"excludeFilter 正则不兼容 Go RE2（可能包含回溯或前后查找），迁移前需改写（表达式已脱敏）")
		}
	}
}
