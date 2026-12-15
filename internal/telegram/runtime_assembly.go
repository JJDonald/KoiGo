package telegram

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
)

// ErrRuntimeAlignmentConflict indicates a blocking mismatch between formal serve config
// and the Koipy static catalog that refuses silent fallback or guessing (Spec §1.5).
var ErrRuntimeAlignmentConflict = errors.New("telegram: runtime configuration alignment conflict")

// RuntimeDiagnostic is a sanitized configuration alignment finding produced during
// formal serve -> Telegram execution runtime assembly (Spec §1.5).
type RuntimeDiagnostic struct {
	Code      string `json:"code"`
	Severity  string `json:"severity"` // info | warning | blocker
	BackendID string `json:"backend_id,omitempty"`
	Message   string `json:"message"`
}

// BuildAdmitPolicy constructs the server-controlled M11 command.AdmitPolicy strictly
// from the validated formal serve configuration (never from raw Koipy secrets or ad-hoc code).
func BuildAdmitPolicy(cfg *config.ResolvedServeConfig) command.AdmitPolicy {
	if cfg == nil {
		return command.AdmitPolicy{}
	}
	p := cfg.Telegram.Policy
	return command.AdmitPolicy{
		ApprovedPingURLs:     append([]string(nil), p.TrustedPingURLs...),
		ApprovedSTUNURLs:     append([]string(nil), p.TrustedSTUNURLs...),
		ApprovedDownloadURLs: append([]string(nil), p.TrustedDownloadURLs...),
		AllowDynamicAll:      p.AllowDynamicAll,
		DefaultPingURL:       strings.TrimSpace(p.DefaultPingURL),
		DefaultDownloadURL:   strings.TrimSpace(p.DefaultDownloadURL),
		ResourcesRoot:        strings.TrimSpace(cfg.Telegram.ResourcesRoot),
	}
}

// BuildSubconverterPolicy constructs the strictly 4-way-gated M10 importer.SubconverterPolicy
// from formal serve config and static catalog flags (default disabled; built-in converter blocked).
func BuildSubconverterPolicy(cfg *config.ResolvedServeConfig, catalog *migrate.StaticCatalog) importer.SubconverterPolicy {
	builtin := catalog != nil && catalog.SubconverterHasBuiltin
	if cfg == nil {
		return importer.SubconverterPolicy{
			Enabled:     false,
			BuiltinMode: builtin,
		}
	}
	p := cfg.Telegram.Policy
	if !p.AllowExternalSubconverter {
		return importer.SubconverterPolicy{
			Enabled:     false,
			BuiltinMode: builtin,
		}
	}
	sc := p.Subconverter
	return importer.SubconverterPolicy{
		Enabled:                  true,
		BuiltinMode:              builtin,
		Template:                 strings.TrimSpace(sc.Template),
		Host:                     strings.TrimSpace(sc.Host),
		Port:                     sc.Port,
		Target:                   strings.TrimSpace(sc.Target),
		AllowedConverterHosts:    append([]string(nil), sc.AllowedConverterHosts...),
		AllowedConverterPrefixes: append([]string(nil), sc.AllowedConverterPrefixes...),
		AllowedForwardSources:    append([]string(nil), sc.AllowedForwardSources...),
		AllowedOwners:            append([]string(nil), sc.AllowedOwners...),
		AllowForwardPrivateURL:   p.AllowPrivateRuleSubconverter,
	}
}

// ValidateRuntimeAlignment verifies exact-ID alignment between formal serve backends,
// capability metadata, Telegram policy, and the loaded Koipy StaticCatalog (Spec §1.5).
// It never guesses by position or remark, never replaces backend Invoker with ExpectedBotID,
// and never auto-maps "local" to an arbitrary backend.
//
// Blocking conflicts (such as API version mismatch or explicit fixed_download_url contradiction)
// return both the sanitized diagnostics slice and ErrRuntimeAlignmentConflict.
func ValidateRuntimeAlignment(cfg *config.ResolvedServeConfig, catalog *migrate.StaticCatalog) ([]RuntimeDiagnostic, error) {
	if cfg == nil || catalog == nil {
		return nil, errors.New("telegram: serve config and static catalog are required for runtime alignment")
	}

	serveByID := make(map[string]scheduler.BackendSpec, len(cfg.Backends))
	for _, b := range cfg.Backends {
		serveByID[b.ID] = b
	}
	catByID := make(map[string]migrate.StaticBackend, len(catalog.Backends))
	for _, sb := range catalog.Backends {
		if !sb.ExactDuplicate {
			catByID[sb.ID] = sb
		}
	}

	var diags []RuntimeDiagnostic
	var blockerCount int
	add := func(code, sev, bid, msg string) {
		if sev == "blocker" {
			blockerCount++
		}
		diags = append(diags, RuntimeDiagnostic{
			Code:      code,
			Severity:  sev,
			BackendID: bid,
			Message:   msg,
		})
	}

	expectedBotIDStr := strconv.FormatInt(cfg.Telegram.ExpectedBotID, 10)

	for _, bid := range cfg.Telegram.Policy.Access.AllowedBackends {
		spec, hasServe := serveByID[bid]
		if !hasServe {
			add("backend_missing_in_serve", "blocker", bid,
				fmt.Sprintf("允许列表中的后端 %s 未在 serve.backends 中按精确 ID 注册", bid))
			continue
		}
		capMeta := cfg.BackendCapabilities[bid]

		if strings.TrimSpace(spec.Invoker) == "" {
			add("backend_invoker_missing", "blocker", bid,
				fmt.Sprintf("后端 %s 缺少显式 invoker，绝不自动以测试 Bot ID 替代", bid))
		} else if cfg.Telegram.ExpectedBotID > 0 && strings.TrimSpace(spec.Invoker) == expectedBotIDStr {
			add("backend_invoker_matches_bot_id_notice", "info", bid,
				fmt.Sprintf("后端 %s 的 invoker 显式配置与 expected_bot_id 相同，已按原样保留显式配置", bid))
		}

		sb, hasCat := catByID[bid]
		if !hasCat {
			add("backend_missing_in_static_catalog", "warning", bid,
				fmt.Sprintf("允许列表中的后端 %s 未在静态目录按精确 ID 出现，将不按位置或备注猜测匹配", bid))
			continue
		}
		if sb.APIVersion > 0 && int(spec.APIVersion) != sb.APIVersion {
			add("backend_api_version_conflict", "blocker", bid,
				fmt.Sprintf("后端 %s 协议版本冲突：serve=%d，静态目录=%d，拒绝静默覆盖", bid, spec.APIVersion, sb.APIVersion))
		}
		// V034-R01: Sanitized comparison diagnostics for Invoker, TLS, and certificate verification
		// policy (keeping formal serve explicit config authoritative while surfacing differences to
		// maintainers without leaking raw invoker identities, credentials, or full endpoints).
		if strings.TrimSpace(spec.Invoker) != "" {
			switch sb.InvokerStatus {
			case "explicit", "derived_default":
				if sb.InvokerFingerprint != "" && migrate.InvokerComparisonFingerprint(spec.Invoker) != sb.InvokerFingerprint {
					add("backend_invoker_mismatch", "warning", bid,
						fmt.Sprintf("后端 %s 的 invoker 与静态目录显式/默认配置不一致（身份值已脱敏）；将按 serve 显式配置运行，请核对后端验签身份", bid))
				}
			case "derived_bot", "undetermined":
				add("backend_invoker_catalog_non_explicit", "info", bid,
					fmt.Sprintf("后端 %s 在静态目录未显式声明 invoker（状态=%s，无法自动比对旧身份）；将按 serve 显式 invoker 运行，请人工核对", bid, sb.InvokerStatus))
			}
		}
		if sb.TLSSchemeConflict {
			add("backend_tls_catalog_ambiguous", "warning", bid,
				fmt.Sprintf("后端 %s 在静态目录中的地址协议与 tls 开关冲突，无法自动比对；将按 serve 显式 tls=%t 运行，请人工核查传输加密策略", bid, spec.Endpoint.TLS))
		} else if sb.TLSConfigured && spec.Endpoint.TLS != sb.TLSEnabled {
			add("backend_tls_mismatch", "warning", bid,
				fmt.Sprintf("后端 %s 的 TLS 开关与静态目录不一致（serve.tls=%t，静态目录 tls=%t）；将按 serve 显式配置运行，请核对传输加密策略", bid, spec.Endpoint.TLS, sb.TLSEnabled))
		} else if !sb.TLSConfigured {
			add("backend_tls_catalog_unspecified", "info", bid,
				fmt.Sprintf("后端 %s 在静态目录未显式声明 TLS 开关或协议头；将按 serve 显式 tls=%t 运行，请人工核对", bid, spec.Endpoint.TLS))
		}
		catSkipVerify := sb.SkipCertVerifyConfigured && sb.SkipCertVerify
		if spec.Endpoint.InsecureSkipVerify != catSkipVerify {
			add("backend_skip_cert_verify_mismatch", "warning", bid,
				fmt.Sprintf("后端 %s 的证书校验策略与静态目录不一致（serve.insecure_skip_verify=%t，静态目录 skipCertVerify=%t）；将按 serve 显式配置运行，请核对 TLS 证书信任边界", bid, spec.Endpoint.InsecureSkipVerify, catSkipVerify))
		}
		if sb.Hidden || capMeta.Hidden {
			add("backend_hidden_in_allowed_backends", "warning", bid,
				fmt.Sprintf("后端 %s 标记为隐藏但出现在 allowed_backends 中，普通选择页不会展示隐藏后端", bid))
		}
		if sb.HasFixedDownloadURL && capMeta.FixedDownloadURLConfigured && !capMeta.FixedDownloadURL {
			add("backend_fixed_download_url_conflict", "blocker", bid,
				fmt.Sprintf("后端 %s 固定下载目标语义冲突：静态目录为固定目标，但 serve 显式设为 false", bid))
		} else if sb.HasFixedDownloadURL && !capMeta.FixedDownloadURLConfigured {
			add("backend_fixed_download_url_unconfirmed", "warning", bid,
				fmt.Sprintf("后端 %s 在静态目录为固定下载目标，但 serve 未显式配置 fixed_download_url（保留 v0.2 默认语义）", bid))
		}
		if !capMeta.SupportsUDPConfigured {
			add("backend_supports_udp_unspecified", "info", bid,
				fmt.Sprintf("后端 %s 未显式配置 supports_udp，保守按不支持 UDP 处理", bid))
		}
		if !capMeta.HasExplicitDNS && sb.DNSCount > 0 {
			add("backend_dns_unspecified_in_serve", "warning", bid,
				fmt.Sprintf("后端 %s 在静态目录含 DNS 配置，但 serve 未显式配置 dns_servers（保留缺失语义）", bid))
		}
	}

	// Check whether any static template references "local" without an exact "local" backend.
	for _, tpl := range catalog.Templates {
		for _, id := range tpl.BackendIDs {
			if id == "local" {
				if _, okServe := serveByID["local"]; !okServe {
					add("template_local_backend_unmapped", "info", "local",
						"静态模板引用了 local 后端，但当前服务未按精确 ID 注册 local，运行时将要求用户明确重选后端")
				}
				break
			}
		}
	}

	if catalog.SubconverterHasBuiltin {
		add("subconverter_builtin_unsupported", "warning", "",
			"静态目录配置了内置 subconverter，当前阶段拒绝执行内置转换，仅允许受控外部转换或关闭转换")
	}
	if cfg.Telegram.Policy.AllowExternalSubconverter {
		sc := cfg.Telegram.Policy.Subconverter
		if strings.TrimSpace(sc.Template) == "" || (len(sc.AllowedConverterHosts) == 0 && len(sc.AllowedConverterPrefixes) == 0) {
			add("subconverter_policy_incomplete", "warning", "",
				"已开启 allow_external_subconverter 但模板或转换器白名单不完整，转换请求将被安全拒绝")
		}
	}

	if blockerCount > 0 {
		return diags, fmt.Errorf("%w: %d blocking configuration alignment conflict(s)", ErrRuntimeAlignmentConflict, blockerCount)
	}
	return diags, nil
}
