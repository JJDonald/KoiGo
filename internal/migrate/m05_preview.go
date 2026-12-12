package migrate

import (
	"sort"
	"strings"
)

func buildM05Previews(doc *KoipyDoc, m02 *m02Result, m03 *m03Result, m04 *m04Result, counts *Counts, col *Collector) []CommandPreview {
	if doc == nil || m02 == nil || len(m02.Commands) == 0 {
		return []CommandPreview{}
	}

	previews := make([]CommandPreview, 0, len(m02.Commands))
	for i, cmd := range m02.Commands {
		p := CommandPreview{
			CommandIndex:           cmd.Index,
			CommandRef:             cmd.Ref,
			Enabled:                cmd.Enabled,
			CommandKind:            cmd.Kind,
			Pinned:                 cmd.Pinned,
			AttachToInvite:         cmd.AttachToInvite,
			RuleRef:                cmd.RuleRef,
			OwnershipCategory:      "none",
			SourceCategory:         "none",
			BackendSelectionStatus: "not_applicable",
			BackendRefs:            []string{},
			CandidateChecks:        []string{},
			ParameterSources:       map[string]string{},
			DownloadTargetCategory: "none",
			DNSCount:               0,
			Unresolved:             []string{},
			QuotaConditions:        []string{},
			Status:                 "not_test",
		}

		unresolvedSet := make(map[string]bool)
		addUnresolved := func(code string) {
			if !unresolvedSet[code] {
				unresolvedSet[code] = true
				p.Unresolved = append(p.Unresolved, code)
			}
		}

		quotaSet := make(map[string]bool)
		addQuota := func(cond string) {
			if !quotaSet[cond] {
				quotaSet[cond] = true
				p.QuotaConditions = append(p.QuotaConditions, cond)
			}
		}

		if !cmd.Enabled {
			addUnresolved("command_disabled")
		}

		// Plain commands (no explicit rule) are never upgraded to test commands.
		if cmd.Kind == "plain" || cmd.Kind == "disabled_plain" {
			if !cmd.Enabled {
				p.Status = "disabled"
			} else if cmd.Blocked {
				p.Status = "blocked"
			} else {
				p.Status = "not_test"
			}
			finalizePreviewLists(&p)
			previews = append(previews, p)
			continue
		}

		// Invalid rule references cannot produce fabricated backend/parameter previews.
		if cmd.RuleIndex < 0 || cmd.RuleIndex >= len(m02.Rules) {
			p.SourceCategory = "undetermined"
			p.BackendSelectionStatus = "undetermined"
			p.DownloadTargetCategory = "undetermined"
			p.ParameterSources = undeterminedParamSources()
			addUnresolved("invalid_rule_reference")
			addQuota("requires_authorized_principal")
			addQuota("node_count_unknown_offline")
			addQuota("traffic_and_cost_unestimated_offline")
			if !cmd.Enabled {
				p.Status = "disabled"
			} else {
				p.Status = "blocked"
			}
			finalizePreviewLists(&p)
			previews = append(previews, p)
			continue
		}

		// Test command bound explicitly to a rule.
		rule := m02.Rules[cmd.RuleIndex]
		rawRule := doc.Rules[cmd.RuleIndex]
		p.OwnershipCategory = string(rule.Ownership)

		if rule.HasURL {
			p.SourceCategory = "rule_url"
		} else {
			p.SourceCategory = "template_runtime_input_required"
			addUnresolved("runtime_subscription_required")
		}

		if cmd.ShareRiskBlocked {
			addUnresolved("share_approval_required")
		}
		if rule.Ownership == OwnershipUnownedURL || rule.Ownership == OwnershipRevokedOwner {
			addUnresolved("owner_verification_required")
		}

		// Backend resolution & refs (strictly preserving M03 order and never fabricating fallback).
		var mapping RuleBackendMapping
		if m03 != nil && cmd.RuleIndex < len(m03.RuleMappings) {
			mapping = m03.RuleMappings[cmd.RuleIndex]
			p.BackendSelectionStatus = mapping.SelectionStatus
			p.BackendRefs = append(p.BackendRefs, mapping.BackendRefs...)
		} else {
			p.BackendSelectionStatus = "needs_selection"
		}

		switch p.BackendSelectionStatus {
		case "needs_selection":
			addUnresolved("backend_selection_required")
		case "blocked":
			addUnresolved("backend_blocked")
		case "disabled":
			addUnresolved("backend_disabled")
		}

		// Candidate checks (builtin types or anonymous script#<index>, sorted stably by rank).
		scriptBlocked := false
		if m04 != nil && cmd.RuleIndex < len(m04.RuleScripts) {
			rsr := m04.RuleScripts[cmd.RuleIndex]
			if rsr.Explicit {
				p.CandidateChecks = append(p.CandidateChecks, rsr.CandidateChecks...)
				if rsr.MissingCount > 0 {
					addUnresolved("missing_script_reference")
				}
				if rsr.UnsupportedExecAny {
					addUnresolved("unsupported_builtin_execution")
				}
				if rsr.BlockedAny {
					scriptBlocked = true
					addUnresolved("script_blocked")
				}
			} else {
				// Rule did not specify scripts: expose non-GEO selector candidate order anonymously
				// (using canonical `builtin:<NAME>` for reserved gofunc and `script#<index>` for custom JS),
				// while explicitly marking script_selection_required so final selection is never fabricated.
				for _, sIdx := range m04.OrderedSelectorScripts {
					sc := m04.Scripts[sIdx]
					if sc.Enabled && !sc.Blocked {
						p.CandidateChecks = append(p.CandidateChecks, sc.PublicIdentifier())
					}
				}
				addUnresolved("script_selection_required")
			}
		} else {
			addUnresolved("script_selection_required")
		}

		// Parameter sources, download target category, and DNS count (static only; never invent values when undetermined).
		resolvedBackends := make([]AnalyzedBackend, 0, len(mapping.BackendIndices))
		if m03 != nil {
			for _, bIdx := range mapping.BackendIndices {
				if bIdx >= 0 && bIdx < len(m03.Backends) {
					resolvedBackends = append(resolvedBackends, m03.Backends[bIdx])
				}
			}
		}

		selectionFixed := p.BackendSelectionStatus == "resolved" || p.BackendSelectionStatus == "blocked" || p.BackendSelectionStatus == "disabled"
		if len(resolvedBackends) == 0 {
			selectionFixed = false
		}

		p.ParameterSources = resolveParameterSources(doc.Runtime, rawRule.Runtime, resolvedBackends, selectionFixed, m03, addUnresolved)
		p.DownloadTargetCategory = resolveDownloadCategory(doc.Runtime, rawRule.Runtime, resolvedBackends, selectionFixed, m03)
		p.DNSCount = resolvePreviewDNSCount(doc.Runtime, rawRule.Runtime, resolvedBackends, selectionFixed, addUnresolved)

		// External / dispatch unresolved dependencies relevant to this command.
		if m04 != nil {
			if m04.HasActiveCallbacks {
				addUnresolved("external_callback_unverified")
			}
			disableSubCvt := (rawRule.Runtime.DisableSubCvt.Present && rawRule.Runtime.DisableSubCvt.Valid && rawRule.Runtime.DisableSubCvt.Value) ||
				(doc.Runtime.DisableSubCvt.Present && doc.Runtime.DisableSubCvt.Valid && doc.Runtime.DisableSubCvt.Value)
			if m04.HasExternalSubCvt && !disableSubCvt {
				addUnresolved("external_subconverter_unverified")
			}
		}
		if m03 != nil && len(resolvedBackends) > 1 && (m03.DispatchCategory == "sequential" || m03.DispatchCategory == "pipeline") {
			addUnresolved("dispatch_mode_gap_in_v02")
		}

		// Quota conditions (static eligibility & accounting rules ONLY; never fabricate node counts/traffic/cost).
		addQuota("requires_authorized_principal")
		addQuota("subject_to_target_service_limits")
		if cmd.AttachToInvite {
			addQuota("invite_sender_authorization_required")
		}
		addQuota("node_count_unknown_offline")
		addQuota("traffic_and_cost_unestimated_offline")
		if p.BackendSelectionStatus == "needs_selection" {
			addQuota("backend_count_unknown_until_selection")
		} else if len(resolvedBackends) > 1 {
			addQuota("multi_backend_unit_fanout")
		}
		if p.DownloadTargetCategory != "none" {
			addQuota("download_workload_depends_on_runtime_mode")
		}

		// Final static preview status.
		switch {
		case !cmd.Enabled:
			p.Status = "disabled"
		case cmd.Blocked || rule.Blocked || p.BackendSelectionStatus == "blocked" || scriptBlocked:
			p.Status = "blocked"
		case p.BackendSelectionStatus == "needs_selection":
			p.Status = "needs_selection"
		case p.BackendSelectionStatus == "disabled":
			p.Status = "disabled"
		default:
			p.Status = "ready_static"
		}

		_ = i
		finalizePreviewLists(&p)
		previews = append(previews, p)
	}

	return previews
}

func finalizePreviewLists(p *CommandPreview) {
	if p.BackendRefs == nil {
		p.BackendRefs = []string{}
	}
	if p.CandidateChecks == nil {
		p.CandidateChecks = []string{}
	}
	if p.ParameterSources == nil {
		p.ParameterSources = map[string]string{}
	}
	if p.Unresolved == nil {
		p.Unresolved = []string{}
	} else {
		sort.Strings(p.Unresolved)
	}
	if p.QuotaConditions == nil {
		p.QuotaConditions = []string{}
	} else {
		sort.Strings(p.QuotaConditions)
	}
}

func undeterminedParamSources() map[string]string {
	return map[string]string{
		"duration":        "undetermined",
		"threads":         "undetermined",
		"ping_url":        "undetermined",
		"dns":             "undetermined",
		"sort":            "undetermined",
		"download_target": "undetermined",
		"timeout":         "undetermined",
		"retry":           "undetermined",
		"limits_policy":   "target_service_policy_required",
	}
}

func resolveParameterSources(globalRT, ruleRT RuntimeConfig, backends []AnalyzedBackend, selectionFixed bool, m03 *m03Result, addUnresolved func(string)) map[string]string {
	resolveField := func(ruleHas bool, backendHas func(AnalyzedBackend) bool, globalHas bool) string {
		if ruleHas {
			return "rule"
		}
		if !selectionFixed {
			return "undetermined"
		}
		hasCount := 0
		for _, b := range backends {
			if backendHas(b) {
				hasCount++
			}
		}
		if hasCount == len(backends) && len(backends) > 0 {
			return "backend"
		}
		if hasCount > 0 && hasCount < len(backends) {
			addUnresolved("multi_backend_option_divergence")
			return "mixed_backends"
		}
		if globalHas {
			return "runtime"
		}
		return "default"
	}

	// Download target source respects backend fixed URL precedence (never overridden by speedFiles).
	dlSource := func() string {
		if !selectionFixed {
			if ruleRT.DownloadURL.Present && !ruleRT.DownloadURL.Null && strings.TrimSpace(ruleRT.DownloadURL.Value) != "" {
				return "undetermined"
			}
			return "undetermined"
		}
		fixedCount := 0
		for _, b := range backends {
			if b.HasFixedDownloadURL {
				fixedCount++
			}
		}
		if fixedCount == len(backends) && len(backends) > 0 {
			return "backend"
		}
		if fixedCount > 0 && fixedCount < len(backends) {
			addUnresolved("multi_backend_option_divergence")
			return "mixed_backends"
		}
		ruleDL := (ruleRT.DownloadURL.Present && !ruleRT.DownloadURL.Null && strings.TrimSpace(ruleRT.DownloadURL.Value) != "") ||
			(ruleRT.SpeedFiles.Present && !ruleRT.SpeedFiles.Null && len(ruleRT.SpeedFiles.Items) > 0)
		if ruleDL {
			return "rule"
		}
		backendOptDL := 0
		for _, b := range backends {
			if b.UsesDynamicAll || (b.Option.SpeedFiles.Present && !b.Option.SpeedFiles.Null && len(b.Option.SpeedFiles.Items) > 0) {
				backendOptDL++
			}
		}
		if backendOptDL == len(backends) && len(backends) > 0 {
			return "backend"
		}
		if backendOptDL > 0 && backendOptDL < len(backends) {
			addUnresolved("multi_backend_option_divergence")
			return "mixed_backends"
		}
		globalDL := (globalRT.DownloadURL.Present && !globalRT.DownloadURL.Null && strings.TrimSpace(globalRT.DownloadURL.Value) != "") ||
			(globalRT.SpeedFiles.Present && !globalRT.SpeedFiles.Null && len(globalRT.SpeedFiles.Items) > 0)
		if globalDL {
			return "runtime"
		}
		return "default"
	}()

	sortSource := resolveField(
		ruleRT.Sort.Present && !ruleRT.Sort.Null && strings.TrimSpace(ruleRT.Sort.Value) != "",
		func(b AnalyzedBackend) bool {
			return b.Option.Sort.Present && !b.Option.Sort.Null && strings.TrimSpace(b.Option.Sort.Value) != ""
		},
		globalRT.Sort.Present && !globalRT.Sort.Null && strings.TrimSpace(globalRT.Sort.Value) != "",
	)
	if sortSource == "runtime" {
		sortSource = "runtime_unverified_inheritance"
	}

	limitsPolicy := "target_service_policy_required"
	if hasExplicitSourceLimits(ruleRT) || hasExplicitSourceLimits(globalRT) || (m03 != nil && m03.SourceLimitsExplicit) {
		limitsPolicy = "configured_in_source"
	} else {
		addUnresolved("target_policy_limits_unconfigured_in_source")
	}

	return map[string]string{
		"duration": resolveField(
			ruleRT.Duration.Present && !ruleRT.Duration.Null && ruleRT.Duration.Valid,
			func(b AnalyzedBackend) bool {
				return b.Option.Duration.Present && !b.Option.Duration.Null && b.Option.Duration.Valid
			},
			globalRT.Duration.Present && !globalRT.Duration.Null && globalRT.Duration.Valid,
		),
		"threads": resolveField(
			ruleRT.SpeedThreads.Present && !ruleRT.SpeedThreads.Null && ruleRT.SpeedThreads.Valid,
			func(b AnalyzedBackend) bool {
				return b.Option.SpeedThreads.Present && !b.Option.SpeedThreads.Null && b.Option.SpeedThreads.Valid
			},
			globalRT.SpeedThreads.Present && !globalRT.SpeedThreads.Null && globalRT.SpeedThreads.Valid,
		),
		"ping_url": resolveField(
			ruleRT.PingURL.Present && !ruleRT.PingURL.Null && strings.TrimSpace(ruleRT.PingURL.Value) != "",
			func(b AnalyzedBackend) bool {
				return b.Option.PingURL.Present && !b.Option.PingURL.Null && strings.TrimSpace(b.Option.PingURL.Value) != ""
			},
			globalRT.PingURL.Present && !globalRT.PingURL.Null && strings.TrimSpace(globalRT.PingURL.Value) != "",
		),
		"dns": resolveField(
			countNonEmptyStrings(ruleRT.DNSServers) > 0,
			func(b AnalyzedBackend) bool { return b.DNSCount > 0 },
			countNonEmptyStrings(globalRT.DNSServers) > 0,
		),
		"sort":            sortSource,
		"download_target": dlSource,
		"timeout": resolveField(
			ruleRT.TaskTimeout.Present && !ruleRT.TaskTimeout.Null && ruleRT.TaskTimeout.Valid,
			func(b AnalyzedBackend) bool {
				return b.Option.TaskTimeout.Present && !b.Option.TaskTimeout.Null && b.Option.TaskTimeout.Valid
			},
			globalRT.TaskTimeout.Present && !globalRT.TaskTimeout.Null && globalRT.TaskTimeout.Valid,
		),
		"retry": resolveField(
			ruleRT.TaskRetry.Present && !ruleRT.TaskRetry.Null && ruleRT.TaskRetry.Valid,
			func(b AnalyzedBackend) bool {
				return b.Option.TaskRetry.Present && !b.Option.TaskRetry.Null && b.Option.TaskRetry.Valid
			},
			globalRT.TaskRetry.Present && !globalRT.TaskRetry.Null && globalRT.TaskRetry.Valid,
		),
		"limits_policy": limitsPolicy,
	}
}

func resolveDownloadCategory(globalRT, ruleRT RuntimeConfig, backends []AnalyzedBackend, selectionFixed bool, m03 *m03Result) string {
	if !selectionFixed {
		return "undetermined"
	}

	ruleCand, ruleSFHasDyn := countNonDynamicSpeedFiles(ruleRT.SpeedFiles)
	ruleDLVal := ""
	if ruleRT.DownloadURL.Present && !ruleRT.DownloadURL.Null && ruleRT.DownloadURL.Valid {
		ruleDLVal = strings.TrimSpace(ruleRT.DownloadURL.Value)
	}
	ruleDynAll := ruleSFHasDyn || isDynamicAll(ruleDLVal)
	ruleHasFixedOverride := ruleDLVal != "" && !isDynamicAll(ruleDLVal)

	globalCand := 0
	globalDynAll := false
	if m03 != nil {
		globalCand = m03.GlobalSpeedFileCnt
		globalDynAll = m03.GlobalUsesDynAll
	}
	globalDLVal := ""
	if globalRT.DownloadURL.Present && !globalRT.DownloadURL.Null && globalRT.DownloadURL.Valid {
		globalDLVal = strings.TrimSpace(globalRT.DownloadURL.Value)
	}
	globalHasFixed := globalDLVal != "" && !isDynamicAll(globalDLVal)

	cats := make(map[string]bool)
	for _, b := range backends {
		switch {
		case b.HasFixedDownloadURL:
			// Backend fixed download URL is NEVER overridden by speedFiles.
			cats["backend_fixed"] = true
		case b.UsesDynamicAll || ruleDynAll:
			cats["dynamic_all"] = true
		case ruleHasFixedOverride:
			cats["rule_override"] = true
		case ruleCand > 0:
			cats["speed_files"] = true
		case globalDynAll:
			cats["dynamic_all"] = true
		case globalHasFixed:
			cats["runtime_fixed"] = true
		case globalCand > 0:
			cats["speed_files"] = true
		default:
			optCand, _ := countNonDynamicSpeedFiles(b.Option.SpeedFiles)
			if optCand > 0 {
				cats["speed_files"] = true
			} else {
				cats["none"] = true
			}
		}
	}

	if len(cats) == 0 {
		return "none"
	}
	if len(cats) > 1 {
		return "mixed"
	}
	for k := range cats {
		return k
	}
	return "none"
}

func resolvePreviewDNSCount(globalRT, ruleRT RuntimeConfig, backends []AnalyzedBackend, selectionFixed bool, addUnresolved func(string)) int {
	if n := countNonEmptyStrings(ruleRT.DNSServers); n > 0 {
		return n
	}
	if !selectionFixed {
		addUnresolved("dns_undetermined_until_backend_selected")
		return 0
	}
	backendCounts := make(map[int]bool)
	for _, b := range backends {
		if b.DNSCount > 0 {
			backendCounts[b.DNSCount] = true
		} else {
			backendCounts[countNonEmptyStrings(globalRT.DNSServers)] = true
		}
	}
	if len(backendCounts) == 1 {
		for k := range backendCounts {
			return k
		}
	}
	if len(backendCounts) > 1 {
		addUnresolved("multi_backend_option_divergence")
	}
	return countNonEmptyStrings(globalRT.DNSServers)
}
