package migrate

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/JJDonald/KoiGo/internal/store"
	"gopkg.in/yaml.v3"
)

// LookupExactReservedCheck checks the exact 20 official Koipy/Miaospeed reserved check names.
func LookupExactReservedCheck(raw string) (ReservedCheckSpec, bool) {
	return lookupExactReservedCheck(raw)
}

// LookupRuleReservedCheck checks the 20 official reserved check names first, then unambiguous shorthand aliases.
func LookupRuleReservedCheck(raw string) (ReservedCheckSpec, bool) {
	return lookupRuleReservedCheck(raw)
}

// OfficialReservedCheckList returns all 20 official reserved checks in deterministic sorted order.
func OfficialReservedCheckList() []ReservedCheckSpec {
	out := make([]ReservedCheckSpec, 0, len(officialReservedChecks))
	for _, spec := range officialReservedChecks {
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Canonical < out[j].Canonical
	})
	return out
}

// StaticTemplate represents a static non-URL Koipy rule template loaded strictly from static config.
// Private URL-bearing rules are NEVER exposed here; they MUST be read via M07 from encrypted SQLite.
type StaticTemplate struct {
	Index          int
	Ref            string // e.g. "rule#0"
	Name           string // exact case-sensitive name (in-memory only; never echoed in public previews)
	ExactDuplicate bool
	Blocked        bool
	Scripts        []string // raw ordered script names from template (nil when omitted)
	HasScripts     bool
	BackendIDs     []string // raw ordered slaveid values from template (nil when omitted)
	HasBackends    bool
	Runtime        *store.PrivateRuleRuntime
}

// StaticCommand represents one `bot.commands[]` entry analyzed via shared M02 rules.
type StaticCommand struct {
	Index                  int
	Ref                    string // e.g. "cmd#0"
	Name                   string // trimmed raw name without leading '/'
	NormName               string // lowercased trigger name
	Title                  string
	HasText                bool
	Text                   string // static plain text response for unbound text_only commands
	Enabled                bool
	Pinned                 bool
	AttachToInvite         bool
	InviteExplicitlyHidden bool
	DuplicateName          bool
	RuleName               string // explicit `rule` field ONLY (empty if unbound)
	HasRuleDecl            bool
	BoundTemplateIdx       int // index into StaticCatalog.Templates, or -1
	BoundRuleIsURL         bool
	BoundRuleShareApproved bool
	BoundRuleAmbiguous     bool
	BoundRuleNotFound      bool
	BoundRuleBlocked       bool
	Blocked                bool
	TopoAnalyzeLinked      bool
}

// StaticBackend represents one static backend definition from `slaveConfig.slaves` (zero secrets exposed).
type StaticBackend struct {
	Index                    int
	Ref                      string // e.g. "backend#0"
	ID                       string // exact backend ID
	ExactDuplicate           bool
	TransportKind            BackendTransportKind
	APIVersion               int    // 1 or 2 when supported; -1 when invalid/unsupported
	InvokerStatus            string // explicit | derived_default | derived_bot | undetermined
	InvokerFingerprint       string // domain-separated SHA-256 of explicit/default invoker (never raw identity)
	TLSConfigured            bool   // true when Koipy declared unambiguous TLS flag or ws/wss scheme
	TLSEnabled               bool   // effective TLS boolean when TLSConfigured is true
	TLSSchemeConflict        bool   // true when address scheme contradicts tls flag in old catalog
	SkipCertVerifyConfigured bool   // true when Koipy explicitly set skipCertVerify boolean
	SkipCertVerify           bool   // effective skipCertVerify boolean when configured
	Hidden                   bool
	Disabled                 bool
	Blocked                  bool
	UploadCapable            bool
	HasFixedDownloadURL      bool
	UsesDynamicAll           bool
	DNSCount                 int
	Option                   *store.PrivateRuleRuntime
}

// ResolvedCheckItem represents one resolved check/script entry after M04 classification & unified rank sorting.
type ResolvedCheckItem struct {
	Identifier      string // "builtin:<NAME>" or anonymous "script#<index>"
	RawName         string // in-memory only; never echoed in public previews
	CanonicalName   string // canonical name for 20 official reserved items
	Category        string // latency | download | upload | udp | geo | hijack | script
	Engine          string // gofunc | gojajs | cpython | unknown
	SourceKind      string // reserved_gofunc | file | inline | missing
	Rank            int64
	HasConfigRank   bool
	ConfigIndex     int
	IsGeo           bool
	Blocked         bool
	ExecutionStatus string // supported | unsupported_upload_gated | unsupported_unregistered_in_480 | deferred_gojajs | blocked
	Note            string
}

// StaticCatalog is the shared, strictly static configuration view derived from M01-M04.
// It intentionally EXCLUDES dynamic `admin`/`user`/`inviteGroup` lists and all private rule URLs
// so runtime command planning can never rebuild dynamic auth or read private URLs from YAML.
type StaticCatalog struct {
	BotUsername string

	Templates          []StaticTemplate
	ExactTemplateIndex map[string][]int // exact case-sensitive template name -> indices in Templates
	LowerTemplateIndex map[string][]int // lowercased template name -> indices (for case-mismatch diagnostics ONLY)
	URLRuleExactNames  map[string]bool  // exact names of URL-bearing rules (boolean only; URLs are NOT retained)

	Commands         []StaticCommand
	CommandNameIndex map[string][]int // lowercased command name -> indices in Commands

	TopoExplicitDisabled    bool
	TopoAnalyzeMismatch     bool
	AnalyzeExplicitDisabled bool

	Backends          []StaticBackend
	ExactBackendIndex map[string][]int

	DispatchScheduling     string // sequential | pipeline | concurrent
	DispatchSource         string // omitted | explicit_empty | explicit | unrecognized
	DispatchUnrecognized   bool
	DispatchDefaulted      bool
	GeoClusteringEnabled   bool
	GlobalRuntime          *store.PrivateRuleRuntime
	GlobalSpeedFileCount   int
	GlobalUsesDynamicAll   bool
	GlobalDNSCount         int
	SubconverterEnabled    bool
	SubconverterHasTmpl    bool
	SubconverterHasBuiltin bool

	Scripts                []AnalyzedScript
	ExactScriptIndex       map[string][]int
	OrderedSelectorScripts []int
	OrderedGeoScripts      []int
	ResourcesRoot          string `json:"-"`

	Findings []Finding
}

// LoadStaticCatalog parses a Koipy YAML file read-only through the shared M01-M04 pipeline
// without network access, database creation, or dynamic authorization extraction.
func LoadStaticCatalog(opts Options) (*StaticCatalog, error) {
	col := NewCollector()
	if strings.TrimSpace(opts.ConfigPath) == "" {
		return nil, errors.New("migrate: static catalog config path is required")
	}
	root, ok := LoadYAMLRoot(opts.ConfigPath, col)
	if !ok {
		return nil, errors.New("migrate: failed to load or parse static Koipy YAML (details redacted)")
	}
	return buildStaticCatalogFromRoot(root, opts.ResourcesRoot, col), nil
}

// LoadStaticCatalogBytes parses static Koipy YAML bytes through the shared M01-M04 pipeline.
func LoadStaticCatalogBytes(data []byte, resourcesRoot string) (*StaticCatalog, error) {
	col := NewCollector()
	root, ok := ParseYAMLRootBytes(data, col)
	if !ok {
		return nil, errors.New("migrate: failed to parse static Koipy YAML bytes (details redacted)")
	}
	return buildStaticCatalogFromRoot(root, resourcesRoot, col), nil
}

func buildStaticCatalogFromRoot(root *yaml.Node, resourcesRoot string, col *Collector) *StaticCatalog {
	doc := ParseKoipyDoc(root, col)
	counts := Counts{
		Admins:   len(doc.Admins),
		Users:    len(doc.Users),
		Rules:    len(doc.Rules),
		Commands: len(doc.Bot.Commands),
		Backends: len(doc.SlaveConfig.Slaves),
		Scripts:  len(doc.ScriptConfig.Scripts),
	}
	m02 := analyzeM02(doc, &counts, col)
	m03 := analyzeM03(doc, m02, &counts, col)
	m04 := analyzeM04(doc, resourcesRoot, m02, m03, &counts, col)

	cat := &StaticCatalog{
		ExactTemplateIndex:     make(map[string][]int),
		LowerTemplateIndex:     make(map[string][]int),
		URLRuleExactNames:      make(map[string]bool),
		CommandNameIndex:       make(map[string][]int),
		ExactBackendIndex:      make(map[string][]int),
		ExactScriptIndex:       make(map[string][]int, len(m04.ExactScriptIndex)),
		Scripts:                append([]AnalyzedScript(nil), m04.Scripts...),
		OrderedSelectorScripts: append([]int(nil), m04.OrderedSelectorScripts...),
		OrderedGeoScripts:      append([]int(nil), m04.OrderedGeoScripts...),
		ResourcesRoot:          strings.TrimSpace(resourcesRoot),
		GlobalRuntime:          extractPrivateRuleRuntime(doc.Runtime),
		GlobalSpeedFileCount:   m03.GlobalSpeedFileCnt,
		GlobalUsesDynamicAll:   m03.GlobalUsesDynAll,
		GlobalDNSCount:         m03.GlobalDNSCount,
		Findings:               col.Findings(),
	}
	for k, v := range m04.ExactScriptIndex {
		cat.ExactScriptIndex[k] = append([]int(nil), v...)
	}

	// Subconverter static capability flags (never retaining raw URLs/tokens).
	if doc.Subconverter.Present && !doc.Subconverter.Null {
		disabled := (doc.Subconverter.Enable.Present && !doc.Subconverter.Enable.Null && doc.Subconverter.Enable.Valid && !doc.Subconverter.Enable.Value) ||
			(doc.Subconverter.Disable.Present && !doc.Subconverter.Disable.Null && doc.Subconverter.Disable.Valid && doc.Subconverter.Disable.Value)
		if !disabled {
			cat.SubconverterEnabled = true
		}
		if (doc.Subconverter.Template.Present && !doc.Subconverter.Template.Null && strings.TrimSpace(doc.Subconverter.Template.Value) != "") ||
			(doc.Subconverter.TemplateBackend.Present && !doc.Subconverter.TemplateBackend.Null && strings.TrimSpace(doc.Subconverter.TemplateBackend.Value) != "") {
			cat.SubconverterHasTmpl = true
		}
		if doc.Subconverter.Mode.Present && !doc.Subconverter.Mode.Null && strings.EqualFold(strings.TrimSpace(doc.Subconverter.Mode.Value), "builtin") {
			cat.SubconverterHasBuiltin = true
		}
	}

	// Dispatch scheduling: share the exact M03 Koipy interpretation rule (Spec §5.2, A3 / OPUS-009).
	if doc.SlaveConfig.Present && !doc.SlaveConfig.Null {
		if doc.SlaveConfig.GeoClustering.Present && !doc.SlaveConfig.GeoClustering.Null && doc.SlaveConfig.GeoClustering.Valid && doc.SlaveConfig.GeoClustering.Value {
			cat.GeoClusteringEnabled = true
		}
	}
	schedRes := ResolveKoipyDispatchScheduling(doc.SlaveConfig)
	cat.DispatchScheduling = schedRes.RuntimeMode
	cat.DispatchSource = schedRes.Source
	cat.DispatchDefaulted = schedRes.Defaulted
	cat.DispatchUnrecognized = schedRes.Unrecognized

	// Static non-URL templates ONLY (URL rules are intentionally excluded from Templates).
	ruleIdxToTemplateIdx := make(map[int]int)
	for i, ar := range m02.Rules {
		rawRule := doc.Rules[i]
		if ar.HasURL {
			if ar.Name != "" {
				cat.URLRuleExactNames[ar.Name] = true
			}
			continue
		}
		tplIdx := len(cat.Templates)
		ruleIdxToTemplateIdx[i] = tplIdx

		var scripts []string
		hasScripts := false
		if rawRule.Script.Present && !rawRule.Script.Null {
			hasScripts = true
			for _, it := range rawRule.Script.Items {
				if !it.Null && strings.TrimSpace(it.Value) != "" {
					scripts = append(scripts, strings.TrimSpace(it.Value))
				}
			}
		}

		var backendIDs []string
		hasBackends := false
		if rawRule.SlaveID.Present && !rawRule.SlaveID.Null {
			hasBackends = true
			for _, it := range rawRule.SlaveID.Items {
				if !it.Null && strings.TrimSpace(it.Value) != "" {
					backendIDs = append(backendIDs, strings.TrimSpace(it.Value))
				}
			}
		}

		tpl := StaticTemplate{
			Index:          i,
			Ref:            ar.Ref,
			Name:           ar.Name,
			ExactDuplicate: ar.ExactDuplicate,
			Blocked:        ar.Blocked,
			Scripts:        scripts,
			HasScripts:     hasScripts,
			BackendIDs:     backendIDs,
			HasBackends:    hasBackends,
			Runtime:        extractPrivateRuleRuntime(rawRule.Runtime),
		}
		cat.Templates = append(cat.Templates, tpl)
		if ar.Name != "" {
			cat.ExactTemplateIndex[ar.Name] = append(cat.ExactTemplateIndex[ar.Name], tplIdx)
			lower := strings.ToLower(ar.Name)
			cat.LowerTemplateIndex[lower] = append(cat.LowerTemplateIndex[lower], tplIdx)
		}
	}

	// Static backends (preserving exact config order; zero addresses/tokens/proxies exposed).
	cat.Backends = make([]StaticBackend, len(m03.Backends))
	for i, ab := range m03.Backends {
		sb := StaticBackend{
			Index:                    ab.Index,
			Ref:                      ab.Ref,
			ID:                       ab.ID,
			ExactDuplicate:           ab.ExactDuplicate,
			TransportKind:            ab.TransportKind,
			APIVersion:               ab.APIVersion,
			InvokerStatus:            ab.InvokerStatus,
			InvokerFingerprint:       ab.InvokerFingerprint,
			TLSConfigured:            ab.TLSConfigured,
			TLSEnabled:               ab.TLSEnabled,
			TLSSchemeConflict:        ab.TLSSchemeConflict,
			SkipCertVerifyConfigured: ab.SkipCertVerifyConfigured,
			SkipCertVerify:           ab.SkipCertVerify,
			Hidden:                   ab.Hidden,
			Disabled:                 ab.Disabled,
			Blocked:                  ab.Blocked,
			UploadCapable:            ab.UploadCapable,
			HasFixedDownloadURL:      ab.HasFixedDownloadURL,
			UsesDynamicAll:           ab.UsesDynamicAll,
			DNSCount:                 ab.DNSCount,
			Option:                   extractPrivateRuleRuntime(ab.Option),
		}
		cat.Backends[i] = sb
		if sb.ID != "" {
			cat.ExactBackendIndex[sb.ID] = append(cat.ExactBackendIndex[sb.ID], i)
		}
	}

	// Configured commands (`bot.commands[]`), preserving exact M02 binding & duplicate detection.
	cat.Commands = make([]StaticCommand, len(m02.Commands))
	for i, ac := range m02.Commands {
		rawCmd := doc.Bot.Commands[i]
		name := ""
		if rawCmd.Name.Present && !rawCmd.Name.Null && rawCmd.Name.Valid {
			name = strings.TrimPrefix(strings.TrimSpace(rawCmd.Name.Value), "/")
		}
		normName := strings.ToLower(name)
		hasText := rawCmd.Text.Present && !rawCmd.Text.Null && rawCmd.Text.Valid
		textVal := ""
		if hasText {
			textVal = rawCmd.Text.Value
		}
		titleVal := ""
		if rawCmd.Title.Present && !rawCmd.Title.Null && rawCmd.Title.Valid {
			titleVal = rawCmd.Title.Value
		}
		hasRuleDecl := rawCmd.Rule.Present && !rawCmd.Rule.Null && rawCmd.Rule.Valid && rawCmd.Rule.Value != ""
		ruleName := ""
		if hasRuleDecl {
			ruleName = rawCmd.Rule.Value
		}

		sc := StaticCommand{
			Index:                  ac.Index,
			Ref:                    ac.Ref,
			Name:                   name,
			NormName:               normName,
			Title:                  titleVal,
			HasText:                hasText,
			Text:                   textVal,
			Enabled:                ac.Enabled,
			Pinned:                 ac.Pinned,
			AttachToInvite:         ac.AttachToInvite,
			InviteExplicitlyHidden: ac.InviteExplicitlyHidden,
			RuleName:               ruleName,
			HasRuleDecl:            hasRuleDecl,
			BoundTemplateIdx:       -1,
			Blocked:                ac.Blocked,
			TopoAnalyzeLinked:      ac.TopoAnalyzeLinked,
		}

		if hasRuleDecl {
			matches := m02.ExactRuleIndex[ruleName]
			switch len(matches) {
			case 0:
				sc.BoundRuleNotFound = true
			case 1:
				rIdx := matches[0]
				ar := m02.Rules[rIdx]
				if ar.HasURL {
					sc.BoundRuleIsURL = true
					sc.BoundRuleShareApproved = ar.ShareApproved
				} else if tplIdx, ok := ruleIdxToTemplateIdx[rIdx]; ok {
					sc.BoundTemplateIdx = tplIdx
					sc.BoundRuleBlocked = ar.Blocked
				}
			default:
				sc.BoundRuleAmbiguous = true
			}
		}

		cat.Commands[i] = sc
		if normName != "" {
			cat.CommandNameIndex[normName] = append(cat.CommandNameIndex[normName], i)
		}
	}

	// Mark duplicate command names (never silently override!).
	for _, indices := range cat.CommandNameIndex {
		if len(indices) > 1 {
			for _, idx := range indices {
				cat.Commands[idx].DuplicateName = true
			}
		}
	}

	// Capture topo / analyze same-family toggle state.
	topoIndices := cat.CommandNameIndex["topo"]
	analyzeIndices := cat.CommandNameIndex["analyze"]
	if len(topoIndices) > 0 {
		if !cat.Commands[topoIndices[0]].Enabled {
			cat.TopoExplicitDisabled = true
		}
	}
	if len(analyzeIndices) > 0 {
		if !cat.Commands[analyzeIndices[0]].Enabled {
			cat.AnalyzeExplicitDisabled = true
		}
	}
	if len(topoIndices) > 0 && len(analyzeIndices) > 0 {
		tc := cat.Commands[topoIndices[0]]
		ac := cat.Commands[analyzeIndices[0]]
		if tc.Enabled != ac.Enabled || tc.RuleName != ac.RuleName {
			cat.TopoAnalyzeMismatch = true
		}
	}

	return cat
}

// ResolveChecks resolves a list of check/script names using the shared M04 registry (exact scriptConfig
// registration + 20 official reserved names & unambiguous aliases) and sorts them stably by unified
// rank ascending, preserving first-appearance order on ties.
// In legacy M09 offline mode (ResolveChecks), gojajs scripts report deferred_gojajs; runtime callers
// use ResolveChecksWithOptions(rawNames, true) to enable controlled M15 gojajs execution.
func (c *StaticCatalog) ResolveChecks(rawNames []string) (items []ResolvedCheckItem, unknown []string, blockedAny bool, unsupportedAny bool) {
	return c.ResolveChecksWithOptions(rawNames, false)
}

// ResolveChecksWithOptions resolves a list of check/script names using the shared M04 registry and
// optionally marks verified non-blocked gojajs scripts as executable ("supported") for M15 runtime compilation.
func (c *StaticCatalog) ResolveChecksWithOptions(rawNames []string, allowGoja bool) (items []ResolvedCheckItem, unknown []string, blockedAny bool, unsupportedAny bool) {
	seenID := make(map[string]bool, len(rawNames))

	for _, raw := range rawNames {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}

		// 1. Check explicit scriptConfig registration (exact case-sensitive match).
		if c != nil {
			if matches := c.ExactScriptIndex[name]; len(matches) > 0 {
				sIdx := matches[0]
				sc := c.Scripts[sIdx]
				id := sc.PublicIdentifier()
				if seenID[id] {
					continue
				}
				seenID[id] = true

				isBlocked := sc.Blocked || len(matches) > 1 || !sc.Enabled
				execStatus := sc.ExecutionStatus
				category := "script"
				note := ""
				if sc.ReservedName != "" {
					if spec, ok := lookupExactReservedCheck(sc.ReservedName); ok {
						category = spec.Category
						note = spec.Note
					}
				}
				switch {
				case isBlocked:
					execStatus = "blocked"
					blockedAny = true
					if !sc.Enabled {
						note = "脚本在 scriptConfig 中处于禁用状态"
					} else if len(matches) > 1 {
						note = "脚本存在重名冲突，已阻断"
					}
				case sc.Engine == "gojajs":
					if allowGoja {
						execStatus = "supported"
					} else {
						execStatus = "deferred_gojajs"
						unsupportedAny = true
						note = "gojajs 脚本在当前阶段仅支持解析与预览，不执行 JS 下发"
					}
				case execStatus != "" && execStatus != "supported":
					unsupportedAny = true
				default:
					execStatus = "supported"
				}

				items = append(items, ResolvedCheckItem{
					Identifier:      id,
					RawName:         name,
					CanonicalName:   sc.ReservedName,
					Category:        category,
					Engine:          sc.Engine,
					SourceKind:      sc.SourceKind,
					Rank:            sc.Rank,
					HasConfigRank:   sc.HasExplicitRnk,
					ConfigIndex:     sc.Index,
					IsGeo:           sc.IsGeo,
					Blocked:         isBlocked,
					ExecutionStatus: execStatus,
					Note:            note,
				})
				continue
			}
		}

		// 2. Check the 20 official Koipy reserved names and unambiguous shorthand aliases.
		if spec, ok := lookupRuleReservedCheck(name); ok {
			id := "builtin:" + spec.Canonical
			if seenID[id] {
				continue
			}
			seenID[id] = true

			// Check whether scriptConfig registered a custom rank for this canonical reserved name.
			rank := int64(0)
			hasCfgRank := false
			cfgIdx := -1
			if c != nil {
				if matches := c.ExactScriptIndex[spec.Canonical]; len(matches) > 0 {
					sc := c.Scripts[matches[0]]
					rank = sc.Rank
					hasCfgRank = sc.HasExplicitRnk
					cfgIdx = sc.Index
					if sc.Blocked || len(matches) > 1 || !sc.Enabled {
						blockedAny = true
						items = append(items, ResolvedCheckItem{
							Identifier:      id,
							RawName:         name,
							CanonicalName:   spec.Canonical,
							Category:        spec.Category,
							Engine:          sc.Engine,
							SourceKind:      sc.SourceKind,
							Rank:            rank,
							HasConfigRank:   hasCfgRank,
							ConfigIndex:     cfgIdx,
							IsGeo:           spec.Category == "geo" || sc.IsGeo,
							Blocked:         true,
							ExecutionStatus: "blocked",
							Note:            fmt.Sprintf("官方预留项 %s 在 scriptConfig 中被禁用或阻断", spec.Canonical),
						})
						continue
					}
				}
			}

			execStatus := spec.ExecutionStatus
			if execStatus != "supported" {
				unsupportedAny = true
			}
			items = append(items, ResolvedCheckItem{
				Identifier:      id,
				RawName:         name,
				CanonicalName:   spec.Canonical,
				Category:        spec.Category,
				Engine:          "gofunc",
				SourceKind:      "reserved_gofunc",
				Rank:            rank,
				HasConfigRank:   hasCfgRank,
				ConfigIndex:     cfgIdx,
				IsGeo:           spec.Category == "geo",
				Blocked:         false,
				ExecutionStatus: execStatus,
				Note:            spec.Note,
			})
			continue
		}

		// 3. Unrecognized check name.
		unknown = append(unknown, name)
	}

	// Unified stable rank sort (identical to M04): rank ascending, ties preserve input order.
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].Rank < items[j].Rank
	})
	return items, unknown, blockedAny, unsupportedAny
}
