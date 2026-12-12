package migrate

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// SchemaVersion is the stable output schema version for `koigo migrate check`.
const SchemaVersion = 1

// Exit codes specific to `koigo migrate check`.
const (
	ExitOK      = 0
	ExitError   = 1
	ExitBlocked = 2
)

// Severity describes the diagnostic impact level of a Finding.
type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityBlocker Severity = "blocker"
	SeverityError   Severity = "error"
)

// ReportStatus describes the overall outcome of a read-only check run.
type ReportStatus string

const (
	StatusOK      ReportStatus = "ok"
	StatusBlocked ReportStatus = "blocked"
	StatusError   ReportStatus = "error"
)

// Disposition explains how a Koipy top-level section maps to KoiGo.
type Disposition string

const (
	DispositionSupported      Disposition = "supported"
	DispositionNeedsTransform Disposition = "needs_transform"
	DispositionUnverified     Disposition = "unverified"
	DispositionIgnored        Disposition = "ignored"
	DispositionBlocked        Disposition = "blocked"
)

// SectionSummary explains the migration disposition of a known Koipy top-level section.
type SectionSummary struct {
	Name        string      `json:"name"`
	Present     bool        `json:"present"`
	Disposition Disposition `json:"disposition"`
	Note        string      `json:"note"`
}

// Counts aggregates non-sensitive numeric counts across the analyzed configuration.
type Counts struct {
	Admins                int `json:"admins"`
	Users                 int `json:"users"`
	InviteGroups          int `json:"invite_groups"`
	UniqueIdentities      int `json:"unique_identities"`
	GroupIdentities       int `json:"group_identities"`
	Rules                 int `json:"rules"`
	RulesTemplate         int `json:"rules_template"`
	RulesPrivateURL       int `json:"rules_private_url"`
	RulesUnownedURL       int `json:"rules_unowned_url"`
	RulesRevokedOwner     int `json:"rules_revoked_owner"`
	Commands              int `json:"commands"`
	CommandsTest          int `json:"commands_test"`
	CommandsPlain         int `json:"commands_plain"`
	CommandsDisabled      int `json:"commands_disabled"`
	CommandsInvalidRef    int `json:"commands_invalid_ref"`
	InviteButtons         int `json:"invite_buttons"`
	Backends              int `json:"backends"`
	BackendsSupported     int `json:"backends_supported"`
	BackendsBlocked       int `json:"backends_blocked"`
	BackendsHidden        int `json:"backends_hidden"`
	BackendsDisabled      int `json:"backends_disabled"`
	Scripts               int `json:"scripts"`
	ScriptsGojaFile       int `json:"scripts_goja_file"`
	ScriptsGojaInline     int `json:"scripts_goja_inline"`
	ScriptsGofunc         int `json:"scripts_gofunc"`
	ScriptsGeo            int `json:"scripts_geo"`
	ScriptsBlocked        int `json:"scripts_blocked"`
	ExternalDeps          int `json:"external_deps"`
	UnknownFields         int `json:"unknown_fields"`
	UnknownSecurityFields int `json:"unknown_security_fields"`
	FindingsInfo          int `json:"findings_info"`
	FindingsWarning       int `json:"findings_warning"`
	FindingsBlocker       int `json:"findings_blocker"`
	FindingsError         int `json:"findings_error"`
}

// Finding represents a single sanitized diagnostic emitted by M01-M05.
// Path must use fixed schema paths and 0-based array indices only (never raw dynamic keys,
// user/rule/backend names, full filesystem paths, or source lines).
type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Scope    string   `json:"scope"`
	Path     string   `json:"path"`
	Ref      string   `json:"ref,omitempty"`
	Line     int      `json:"line,omitempty"`
	Column   int      `json:"column,omitempty"`
	Message  string   `json:"message"`
}

// CommandPreview provides a static, sanitized offline preview of a configured command (M05).
// All identifiers are synthetic references; raw names, URLs, credentials, and unconfirmed
// runtime estimates are never included.
type CommandPreview struct {
	CommandIndex           int               `json:"command_index"`
	CommandRef             string            `json:"command_ref"`
	Enabled                bool              `json:"enabled"`
	CommandKind            string            `json:"command_kind"`
	Pinned                 bool              `json:"pinned"`
	AttachToInvite         bool              `json:"attach_to_invite"`
	RuleRef                string            `json:"rule_ref,omitempty"`
	OwnershipCategory      string            `json:"ownership_category"`
	SourceCategory         string            `json:"source_category"`
	BackendSelectionStatus string            `json:"backend_selection_status"`
	BackendRefs            []string          `json:"backend_refs"`
	CandidateChecks        []string          `json:"candidate_checks"`
	ParameterSources       map[string]string `json:"parameter_sources"`
	DownloadTargetCategory string            `json:"download_target_category"`
	DNSCount               int               `json:"dns_count"`
	Unresolved             []string          `json:"unresolved"`
	QuotaConditions        []string          `json:"quota_conditions"`
	Status                 string            `json:"status"`
}

// Report is the top-level sanitized result of `koigo migrate check`.
type Report struct {
	SchemaVersion int              `json:"schema_version"`
	Status        ReportStatus     `json:"status"`
	Sections      []SectionSummary `json:"sections,omitempty"`
	Counts        Counts           `json:"counts"`
	Findings      []Finding        `json:"findings"`
	Previews      []CommandPreview `json:"previews"`
}

// Collector is the shared diagnostic accumulator used across M01-M05.
type Collector struct {
	findings []Finding
}

// NewCollector creates an empty diagnostic collector.
func NewCollector() *Collector {
	return &Collector{
		findings: make([]Finding, 0, 16),
	}
}

// Add appends a finding without source line/column.
func (c *Collector) Add(code string, severity Severity, scope, path, message string) {
	c.AddRef(code, severity, scope, path, "", 0, 0, message)
}

// AddAt appends a finding with 1-based line and column metadata when available.
func (c *Collector) AddAt(code string, severity Severity, scope, path string, line, column int, message string) {
	c.AddRef(code, severity, scope, path, "", line, column, message)
}

// AddRef appends a finding with optional synthetic cross-reference ID and 1-based position.
func (c *Collector) AddRef(code string, severity Severity, scope, path, ref string, line, column int, message string) {
	if line < 0 {
		line = 0
	}
	if column < 0 {
		column = 0
	}
	c.findings = append(c.findings, Finding{
		Code:     code,
		Severity: severity,
		Scope:    scope,
		Path:     path,
		Ref:      ref,
		Line:     line,
		Column:   column,
		Message:  message,
	})
}

// HasErrors reports whether any SeverityError finding has been recorded.
func (c *Collector) HasErrors() bool {
	for _, f := range c.findings {
		if f.Severity == SeverityError {
			return true
		}
	}
	return false
}

// HasBlockers reports whether any SeverityBlocker finding has been recorded.
func (c *Collector) HasBlockers() bool {
	for _, f := range c.findings {
		if f.Severity == SeverityBlocker {
			return true
		}
	}
	return false
}

// HasBlockerForPrefix reports whether any SeverityBlocker or SeverityError finding
// belongs to the exact object path prefix or any nested field/element under it.
func (c *Collector) HasBlockerForPrefix(prefix string) bool {
	if prefix == "" {
		return false
	}
	dotPrefix := prefix + "."
	bracketPrefix := prefix + "["
	for _, f := range c.findings {
		if f.Severity != SeverityBlocker && f.Severity != SeverityError {
			continue
		}
		if f.Path == prefix || strings.HasPrefix(f.Path, dotPrefix) || strings.HasPrefix(f.Path, bracketPrefix) {
			return true
		}
	}
	return false
}

// Findings returns a deterministically sorted copy of all findings.
func (c *Collector) Findings() []Finding {
	out := make([]Finding, len(c.findings))
	copy(out, c.findings)
	sortFindings(out)
	return out
}

func severityRank(s Severity) int {
	switch s {
	case SeverityError:
		return 0
	case SeverityBlocker:
		return 1
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 3
	default:
		return 4
	}
}

func sortFindings(list []Finding) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		// Findings with a known source line come before findings without source position (line == 0).
		aHasLine := a.Line > 0
		bHasLine := b.Line > 0
		if aHasLine != bHasLine {
			return aHasLine
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) < severityRank(b.Severity)
		}
		if a.Ref != b.Ref {
			return a.Ref < b.Ref
		}
		return a.Message < b.Message
	})
}

// Finalize builds a normalized Report and computes the CLI exit code.
func FinalizeReport(sections []SectionSummary, counts Counts, col *Collector, previews []CommandPreview) (Report, int) {
	findings := col.Findings()
	if findings == nil {
		findings = []Finding{}
	}
	if previews == nil {
		previews = []CommandPreview{}
	}

	counts.FindingsInfo = 0
	counts.FindingsWarning = 0
	counts.FindingsBlocker = 0
	counts.FindingsError = 0
	for _, f := range findings {
		switch f.Severity {
		case SeverityInfo:
			counts.FindingsInfo++
		case SeverityWarning:
			counts.FindingsWarning++
		case SeverityBlocker:
			counts.FindingsBlocker++
		case SeverityError:
			counts.FindingsError++
		}
	}

	status := StatusOK
	exitCode := ExitOK
	if counts.FindingsError > 0 {
		status = StatusError
		exitCode = ExitError
	} else if counts.FindingsBlocker > 0 {
		status = StatusBlocked
		exitCode = ExitBlocked
	}

	return Report{
		SchemaVersion: SchemaVersion,
		Status:        status,
		Sections:      sections,
		Counts:        counts,
		Findings:      findings,
		Previews:      previews,
	}, exitCode
}

// NewErrorReport builds a sanitized exit-1 report for CLI/file/YAML errors.
func NewErrorReport(col *Collector) (Report, int) {
	return FinalizeReport(nil, Counts{}, col, nil)
}

// FormatJSON renders the report as a single deterministic JSON document.
func FormatJSON(r Report) ([]byte, error) {
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Previews == nil {
		r.Previews = []CommandPreview{}
	}
	return json.MarshalIndent(r, "", "  ")
}

// FormatText renders the report as deterministic human-readable text without echoing secrets.
func FormatText(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "KoiGo Migrate Check (schema_version=%d)\n", r.SchemaVersion)
	fmt.Fprintf(&b, "Status: %s\n", r.Status)
	fmt.Fprintf(&b, "Counts: admins=%d users=%d invite_groups=%d rules=%d commands=%d backends=%d (supported=%d blocked=%d) scripts=%d external_deps=%d unknown_fields=%d\n",
		r.Counts.Admins, r.Counts.Users, r.Counts.InviteGroups,
		r.Counts.Rules, r.Counts.Commands,
		r.Counts.Backends, r.Counts.BackendsSupported, r.Counts.BackendsBlocked,
		r.Counts.Scripts, r.Counts.ExternalDeps, r.Counts.UnknownFields)
	fmt.Fprintf(&b, "Diagnostics: error=%d blocker=%d warning=%d info=%d\n",
		r.Counts.FindingsError, r.Counts.FindingsBlocker, r.Counts.FindingsWarning, r.Counts.FindingsInfo)

	if len(r.Sections) > 0 {
		b.WriteString("\nSections:\n")
		for _, s := range r.Sections {
			state := "absent"
			if s.Present {
				state = "present"
			}
			fmt.Fprintf(&b, "  - %s [%s] -> %s: %s\n", s.Name, state, s.Disposition, s.Note)
		}
	}

	b.WriteString("\nFindings:\n")
	if len(r.Findings) == 0 {
		b.WriteString("  (none)\n")
	} else {
		for _, f := range r.Findings {
			loc := ""
			if f.Line > 0 {
				if f.Column > 0 {
					loc = fmt.Sprintf(" (line %d, col %d)", f.Line, f.Column)
				} else {
					loc = fmt.Sprintf(" (line %d)", f.Line)
				}
			}
			ref := ""
			if f.Ref != "" {
				ref = fmt.Sprintf(" [%s]", f.Ref)
			}
			fmt.Fprintf(&b, "  - [%s] %s (%s) @ %s%s%s: %s\n",
				strings.ToUpper(string(f.Severity)), f.Code, f.Scope, f.Path, ref, loc, f.Message)
		}
	}

	if len(r.Previews) > 0 {
		b.WriteString("\nCommand Previews:\n")
		for _, p := range r.Previews {
			rulePart := "none"
			if p.RuleRef != "" {
				rulePart = p.RuleRef
			}
			backendsPart := "none"
			if len(p.BackendRefs) > 0 {
				backendsPart = strings.Join(p.BackendRefs, ",")
			}
			checksPart := "none"
			if len(p.CandidateChecks) > 0 {
				checksPart = strings.Join(p.CandidateChecks, ",")
			}
			fmt.Fprintf(&b, "  - %s (index=%d, kind=%s, enabled=%v, status=%s)\n",
				p.CommandRef, p.CommandIndex, p.CommandKind, p.Enabled, p.Status)
			fmt.Fprintf(&b, "      rule=%s ownership=%s source=%s backend_status=%s backends=[%s]\n",
				rulePart, p.OwnershipCategory, p.SourceCategory, p.BackendSelectionStatus, backendsPart)
			fmt.Fprintf(&b, "      checks=[%s] download=%s dns_count=%d\n",
				checksPart, p.DownloadTargetCategory, p.DNSCount)
			if len(p.ParameterSources) > 0 {
				keys := make([]string, 0, len(p.ParameterSources))
				for k := range p.ParameterSources {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				pairs := make([]string, 0, len(keys))
				for _, k := range keys {
					pairs = append(pairs, fmt.Sprintf("%s=%s", k, p.ParameterSources[k]))
				}
				fmt.Fprintf(&b, "      param_sources: %s\n", strings.Join(pairs, ", "))
			}
			if len(p.Unresolved) > 0 {
				fmt.Fprintf(&b, "      unresolved: %s\n", strings.Join(p.Unresolved, ", "))
			}
			if len(p.QuotaConditions) > 0 {
				fmt.Fprintf(&b, "      quota_conditions: %s\n", strings.Join(p.QuotaConditions, ", "))
			}
		}
	}

	return b.String()
}
